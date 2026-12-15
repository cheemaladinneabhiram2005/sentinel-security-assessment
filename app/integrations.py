from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlsplit
from xml.etree.ElementTree import ParseError

from defusedxml.common import DefusedXmlException
from defusedxml import ElementTree

from app.core import normalize_host


ScannerName = Literal["burp", "zap"]
MAX_REPORT_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class ImportedFinding:
    host: str
    kind: str
    title: str
    severity: str
    evidence: str
    remediation: str


def _host_from_url(value: str) -> str:
    value = value.strip()
    try:
        parsed = urlsplit(value if "://" in value else f"//{value}")
        parsed.port
    except ValueError as exc:
        raise ValueError("Scanner report contains an invalid host or port.") from exc
    if not parsed.hostname:
        raise ValueError("Scanner report contains an entry without a valid hostname.")
    return normalize_host(parsed.hostname)


def _classify(title: str, detail: str) -> str:
    text = f"{title} {detail}".casefold()
    if any(item in text for item in ("sql injection", "cross-site scripting", "cross site scripting", "xss")):
        return "input_handling_review"
    if any(item in text for item in ("authentication", "login", "session", "password", "mfa")):
        return "authentication_review"
    if any(item in text for item in ("access control", "authorization", "authorisation", "idor")):
        return "access_control_review"
    if any(item in text for item in ("api", "swagger", "openapi")):
        return "api_configuration_review"
    if "header" in text or "content security policy" in text or "clickjacking" in text:
        return "missing_security_headers"
    return "manual_observation"


def _zap_findings(report: Any) -> list[ImportedFinding]:
    if not isinstance(report, dict) or not isinstance(report.get("site"), list):
        raise ValueError("Expected an OWASP ZAP JSON report with a site list.")
    findings: list[ImportedFinding] = []
    for site in report["site"]:
        if not isinstance(site, dict):
            continue
        site_url = str(site.get("@name", ""))
        alerts = site.get("alerts", [])
        if not isinstance(alerts, list):
            continue
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            title = str(alert.get("name", "ZAP observation"))[:300]
            detail = str(alert.get("desc", ""))[:1000]
            solution = str(alert.get("solution", ""))[:1000]
            severity = str(alert.get("riskdesc", "Unknown"))[:80]
            instances = alert.get("instances") or [{}]
            for instance in instances:
                uri = str(instance.get("uri", "")) if isinstance(instance, dict) else ""
                host = _host_from_url(uri or site_url)
                instance_detail = ""
                if isinstance(instance, dict):
                    instance_detail = " ".join(
                        f"{key}: {str(instance[key])[:200]}"
                        for key in ("method", "param", "evidence")
                        if instance.get(key)
                    )
                    if uri:
                        instance_path = urlsplit(uri).path[:300]
                        if instance_path:
                            instance_detail = f"{instance_detail} path: {instance_path}".strip()
                evidence = f"OWASP ZAP reported: {title}. Risk: {severity}. {detail} {instance_detail}".strip()
                findings.append(ImportedFinding(
                    host=host,
                    kind=_classify(title, detail),
                    title=title,
                    severity=severity,
                    evidence=evidence[:2000],
                    remediation=solution,
                ))
    return findings


def _xml_child_text(node: Any, tag_name: str) -> str:
    for child in list(node):
        if child.tag.rsplit("}", 1)[-1] == tag_name:
            return "".join(child.itertext()).strip()
    return ""


def _burp_findings(report: bytes) -> list[ImportedFinding]:
    try:
        root = ElementTree.fromstring(report)
    except (DefusedXmlException, ParseError) as exc:
        raise ValueError("The Burp report is not safe, well-formed XML.") from exc
    findings: list[ImportedFinding] = []
    for issue in root.iter():
        if issue.tag.rsplit("}", 1)[-1] != "issue":
            continue
        host_text = _xml_child_text(issue, "host")
        if not host_text:
            continue
        title = _xml_child_text(issue, "name") or "Burp issue"
        severity = _xml_child_text(issue, "severity") or "Unknown"
        detail = _xml_child_text(issue, "issueDetail") or _xml_child_text(issue, "issueBackground")
        remediation = (
            _xml_child_text(issue, "remediationDetail")
            or _xml_child_text(issue, "remediationBackground")
        )
        path = _xml_child_text(issue, "path")
        evidence = f"Burp reported: {title}. Severity: {severity}. {detail} Path: {path}".strip()
        findings.append(ImportedFinding(
            host=_host_from_url(host_text),
            kind=_classify(title, detail),
            title=title[:300],
            severity=severity[:80],
            evidence=evidence[:2000],
            remediation=remediation[:1000],
        ))
    if not findings:
        raise ValueError("The Burp XML report did not contain any importable issues.")
    return findings


def parse_report(scanner: ScannerName, content: bytes) -> list[ImportedFinding]:
    if not content:
        raise ValueError("Report is empty.")
    if len(content) > MAX_REPORT_BYTES:
        raise ValueError("Report exceeds the 2 MiB import limit.")
    if scanner == "burp":
        findings = _burp_findings(content)
    elif scanner == "zap":
        try:
            data = json.loads(content)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError("The ZAP report must be valid JSON.") from exc
        findings = _zap_findings(data)
    else:
        raise ValueError("Unsupported scanner report format.")

    grouped: dict[tuple[str, str, str], ImportedFinding] = {}
    for finding in findings:
        key = (finding.host, finding.kind, finding.title.casefold())
        previous = grouped.get(key)
        if previous is None:
            grouped[key] = finding
            continue
        evidence = previous.evidence
        if finding.evidence not in evidence:
            evidence = f"{evidence}\nAdditional instance: {finding.evidence}"
        remediation = previous.remediation or finding.remediation
        grouped[key] = ImportedFinding(
            host=previous.host,
            kind=previous.kind,
            title=previous.title,
            severity=previous.severity,
            evidence=evidence[:2000],
            remediation=remediation[:1000],
        )
    return list(grouped.values())
