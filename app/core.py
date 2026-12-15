from __future__ import annotations

import ipaddress
import re
from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator

from app.cvss import parse_vector

HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
HOST_DELIMITERS = "/@*?#"


def normalize_host(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    if not value or len(value) > 253 or any(char in value for char in HOST_DELIMITERS):
        raise ValueError("Provide a hostname or IP address, not a URL or wildcard.")
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        if ":" in value:
            raise ValueError("Host must be a valid DNS hostname or IP address.")
        labels = value.split(".")
        if any(not HOST_LABEL.fullmatch(label) for label in labels):
            raise ValueError("Host must be a valid DNS hostname or IP address.")
        return value


class AssessmentCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    authorized: bool
    scope_hosts: list[str] = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=1000)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        return value.strip()

    @field_validator("scope_hosts")
    @classmethod
    def clean_hosts(cls, values: list[str]) -> list[str]:
        hosts = list(dict.fromkeys(normalize_host(host) for host in values))
        if not hosts:
            raise ValueError("At least one authorized host is required.")
        return hosts

    @model_validator(mode="after")
    def require_authorization(self) -> "AssessmentCreate":
        if not self.authorized:
            raise ValueError("Explicit authorization is required to create an assessment.")
        if not self.name:
            raise ValueError("Assessment name cannot be blank.")
        return self


class AssetCreate(BaseModel):
    host: str
    asset_type: str = Field(default="web-application", pattern=r"^[a-zA-Z0-9_-]{1,40}$")
    technologies: list[str] = Field(default_factory=list, max_length=30)
    notes: str = Field(default="", max_length=1000)

    @field_validator("host")
    @classmethod
    def clean_host(cls, value: str) -> str:
        return normalize_host(value)

    @field_validator("technologies")
    @classmethod
    def clean_technologies(cls, values: list[str]) -> list[str]:
        return list(dict.fromkeys(item.strip()[:80] for item in values if item.strip()))


OBSERVATION_CATALOG: dict[str, dict[str, Any]] = {
    "missing_security_headers": {
        "title": "Review browser security headers",
        "category": "web_configuration",
        "agent": "web_architecture",
        "impact": 2,
        "likelihood": 2,
        "review": "Inspect the supplied response-header evidence and compare it with the application's threat model.",
        "test_case": "In a test environment, add a configuration regression check that asserts the approved response-header policy is emitted.",
        "remediation": "Configure appropriate Content-Security-Policy, frame-ancestors, nosniff, and referrer-policy directives; verify compatibility before enforcing changes.",
    },
    "authentication_review": {
        "title": "Review authentication controls",
        "category": "authentication",
        "agent": "authentication_testing",
        "impact": 4,
        "likelihood": 2,
        "review": "Have an authorized reviewer inspect MFA, recovery, session expiry, and lockout configuration without attempting credential attacks.",
        "test_case": "Using disposable test accounts, add unit/integration checks for MFA enforcement, recovery safeguards, session rotation, and expiry. Do not test with real user credentials.",
        "remediation": "Require MFA for sensitive accounts, protect recovery flows, rotate session identifiers after authentication, and use risk-appropriate session lifetimes.",
    },
    "access_control_review": {
        "title": "Review object-level authorization",
        "category": "access_control",
        "agent": "access_control",
        "impact": 4,
        "likelihood": 3,
        "review": "In a dedicated test environment, compare expected access rules with server-side authorization policy and audit logs using test accounts.",
        "test_case": "Create a regression test with two synthetic test users and owned records; assert each user's documented permissions and that unauthorized records are not returned.",
        "remediation": "Enforce authorization on every server-side object access, deny by default, and add regression tests for role and ownership boundaries.",
    },
    "api_configuration_review": {
        "title": "Review API exposure and controls",
        "category": "api_security",
        "agent": "api_security",
        "impact": 3,
        "likelihood": 2,
        "review": "Review the supplied API inventory, authentication requirements, schema validation, and rate-limit configuration; do not send test traffic.",
        "test_case": "Add local API contract tests for schema rejection, documented authorization requirements, response data minimization, and configured quota behavior.",
        "remediation": "Minimize exposed data, validate request schemas, enforce per-client limits, and document authorization requirements for each operation.",
    },
    "input_handling_review": {
        "title": "Review input-handling safeguards",
        "category": "input_handling",
        "agent": "sql_injection_analysis",
        "agents": ["sql_injection_analysis", "xss_analysis"],
        "impact": 4,
        "likelihood": 2,
        "review": "Inspect data-flow diagrams and code/configuration for parameterized database access and context-aware output encoding; use code review rather than payload testing.",
        "test_case": "Add code-level tests proving database calls use parameters and rendered output uses the framework's contextual encoder, using harmless ordinary boundary values.",
        "remediation": "Use parameterized queries, allowlist validation where appropriate, and context-aware output encoding. Add regression tests using harmless representative values.",
    },
    "manual_observation": {
        "title": "Review analyst observation",
        "category": "manual_review",
        "agent": "recon",
        "impact": 2,
        "likelihood": 2,
        "review": "Corroborate the supplied note with application owners and non-invasive configuration or code review before treating it as a finding.",
        "test_case": "Write a regression test for the expected behavior documented by the application owner; keep inputs synthetic and non-destructive.",
        "remediation": "Document the expected behavior, apply the narrowest server-side control that enforces it, and add a regression test.",
    },
}


class ObservationCreate(BaseModel):
    host: str
    kind: str = Field(pattern=r"^[a-z_]{3,50}$")
    evidence: str = Field(min_length=1, max_length=2000)
    analyst: str = Field(default="operator", min_length=1, max_length=120)
    cvss_vector: str | None = Field(default=None, max_length=120)

    @field_validator("host")
    @classmethod
    def clean_host(cls, value: str) -> str:
        return normalize_host(value)

    @field_validator("evidence")
    @classmethod
    def clean_evidence(cls, value: str) -> str:
        return value.strip()

    @model_validator(mode="after")
    def supported_observation(self) -> "ObservationCreate":
        if self.kind not in OBSERVATION_CATALOG:
            raise ValueError(f"Unsupported observation kind. Use one of: {', '.join(OBSERVATION_CATALOG)}")
        if not self.evidence:
            raise ValueError("Evidence cannot be blank.")
        if self.cvss_vector is not None:
            parse_vector(self.cvss_vector)
        return self


def heuristic_score(impact: int, likelihood: int) -> tuple[float, str]:
    value = round(impact * likelihood / 4, 1)
    if value >= 3.5:
        return value, "high"
    if value >= 2.0:
        return value, "medium"
    return value, "low"


def build_plan(assessment: dict[str, Any]) -> dict[str, Any]:
    from app.agents import run_assessment_graph

    return run_assessment_graph(assessment)


def build_markdown_report(assessment: dict[str, Any], plan: dict[str, Any]) -> str:
    def safe_text(value: Any) -> str:
        text = str(value).replace("\r\n", "\n").replace("\r", "\n")
        text = text.replace("<", "&lt;").replace(">", "&gt;")
        text = re.sub(r"([\\`*_{}\[\]()#+|>!])", r"\\\1", text)
        return text.replace("\n", "<br>")

    lines = [
        f"# Security assessment: {safe_text(assessment['name'])}",
        "",
        f"- Assessment ID: `{assessment['id']}`",
        f"- Created: {assessment['created_at']}",
        f"- Authorized scope: {safe_text(', '.join(assessment['scope_hosts']))}",
        f"- Mode: {plan['execution_mode']}",
        f"- Methodologies: {', '.join(item['name'] for item in plan['methodologies'])}",
        "",
        "> This report contains analyst-supplied observations and review suggestions, not independently verified vulnerabilities.",
        "> No target traffic was sent by this application. CVSS values are base scores computed from analyst-supplied v3.1 vectors; otherwise scores are internal heuristics.",
        "",
        "## Assets",
        "",
    ]
    for asset in assessment["assets"]:
        technologies = ", ".join(asset["technologies"]) or "Not specified"
        lines.append(
            f"- **{safe_text(asset['host'])}** ({safe_text(asset['asset_type'])}) — {safe_text(technologies)}"
        )
    if not assessment["assets"]:
        lines.append("- No assets registered.")
    lines.extend(["", "## Review tasks", ""])
    for task in plan["tasks"]:
        lines.extend([
            f"### {task['title']}",
            "",
            f"- Host: `{task['host']}`",
            f"- Agent: {task['agent']}",
            f"- Status: {task['status']}",
            (
                f"- Priority: {task['severity']} (CVSS v3.1 base {task['risk_score']}/10)"
                if task.get("cvss_vector")
                else f"- Priority: {task['severity']} (heuristic {task['risk_score']}/4)"
            ),
            *([f"- CVSS vector: `{task['cvss_vector']}`"] if task.get("cvss_vector") else []),
            *([f"- Optional local AI draft: {safe_text(task['ai_assistance']['review_summary'])}"] if task.get("ai_assistance") else []),
            f"- Evidence: {safe_text(task['evidence'])}",
            *([f"- Reviewer notes: {safe_text(task['analyst_notes'])}"] if task["analyst_notes"] else []),
            f"- Review: {safe_text(task['review_steps'])}",
            f"- Suggested regression test: {safe_text(task['test_case'])}",
            f"- Remediation guidance: {safe_text(task['remediation'])}",
            "",
        ])
    if not plan["tasks"]:
        lines.append("No observations recorded.")
    return "\n".join(lines)


def validate_scope(host: str, scope_hosts: list[str]) -> bool:
    return host in scope_hosts
