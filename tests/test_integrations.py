import json

import pytest

from app.integrations import parse_report


def test_zap_json_report_is_normalized_to_unverified_observation():
    report = {
        "site": [{
            "@name": "https://app.example.test",
            "alerts": [{
                "name": "Missing Content Security Policy Header",
                "riskdesc": "Medium (Medium)",
                "desc": "Review the header configuration.",
                "solution": "Configure a policy appropriate for the app.",
                "instances": [{"uri": "https://app.example.test/account", "method": "GET"}],
            }],
        }]
    }
    findings = parse_report("zap", json.dumps(report).encode())
    assert len(findings) == 1
    assert findings[0].host == "app.example.test"
    assert findings[0].kind == "missing_security_headers"
    assert "OWASP ZAP reported" in findings[0].evidence


def test_zap_report_groups_repeated_instances_for_same_alert():
    report = {
        "site": [{
            "@name": "https://app.example.test",
            "alerts": [{
                "name": "Missing Content Security Policy Header",
                "riskdesc": "Medium",
                "desc": "Review the header configuration.",
                "instances": [
                    {"uri": "https://app.example.test/one"},
                    {"uri": "https://app.example.test/two"},
                ],
            }],
        }]
    }
    findings = parse_report("zap", json.dumps(report).encode())
    assert len(findings) == 1
    assert "/one" in findings[0].evidence
    assert "/two" in findings[0].evidence


def test_burp_xml_report_normalizes_host_and_preserves_remediation():
    report = b"""<?xml version="1.0"?>
    <issues><issue><name>Authentication review</name>
    <host>https://app.example.test</host><path>/login</path>
    <severity>Information</severity><issueDetail>Review login configuration.</issueDetail>
    <remediationDetail>Use defense in depth.</remediationDetail></issue></issues>"""
    findings = parse_report("burp", report)
    assert findings[0].host == "app.example.test"
    assert findings[0].kind == "authentication_review"
    assert findings[0].remediation == "Use defense in depth."


def test_scanner_report_rejects_xml_entity_expansion():
    report = b"""<?xml version="1.0"?>
    <!DOCTYPE issues [<!ENTITY x "expansion">]>
    <issues><issue><name>&x;</name></issue></issues>"""
    with pytest.raises(Exception):
        parse_report("burp", report)


def test_scanner_report_size_is_limited():
    with pytest.raises(ValueError, match="2 MiB"):
        parse_report("zap", b" " * (2 * 1024 * 1024 + 1))
