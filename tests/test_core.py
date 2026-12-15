from app.core import (
    AssessmentCreate,
    build_markdown_report,
    build_plan,
    heuristic_score,
    normalize_host,
)


def test_scope_hosts_are_normalized_and_deduplicated():
    assessment = AssessmentCreate(
        name="  test  ",
        authorized=True,
        scope_hosts=["Example.COM.", "example.com"],
    )
    assert assessment.name == "test"
    assert assessment.scope_hosts == ["example.com"]


def test_scope_rejects_urls_and_wildcards():
    for host in ("https://example.com", "*.example.com", "example.com/path"):
        try:
            normalize_host(host)
        except ValueError:
            pass
        else:
            raise AssertionError(f"Expected invalid scope host: {host}")


def test_scope_accepts_normalized_ipv6_addresses():
    assert normalize_host("2001:0DB8:0:0::1") == "2001:db8::1"


def test_assessment_requires_explicit_authorization():
    try:
        AssessmentCreate(name="test", authorized=False, scope_hosts=["example.com"])
    except ValueError as exc:
        assert "Explicit authorization" in str(exc)
    else:
        raise AssertionError("Unauthorized assessment was accepted.")


def test_plan_marks_hypotheses_unverified_and_planning_only():
    result = build_plan({
        "id": "assessment",
        "assets": [{"host": "example.com", "asset_type": "api"}],
        "observations": [{
            "id": "observation",
            "host": "example.com",
            "kind": "input_handling_review",
            "evidence": "Analyst requested code review.",
        }],
    })
    assert result["execution_mode"] == "planning_only"
    assert result["tasks"][0]["status"] == "unreviewed"
    assert result["tasks"][0]["source"] == "analyst_supplied_observation"
    assert result["tasks"][0]["agents"] == ["sql_injection_analysis", "xss_analysis"]
    assert "code review" in result["tasks"][0]["review_steps"].lower()
    assert "rather than payload testing" in result["tasks"][0]["review_steps"].lower()


def test_risk_score_has_bounded_severity():
    assert heuristic_score(4, 4) == (4.0, "high")
    assert heuristic_score(2, 2) == (1.0, "low")


def test_graph_has_distinct_workflow_results_for_all_agents():
    plan = build_plan({
        "id": "assessment",
        "assets": [{"host": "example.com", "asset_type": "api"}],
        "observations": [
            {
                "id": "input",
                "host": "example.com",
                "kind": "input_handling_review",
                "evidence": "Analyst supplied a code review note.",
            },
            {
                "id": "headers",
                "host": "example.com",
                "kind": "missing_security_headers",
                "evidence": "Response headers recorded by the analyst.",
            },
        ],
    })
    assert len(plan["workflow"]) == 10
    assert {stage["agent"] for stage in plan["workflow"]} == set(plan["agents"])
    assert plan["workflow"][7]["status"] == "manual_only"
    assert plan["tasks"][0]["agents"] == ["sql_injection_analysis", "xss_analysis"]
    assert plan["attack_surface_map"]["assets"][0]["host"] == "example.com"
    assert plan["attack_surface_map"]["verified"] is False


def test_report_escapes_untrusted_markdown_evidence():
    plan = build_plan({
        "id": "assessment",
        "assets": [{"host": "example.com", "asset_type": "api", "technologies": []}],
        "observations": [{
            "id": "observation",
            "host": "example.com",
            "kind": "manual_observation",
            "evidence": "# Injected heading\n<script>alert(1)</script>",
        }],
    })
    report = build_markdown_report({
        "id": "assessment",
        "name": "Review",
        "created_at": "today",
        "scope_hosts": ["example.com"],
        "assets": [{"host": "example.com", "asset_type": "api", "technologies": []}],
    }, plan)
    assert r"\# Injected heading<br>" in report
    assert "&lt;script&gt;" in report
    assert "\n## Injected heading" not in report
