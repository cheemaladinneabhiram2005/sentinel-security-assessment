import json

from fastapi.testclient import TestClient

from app import agents
from app.main import app


def test_authorization_scope_and_planning_workflow(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DATABASE", str(tmp_path / "test.sqlite3"))
    with TestClient(app) as client:
        dashboard = client.get("/")
        assert dashboard.status_code == 200
        assert "Assessment workspace" in dashboard.text

        denied = client.post("/assessments", json={
            "name": "unauthorized", "authorized": False, "scope_hosts": ["example.com"],
        })
        assert denied.status_code == 422

        created = client.post("/assessments", json={
            "name": "Local review", "authorized": True, "scope_hosts": ["app.example.com"],
        })
        assert created.status_code == 201
        assessment_id = created.json()["id"]

        outside = client.post(f"/assessments/{assessment_id}/assets", json={"host": "other.example.com"})
        assert outside.status_code == 403

        asset = client.post(f"/assessments/{assessment_id}/assets", json={
            "host": "app.example.com", "asset_type": "web-application",
            "technologies": ["FastAPI"],
        })
        assert asset.status_code == 201

        observation = client.post(f"/assessments/{assessment_id}/observations", json={
            "host": "app.example.com",
            "kind": "authentication_review",
            "evidence": "Owner requested configuration review.",
        })
        assert observation.status_code == 201

        plan = client.post(f"/assessments/{assessment_id}/plan")
        assert plan.status_code == 200
        assert plan.json()["execution_mode"] == "planning_only"
        assert plan.json()["tasks"][0]["status"] == "unreviewed"
        assert plan.json()["workflow"][-3]["agent"] == "vulnerability_validation"

        observation_id = observation.json()["id"]
        review = client.put(
            f"/assessments/{assessment_id}/observations/{observation_id}/review",
            json={"status": "false_positive", "notes": "Reviewed against approved architecture."},
        )
        assert review.status_code == 200
        updated_plan = client.post(f"/assessments/{assessment_id}/plan").json()
        assert updated_plan["tasks"][0]["status"] == "false_positive"
        assert updated_plan["tasks"][0]["analyst_notes"] == "Reviewed against approved architecture."

        report = client.get(f"/assessments/{assessment_id}/report")
        assert report.status_code == 200
        assert "CVSS values are base scores" in report.text
        assert "Reviewed against approved architecture." in report.text

        audit = client.get(f"/assessments/{assessment_id}/audit")
        assert audit.status_code == 200
        assert len(audit.json()) == 4
        assert audit.json()[-1]["event_type"] == "review.updated"

        missing_review = client.put(
            f"/assessments/{assessment_id}/observations/not-an-observation/review",
            json={"status": "confirmed"},
        )
        assert missing_review.status_code == 404


def test_observation_review_rejects_unknown_status(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DATABASE", str(tmp_path / "test-invalid-review.sqlite3"))
    with TestClient(app) as client:
        assessment = client.post("/assessments", json={
            "name": "Status validation",
            "authorized": True,
            "scope_hosts": ["app.example.test"],
        }).json()
        client.post(f"/assessments/{assessment['id']}/assets", json={"host": "app.example.test"})
        observation = client.post(f"/assessments/{assessment['id']}/observations", json={
            "host": "app.example.test",
            "kind": "manual_observation",
            "evidence": "Review requested.",
        }).json()
        response = client.put(
            f"/assessments/{assessment['id']}/observations/{observation['id']}/review",
            json={"status": "automated_exploit"},
        )
        assert response.status_code == 422


def test_zap_import_requires_registered_in_scope_host(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DATABASE", str(tmp_path / "test-import.sqlite3"))
    with TestClient(app) as client:
        assessment = client.post("/assessments", json={
            "name": "Scanner import",
            "authorized": True,
            "scope_hosts": ["app.example.test"],
        }).json()
        client.post(f"/assessments/{assessment['id']}/assets", json={"host": "app.example.test"})
        report = {
            "site": [{
                "@name": "https://app.example.test",
                "alerts": [{
                    "name": "Missing Content Security Policy Header",
                    "riskdesc": "Medium",
                    "desc": "Review supplied header evidence.",
                    "solution": "Set a suitable policy.",
                    "instances": [{"uri": "https://app.example.test/"}],
                }],
            }]
        }
        response = client.post(
            f"/assessments/{assessment['id']}/imports/zap",
            content=json.dumps(report).encode(),
            headers={"Content-Type": "application/json"},
        )
        assert response.status_code == 201
        imported = response.json()
        assert imported["imported_count"] == 1
        assert imported["observations"][0]["source"] == "zap"
        assert imported["observations"][0]["review_status"] == "unreviewed"
        assert "Scanner remediation suggestion" in imported["observations"][0]["evidence"]

        repeated = client.post(
            f"/assessments/{assessment['id']}/imports/zap",
            content=json.dumps({
                "site": [{
                    "@name": "https://app.example.test",
                    "alerts": [{
                        "name": "Missing Content Security Policy Header",
                        "riskdesc": "Medium",
                        "desc": "Review supplied header evidence.",
                        "solution": "Set a suitable policy.",
                        "instances": [{"uri": "https://app.example.test/"}],
                    }],
                }]
            }).encode(),
            headers={"Content-Type": "application/json"},
        )
        assert repeated.json()["imported_count"] == 0
        assert repeated.json()["duplicate_count"] == 1

        report["site"][0]["alerts"][0]["instances"][0]["uri"] = "https://outside.example.test/"
        denied = client.post(
            f"/assessments/{assessment['id']}/imports/zap",
            content=json.dumps(report).encode(),
            headers={"Content-Type": "application/json"},
        )
        assert denied.status_code == 403


def test_import_rejects_malformed_burp_xml_with_client_error(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DATABASE", str(tmp_path / "test-malformed-burp.sqlite3"))
    with TestClient(app) as client:
        assessment = client.post("/assessments", json={
            "name": "Malformed report", "authorized": True, "scope_hosts": ["app.example.test"],
        }).json()
        response = client.post(
            f"/assessments/{assessment['id']}/imports/burp",
            content=b"<issues><issue>",
            headers={"Content-Type": "application/xml"},
        )
        assert response.status_code == 422


def test_cvss_vector_flows_to_plan_and_uses_cvss_not_heuristic(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DATABASE", str(tmp_path / "test-cvss.sqlite3"))
    with TestClient(app) as client:
        assessment = client.post("/assessments", json={
            "name": "CVSS review", "authorized": True, "scope_hosts": ["app.example.test"],
        }).json()
        client.post(f"/assessments/{assessment['id']}/assets", json={"host": "app.example.test"})
        observation = client.post(f"/assessments/{assessment['id']}/observations", json={
            "host": "app.example.test",
            "kind": "manual_observation",
            "evidence": "Analyst supplied a CVSS vector for triage.",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        })
        assert observation.status_code == 201
        plan = client.post(f"/assessments/{assessment['id']}/plan").json()
        assert plan["tasks"][0]["risk_score"] == 9.8
        assert plan["tasks"][0]["severity"] == "critical"
        assert "CVSS v3.1 base" in plan["tasks"][0]["score_type"]


def test_local_ai_refuses_non_loopback_endpoint(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DATABASE", str(tmp_path / "test-ai-endpoint.sqlite3"))
    monkeypatch.setenv("SENTINEL_OLLAMA_URL", "http://example.test:11434")
    with TestClient(app) as client:
        assessment = client.post("/assessments", json={
            "name": "Local model guard", "authorized": True, "scope_hosts": ["app.example.test"],
        }).json()
        response = client.post(
            f"/assessments/{assessment['id']}/plan?use_local_ai=true",
        )
        assert response.status_code == 503
        assert "loopback" in response.json()["detail"]


def test_local_ai_uses_schema_checked_local_drafts(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DATABASE", str(tmp_path / "test-ai-drafts.sqlite3"))
    monkeypatch.delenv("SENTINEL_OLLAMA_URL", raising=False)

    class FakeResponse:
        def __init__(self, value):
            self.value = value

        def raise_for_status(self):
            return None

        def json(self):
            return {"response": json.dumps(self.value)}

    class FakeClient:
        def __init__(self, timeout):
            assert timeout == 45

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def post(self, url, json):
            assert url == "http://127.0.0.1:11434/api/generate"
            assert json["stream"] is False
            assert json["options"]["temperature"] == 0
            properties = json["format"]["properties"]
            if "review_questions" in properties:
                return FakeResponse({
                    "summary": "The supplied inventory lists a web application.",
                    "review_questions": ["Which owner maintains the registered app?"],
                })
            return FakeResponse({
                "review_summary": "Review the supplied configuration evidence.",
                "remediation_summary": "Apply the recommended server-side configuration.",
            })

    monkeypatch.setattr(agents.httpx, "Client", FakeClient)
    with TestClient(app) as client:
        assessment = client.post("/assessments", json={
            "name": "Local model drafts", "authorized": True, "scope_hosts": ["app.example.test"],
        }).json()
        client.post(f"/assessments/{assessment['id']}/assets", json={"host": "app.example.test"})
        client.post(f"/assessments/{assessment['id']}/observations", json={
            "host": "app.example.test",
            "kind": "manual_observation",
            "evidence": "Analyst-provided configuration note.",
        })
        plan = client.post(f"/assessments/{assessment['id']}/plan?use_local_ai=true")
        assert plan.status_code == 200
        assert plan.json()["ai_assistance"] == "local_ollama"
        assert plan.json()["attack_surface_map"]["ai_summary"]["summary"]
        advice = plan.json()["tasks"][0]["ai_assistance"]
        assert advice["verified"] is False
        assert advice["provider"] == "local_ollama"
