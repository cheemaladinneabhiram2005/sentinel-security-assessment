# Sentinel Security Assessment Workspace

Sentinel is a local, authorization-first workspace for organizing and documenting web/API security reviews. It includes a FastAPI backend, a browser dashboard, a SQLite store, a LangGraph specialist workflow, optional local-model assistance, saved-report imports, CVSS scoring, review tracking, an audit trail, and Markdown report export.

## What this project does

- Records an explicit engagement attestation and exact hostname/IP scope. URLs and wildcard scope are rejected.
- Registers assets and analyst-provided technology/context notes without network discovery.
- Runs the Recon, Web Architecture, Authentication, Access Control, API Security, SQL Injection Analysis, XSS Analysis, Validation, Risk Scoring, and Remediation stages as an actual LangGraph workflow over registered assets and supplied evidence.
- Optionally asks a local Ollama model for short review/remediation drafts. This is off by default, is enabled per plan request, and only permits an Ollama endpoint on loopback.
- Imports existing Burp issue XML or OWASP ZAP JSON reports. Imported entries must match registered assets and exact authorized hosts; imports are untrusted evidence, not verified findings.
- Groups repeated scanner alert instances and suppresses byte-identical repeat imports for the same assessment to reduce duplicate triage.
- Accepts optional analyst-supplied CVSS v3.1 base vectors and calculates their base score. Without a vector, tasks use clearly labeled internal triage heuristics instead.
- Supports a manual review lifecycle: unreviewed, confirmed, false positive, accepted, remediated.
- Records assessment, asset, observation, and review-status changes in an audit log and exports Markdown reports.
- Provides a responsive dashboard at `/` and interactive API docs at `/docs`.

Without local AI enabled, the specialist workflow is deterministic LangGraph orchestration and curated rules—not a claim that a model found a vulnerability. Local AI output is explicitly marked unverified and must be reviewed. Scanner report parsers only import reports already created by the operator.

## Deliberate safety boundaries

This application does not crawl targets, send HTTP requests to assessment hosts, launch Burp/ZAP scans, use Playwright against targets, attempt credentials, generate exploit payloads, or autonomously validate vulnerabilities. SQL injection and XSS stages produce code/configuration review guidance only. The validation stage is deliberately manual. Playwright is appropriate for browser tests of Sentinel's own dashboard; it is not an autonomous target-testing feature.

The `authorized` checkbox/field is an operator attestation, not proof of permission. This starter is not suitable for public deployment: it does not implement user login, tenant separation, or role-based access control. Run it on a trusted local machine only until those controls are added.

The workflow is organized around the [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) and [OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0x00-header/); it is not a substitute for following the full guides.

## Run locally

Requirements: Python 3.11+.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000`. Data is stored in `sentinel.sqlite3` in the current directory; override this with `SENTINEL_DATABASE`.

### Start from VS Code

After installing the project dependencies above, press **F5** and choose **Launch Sentinel Dashboard**. The pre-launch task starts the API on `127.0.0.1:8000`, shows startup logs in a dedicated VS Code Terminal, waits for Uvicorn's ready message, and then opens the dashboard. The task uses the workspace `.venv`; if startup fails, check the **Terminal** panel for the Python/Uvicorn error.

### Optional local AI

Install Ollama separately, download a local model (for example `ollama pull llama3.2`), and leave its API on `127.0.0.1:11434`. Select **Plan with local AI** in the dashboard or call:

```powershell
Invoke-RestMethod -Method Post "http://127.0.0.1:8000/assessments/<id>/plan?use_local_ai=true"
```

The model receives analyst-supplied inventory and, when present, observation category/title/evidence to draft an inventory summary and review/remediation notes. It does not receive scanner credentials or contact an assessment target. Do not put secrets or personal data in the assessment. To choose another local model, set `SENTINEL_OLLAMA_MODEL`; to choose a local endpoint, set `SENTINEL_OLLAMA_URL` to a loopback HTTP URL. Remote Ollama endpoints are rejected.

## Run with Docker

Docker Compose exposes the application on loopback only and persists SQLite data in a named volume:

```powershell
docker compose up --build
```

Then open `http://127.0.0.1:8000`. Stop with `Ctrl+C`; remove the container with `docker compose down`. Preserve assessment data by keeping the `sentinel-data` volume.

## Workflow

1. Create an assessment and attest authorization for each exact hostname/IP.
2. Register each in-scope asset.
3. Add a concise observation and evidence summary. Do not enter credentials, tokens, personal data, or other secrets.
4. Review the generated tasks and record status/notes as an authorized analyst. `confirmed` means an analyst marked it confirmed; it does not mean Sentinel validated it.
5. Download the Markdown report for remediation tracking.

Example assessment:

```json
{
  "name": "Staging review",
  "authorized": true,
  "scope_hosts": ["staging.example.test"],
  "description": "Approved staging assessment"
}
```

Observation kinds: `missing_security_headers`, `authentication_review`, `access_control_review`, `api_configuration_review`, `input_handling_review`, `manual_observation`. Optionally provide a complete CVSS v3.1 base vector such as `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`; the app calculates the base score and severity. It does not calculate temporal or environmental scores.

To import existing reports, register every report host as an asset first, then use the dashboard import form or `POST /assessments/{id}/imports/burp` (Burp XML) and `POST /assessments/{id}/imports/zap` (ZAP JSON). Reports are size-limited to 2 MiB.

## API

- `GET /health`
- `GET /` — browser dashboard
- `POST /assessments`, `GET /assessments`, `GET /assessments/{id}`
- `POST /assessments/{id}/assets`
- `POST /assessments/{id}/observations`
- `POST /assessments/{id}/plan`
- `POST /assessments/{id}/plan?use_local_ai=true` — opt-in local Ollama drafts
- `POST /assessments/{id}/imports/burp` and `/imports/zap` — import existing reports; does not launch a scanner
- `PUT /assessments/{id}/observations/{observation_id}/review`
- `GET /assessments/{id}/audit`
- `GET /assessments/{id}/report` — downloadable Markdown
- `GET /docs` — OpenAPI interface

## Development

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

The tests cover the LangGraph stages, CVSS v3.1 base-score examples, XML/JSON import parsing, scope enforcement, dashboard delivery, review lifecycle, and report/audit output.

The optional Playwright test drives Sentinel's own dashboard against a temporary local database; it does not browse assessment targets. Install Chromium with `python -m playwright install chromium`.

## Next steps for a production/AI release

Add authentication and tenant isolation before multi-user use; add encrypted secrets management, formal database migrations, retention/backup controls, and operational monitoring before production deployment. Local AI output remains advisory and may be incorrect. Scanner imports are treated as untrusted evidence and never execute automatically. Active scanner orchestration, live browser testing, and autonomous vulnerability validation are intentionally not implemented.
