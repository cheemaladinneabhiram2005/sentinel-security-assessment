from __future__ import annotations

import sqlite3
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from app import store
from app.core import (
    AssessmentCreate,
    AssetCreate,
    ObservationCreate,
    build_markdown_report,
    build_plan,
    validate_scope,
)
from app.agents import LocalModelUnavailable, run_assessment_graph
from app.integrations import MAX_REPORT_BYTES, ScannerName, parse_report


@asynccontextmanager
async def lifespan(_: FastAPI):
    store.initialize()
    yield


app = FastAPI(
    title="Sentinel Security Assessment API",
    version="0.1.0",
    description="Authorization-first, planning-only security assessment workflow.",
    lifespan=lifespan,
)

REVIEW_STATUSES = Literal["unreviewed", "confirmed", "false_positive", "accepted", "remediated"]


class ReviewUpdate(BaseModel):
    status: REVIEW_STATUSES
    notes: str = Field(default="", max_length=2000)
    analyst: str = Field(default="operator", min_length=1, max_length=120)


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    return FileResponse(Path(__file__).parent / "static" / "index.html")


def require_assessment(assessment_id: str) -> dict[str, Any]:
    assessment = store.get_assessment(assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail="Assessment not found.")
    return assessment


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "mode": "planning_only"}


@app.post("/assessments", status_code=status.HTTP_201_CREATED)
def create_assessment(payload: AssessmentCreate) -> dict[str, Any]:
    try:
        return store.create_assessment(payload.model_dump())
    except sqlite3.Error as exc:
        raise HTTPException(status_code=500, detail="Could not save assessment.") from exc


@app.get("/assessments")
def list_assessments() -> list[dict[str, Any]]:
    return store.list_assessments()


@app.get("/assessments/{assessment_id}")
def get_assessment(assessment_id: str) -> dict[str, Any]:
    return require_assessment(assessment_id)


@app.post("/assessments/{assessment_id}/assets", status_code=status.HTTP_201_CREATED)
def add_asset(assessment_id: str, payload: AssetCreate) -> dict[str, Any]:
    assessment = require_assessment(assessment_id)
    if not validate_scope(payload.host, assessment["scope_hosts"]):
        raise HTTPException(status_code=403, detail="Host is outside the explicitly authorized scope.")
    try:
        return store.add_asset(assessment_id, payload.model_dump())
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail="An asset for this host is already registered.") from exc
    except sqlite3.Error as exc:
        raise HTTPException(status_code=500, detail="Could not save asset.") from exc


@app.post("/assessments/{assessment_id}/observations", status_code=status.HTTP_201_CREATED)
def add_observation(assessment_id: str, payload: ObservationCreate) -> dict[str, Any]:
    assessment = require_assessment(assessment_id)
    if not validate_scope(payload.host, assessment["scope_hosts"]):
        raise HTTPException(status_code=403, detail="Host is outside the explicitly authorized scope.")
    if not any(asset["host"] == payload.host for asset in assessment["assets"]):
        raise HTTPException(status_code=409, detail="Register the in-scope asset before adding observations.")
    try:
        return store.add_observation(assessment_id, payload.model_dump())
    except sqlite3.Error as exc:
        raise HTTPException(status_code=500, detail="Could not save observation.") from exc


@app.post("/assessments/{assessment_id}/plan")
def get_plan(assessment_id: str, use_local_ai: bool = False) -> dict[str, Any]:
    assessment = require_assessment(assessment_id)
    if not use_local_ai:
        return build_plan(assessment)
    try:
        return run_assessment_graph(assessment, use_local_ai=True)
    except LocalModelUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/assessments/{assessment_id}/imports/{scanner}", status_code=status.HTTP_201_CREATED)
async def import_scanner_report(
    assessment_id: str,
    scanner: ScannerName,
    request: Request,
) -> dict[str, Any]:
    assessment = require_assessment(assessment_id)
    content = bytearray()
    async for chunk in request.stream():
        if len(content) + len(chunk) > MAX_REPORT_BYTES:
            raise HTTPException(status_code=413, detail="Report exceeds the 2 MiB import limit.")
        content.extend(chunk)
    try:
        findings = parse_report(scanner, bytes(content))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    authorized_hosts = set(assessment["scope_hosts"])
    registered_hosts = {asset["host"] for asset in assessment["assets"]}
    report_hosts = {finding.host for finding in findings}
    out_of_scope = report_hosts - authorized_hosts
    if out_of_scope:
        raise HTTPException(
            status_code=403,
            detail=f"Report contains hosts outside authorized scope: {', '.join(sorted(out_of_scope))}",
        )
    unregistered = report_hosts - registered_hosts
    if unregistered:
        raise HTTPException(
            status_code=409,
            detail=f"Register report hosts as assets before importing: {', '.join(sorted(unregistered))}",
        )
    imported = []
    for finding in findings:
        evidence = finding.evidence
        if finding.remediation:
            evidence = f"{evidence} Scanner remediation suggestion: {finding.remediation}"
        imported.append({
            "host": finding.host,
            "kind": finding.kind,
            "title": finding.title,
            "severity": finding.severity,
            "evidence": evidence[:2000],
        })
    try:
        saved, duplicate_count = store.add_imported_observations(assessment_id, imported, scanner)
    except sqlite3.Error as exc:
        raise HTTPException(status_code=500, detail="Could not save imported report findings.") from exc
    return {
        "scanner": scanner,
        "imported_count": len(saved),
        "duplicate_count": duplicate_count,
        "observations": saved,
        "notice": "Imported scanner output is untrusted, unverified evidence. This endpoint did not execute a scan.",
    }


@app.put("/assessments/{assessment_id}/observations/{observation_id}/review")
def update_review(
    assessment_id: str,
    observation_id: str,
    payload: ReviewUpdate,
) -> dict[str, Any]:
    require_assessment(assessment_id)
    try:
        result = store.update_task_review(
            assessment_id,
            observation_id,
            payload.status,
            payload.notes.strip(),
            payload.analyst.strip(),
        )
    except sqlite3.Error as exc:
        raise HTTPException(status_code=500, detail="Could not save review status.") from exc
    if result is None:
        raise HTTPException(status_code=404, detail="Observation not found.")
    return result


@app.get("/assessments/{assessment_id}/report")
def download_report(assessment_id: str) -> Response:
    assessment = require_assessment(assessment_id)
    report = build_markdown_report(assessment, build_plan(assessment))
    filename = f"sentinel-assessment-{assessment_id}.md"
    return Response(
        content=report,
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/assessments/{assessment_id}/audit")
def get_audit_log(assessment_id: str) -> list[dict[str, Any]]:
    return require_assessment(assessment_id)["audit_events"]
