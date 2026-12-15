from __future__ import annotations

import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any


def database_path() -> str:
    return os.environ.get("SENTINEL_DATABASE", "sentinel.sqlite3")


def connect() -> sqlite3.Connection:
    connection = sqlite3.connect(database_path())
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize() -> None:
    with connect() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS assessments (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                scope_hosts TEXT NOT NULL,
                authorized INTEGER NOT NULL CHECK (authorized = 1),
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS assets (
                id TEXT PRIMARY KEY,
                assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
                host TEXT NOT NULL,
                asset_type TEXT NOT NULL,
                technologies TEXT NOT NULL,
                notes TEXT NOT NULL,
                UNIQUE(assessment_id, host)
            );
            CREATE TABLE IF NOT EXISTS observations (
                id TEXT PRIMARY KEY,
                assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
                host TEXT NOT NULL,
                kind TEXT NOT NULL,
                evidence TEXT NOT NULL,
                analyst TEXT NOT NULL,
                created_at TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT 'analyst',
                cvss_vector TEXT
            );
            CREATE TABLE IF NOT EXISTS task_reviews (
                observation_id TEXT PRIMARY KEY REFERENCES observations(id) ON DELETE CASCADE,
                status TEXT NOT NULL DEFAULT 'unreviewed'
                    CHECK (status IN ('unreviewed', 'confirmed', 'false_positive', 'accepted', 'remediated')),
                notes TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                id TEXT PRIMARY KEY,
                assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
                event_type TEXT NOT NULL,
                subject_id TEXT NOT NULL,
                details TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
        """)
        columns = {
            row["name"] for row in db.execute("PRAGMA table_info(observations)").fetchall()
        }
        if "source" not in columns:
            db.execute("ALTER TABLE observations ADD COLUMN source TEXT NOT NULL DEFAULT 'analyst'")
        if "cvss_vector" not in columns:
            db.execute("ALTER TABLE observations ADD COLUMN cvss_vector TEXT")


def _json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True)


def create_assessment(data: dict[str, Any]) -> dict[str, Any]:
    assessment_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()
    with connect() as db:
        db.execute(
            "INSERT INTO assessments VALUES (?, ?, ?, ?, 1, ?)",
            (assessment_id, data["name"], data["description"], _json(data["scope_hosts"]), created_at),
        )
        _audit(db, assessment_id, "assessment.created", assessment_id, {
            "scope_hosts": data["scope_hosts"],
        })
    return get_assessment(assessment_id)


def add_asset(assessment_id: str, data: dict[str, Any]) -> dict[str, Any]:
    asset_id = str(uuid.uuid4())
    with connect() as db:
        db.execute(
            "INSERT INTO assets VALUES (?, ?, ?, ?, ?, ?)",
            (asset_id, assessment_id, data["host"], data["asset_type"], _json(data["technologies"]), data["notes"]),
        )
        _audit(db, assessment_id, "asset.created", asset_id, {"host": data["host"]})
    return next(asset for asset in get_assessment(assessment_id)["assets"] if asset["id"] == asset_id)


def add_observation(assessment_id: str, data: dict[str, Any]) -> dict[str, Any]:
    observation_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()
    with connect() as db:
        db.execute(
            """INSERT INTO observations
               (id, assessment_id, host, kind, evidence, analyst, created_at, source, cvss_vector)
               VALUES (?, ?, ?, ?, ?, ?, ?, 'analyst', ?)""",
            (
                observation_id, assessment_id, data["host"], data["kind"],
                data["evidence"], data["analyst"], created_at, data.get("cvss_vector"),
            ),
        )
        db.execute(
            "INSERT INTO task_reviews (observation_id, updated_at) VALUES (?, ?)",
            (observation_id, created_at),
        )
        _audit(db, assessment_id, "observation.created", observation_id, {"analyst": data["analyst"]})
    return next(item for item in get_assessment(assessment_id)["observations"] if item["id"] == observation_id)


def add_imported_observations(
    assessment_id: str,
    findings: list[dict[str, Any]],
    scanner: str,
) -> tuple[list[dict[str, Any]], int]:
    created_at = datetime.now(timezone.utc).isoformat()
    ids: list[str] = []
    duplicate_count = 0
    with connect() as db:
        for finding in findings:
            existing = db.execute(
                """SELECT id FROM observations
                   WHERE assessment_id = ? AND host = ? AND kind = ? AND evidence = ? AND source = ?""",
                (assessment_id, finding["host"], finding["kind"], finding["evidence"], scanner),
            ).fetchone()
            if existing is not None:
                duplicate_count += 1
                continue
            observation_id = str(uuid.uuid4())
            ids.append(observation_id)
            db.execute(
                """INSERT INTO observations
                   (id, assessment_id, host, kind, evidence, analyst, created_at, source, cvss_vector)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)""",
                (
                    observation_id, assessment_id, finding["host"], finding["kind"],
                    finding["evidence"], f"{scanner}_import", created_at, scanner,
                ),
            )
            db.execute(
                "INSERT INTO task_reviews (observation_id, updated_at) VALUES (?, ?)",
                (observation_id, created_at),
            )
            _audit(db, assessment_id, "scanner_report.imported_finding", observation_id, {
                "scanner": scanner,
                "title": finding["title"],
                "reported_severity": finding["severity"],
            })
        _audit(db, assessment_id, "scanner_report.imported", assessment_id, {
            "scanner": scanner,
            "finding_count": len(ids),
            "duplicate_count": duplicate_count,
        })
    assessment = get_assessment(assessment_id)
    if assessment is None:
        raise RuntimeError("Assessment disappeared after importing report findings.")
    findings_by_id = {item["id"]: item for item in assessment["observations"]}
    return [findings_by_id[observation_id] for observation_id in ids], duplicate_count


def _audit(
    db: sqlite3.Connection,
    assessment_id: str,
    event_type: str,
    subject_id: str,
    details: dict[str, Any],
) -> None:
    db.execute(
        "INSERT INTO audit_events VALUES (?, ?, ?, ?, ?, ?)",
        (str(uuid.uuid4()), assessment_id, event_type, subject_id, _json(details), datetime.now(timezone.utc).isoformat()),
    )


def update_task_review(
    assessment_id: str,
    observation_id: str,
    status: str,
    notes: str,
    analyst: str,
) -> dict[str, Any] | None:
    with connect() as db:
        row = db.execute(
            """SELECT id FROM observations
               WHERE id = ? AND assessment_id = ?""",
            (observation_id, assessment_id),
        ).fetchone()
        if row is None:
            return None
        previous = db.execute(
            "SELECT status, notes FROM task_reviews WHERE observation_id = ?", (observation_id,)
        ).fetchone()
        updated_at = datetime.now(timezone.utc).isoformat()
        db.execute(
            """INSERT INTO task_reviews (observation_id, status, notes, updated_at)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(observation_id) DO UPDATE SET
                   status = excluded.status, notes = excluded.notes, updated_at = excluded.updated_at""",
            (observation_id, status, notes, updated_at),
        )
        _audit(db, assessment_id, "review.updated", observation_id, {
            "analyst": analyst,
            "previous_status": previous["status"] if previous else "unreviewed",
            "status": status,
        })
    return next(
        item for item in get_assessment(assessment_id)["observations"] if item["id"] == observation_id
    )


def get_assessment(assessment_id: str) -> dict[str, Any] | None:
    with connect() as db:
        row = db.execute("SELECT * FROM assessments WHERE id = ?", (assessment_id,)).fetchone()
        if row is None:
            return None
        assets = db.execute(
            "SELECT * FROM assets WHERE assessment_id = ? ORDER BY host", (assessment_id,)
        ).fetchall()
        observations = db.execute(
            """SELECT o.*, COALESCE(r.status, 'unreviewed') AS review_status,
                      COALESCE(r.notes, '') AS review_notes,
                      r.updated_at AS reviewed_at
               FROM observations o
               LEFT JOIN task_reviews r ON r.observation_id = o.id
               WHERE o.assessment_id = ? ORDER BY o.created_at""",
            (assessment_id,),
        ).fetchall()
        audit_events = db.execute(
            "SELECT * FROM audit_events WHERE assessment_id = ? ORDER BY created_at", (assessment_id,)
        ).fetchall()
    result = dict(row)
    result["scope_hosts"] = json.loads(result["scope_hosts"])
    result["authorized"] = bool(result["authorized"])
    result["assets"] = [
        {**dict(asset), "technologies": json.loads(asset["technologies"])} for asset in assets
    ]
    result["observations"] = [dict(item) for item in observations]
    result["audit_events"] = [
        {**dict(item), "details": json.loads(item["details"])} for item in audit_events
    ]
    return result


def list_assessments() -> list[dict[str, Any]]:
    with connect() as db:
        rows = db.execute("SELECT id FROM assessments ORDER BY created_at DESC").fetchall()
    return [get_assessment(row["id"]) for row in rows]
