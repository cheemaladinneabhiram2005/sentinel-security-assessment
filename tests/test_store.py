import sqlite3

from app import store


def test_initialize_migrates_existing_observations_without_data_loss(tmp_path, monkeypatch):
    database = tmp_path / "legacy.sqlite3"
    monkeypatch.setenv("SENTINEL_DATABASE", str(database))
    with sqlite3.connect(database) as db:
        db.executescript("""
            CREATE TABLE assessments (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                scope_hosts TEXT NOT NULL,
                authorized INTEGER NOT NULL CHECK (authorized = 1),
                created_at TEXT NOT NULL
            );
            CREATE TABLE assets (
                id TEXT PRIMARY KEY,
                assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
                host TEXT NOT NULL,
                asset_type TEXT NOT NULL,
                technologies TEXT NOT NULL,
                notes TEXT NOT NULL,
                UNIQUE(assessment_id, host)
            );
            CREATE TABLE observations (
                id TEXT PRIMARY KEY,
                assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
                host TEXT NOT NULL,
                kind TEXT NOT NULL,
                evidence TEXT NOT NULL,
                analyst TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            INSERT INTO assessments VALUES
                ('legacy', 'Legacy assessment', '', '[\"app.example.test\"]', 1, '2026-01-01');
            INSERT INTO assets VALUES
                ('asset', 'legacy', 'app.example.test', 'web', '[]', '');
            INSERT INTO observations VALUES
                ('observation', 'legacy', 'app.example.test', 'manual_observation',
                 'Existing evidence', 'operator', '2026-01-01');
        """)

    store.initialize()
    assessment = store.get_assessment("legacy")
    assert assessment is not None
    assert assessment["observations"][0]["evidence"] == "Existing evidence"
    assert assessment["observations"][0]["source"] == "analyst"
    assert assessment["observations"][0]["review_status"] == "unreviewed"
    assert assessment["audit_events"] == []
