import sqlite3
from pathlib import Path

import pytest

import config
from core import db


@pytest.fixture
def tmp_db(tmp_path, monkeypatch):
    """Point config at a throwaway DB + report dir and initialise the schema."""
    db_path = tmp_path / "findings.db"
    report_dir = tmp_path / "reports"
    monkeypatch.setattr(config, "DB_PATH", db_path)
    monkeypatch.setattr(config, "REPORT_DIR", report_dir)
    db.init_db()
    return db_path


@pytest.fixture
def legacy_db(tmp_path, monkeypatch):
    """A pre-migration findings table (no confidence/cwe/cvss, with duplicates)."""
    db_path = tmp_path / "findings.db"
    monkeypatch.setattr(config, "DB_PATH", db_path)
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            engagement_id TEXT, type TEXT, severity TEXT, target_addr TEXT,
            description TEXT, remediation TEXT, evidence TEXT, pcap_path TEXT,
            timestamp TEXT
        );
        """
    )
    for _ in range(2):  # two identical rows -> must collapse to one on migrate
        conn.execute(
            "INSERT INTO findings (engagement_id, type, severity, target_addr, "
            "description, remediation, evidence, pcap_path, timestamp) "
            "VALUES ('E1','cve_match','high','testdev-01','dup','fix','{}',NULL,'t')"
        )
    conn.commit()
    conn.close()
    return db_path
