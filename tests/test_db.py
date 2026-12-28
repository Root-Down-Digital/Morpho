"""Tests for findings persistence: idempotency, severity ordering, migration.
Sources: test_db.py.sources."""

import sqlite3

from core import db
from core.models import Finding


def _finding(ftype="cve_match", sev="high", addr="testdev-01", desc="d",
             conf=None, cwe=None, cvss=None):
    return Finding(
        type=ftype, severity=sev, target_addr=addr, description=desc,
        remediation="fix it", engagement_id="ENG1",
        confidence=conf, cwe=cwe, cvss_score=cvss,
    )


def test_insert_is_idempotent(tmp_db):
    db.insert_finding(_finding(desc="same"))
    db.insert_finding(_finding(desc="same"))
    rows = db.get_findings("ENG1")
    assert len(rows) == 1


def test_distinct_findings_coexist(tmp_db):
    db.insert_finding(_finding(desc="first"))
    db.insert_finding(_finding(desc="second"))
    assert len(db.get_findings("ENG1")) == 2


def test_get_findings_sorted_by_severity(tmp_db):
    db.insert_finding(_finding(sev="info", desc="i"))
    db.insert_finding(_finding(sev="critical", desc="c"))
    db.insert_finding(_finding(sev="medium", desc="m"))
    sevs = [r["severity"] for r in db.get_findings("ENG1")]
    assert sevs == ["critical", "medium", "info"]


def test_new_columns_persist(tmp_db):
    db.insert_finding(_finding(conf="confirmed", cwe="CWE-306", cvss=9.8, desc="x"))
    row = db.get_findings("ENG1")[0]
    assert row["confidence"] == "confirmed"
    assert row["cwe"] == "CWE-306"
    assert row["cvss_score"] == 9.8


def test_migration_from_legacy_schema(legacy_db):
    db.init_db()  # must add columns, collapse the 2 duplicate rows, add index
    cols = {r[1] for r in sqlite3.connect(str(legacy_db)).execute(
        "PRAGMA table_info(findings)")}
    assert {"confidence", "cwe", "cvss_score"} <= cols
    assert len(db.get_findings("E1")) == 1


def test_finding_rejects_bad_confidence():
    import pytest
    with pytest.raises(ValueError):
        _finding(conf="definitely")
