"""Tests for the three report generators. Sources: test_reports.py.sources."""

import json

from core import db
from core.models import Finding, Target
from output import markdown_report, json_report, sarif_report


def _seed():
    db.upsert_engagement("ENG1", "Lab", "Bench")
    db.upsert_target(Target(
        bd_address="testdev-01", address_type="public", adv_type="ADV_IND",
        name="LabLock", device_class="access_control", connectable=True,
        risk_score=9, rssi_avg=-55.0, engagement_id="ENG1",
    ))
    # confirmed, no CVE
    db.insert_finding(Finding(
        type="ble_connection_hijacked", severity="critical",
        target_addr="testdev-01", description="Hijacked live connection",
        remediation="Require encryption", engagement_id="ENG1",
    ))
    # potential, with CVE (heuristic)
    db.insert_finding(Finding(
        type="cve_match", severity="high", target_addr="testdev-01",
        description="Legacy pairing observed", remediation="Enable LESC",
        evidence={"cve": "CVE-2020-26558"}, engagement_id="ENG1",
    ))


def test_markdown_report(tmp_db):
    _seed()
    path = markdown_report.generate("ENG1", "Lab", "Bench")
    text = path.read_text()
    assert "# Wireless Red Team Report" in text
    assert "## Executive Summary" in text
    assert "[CONFIRMED]" in text
    assert "[POTENTIAL]" in text
    assert "(nominal)" in text
    assert "CVE-2020-26558" in text


def test_json_report(tmp_db):
    _seed()
    path = json_report.generate("ENG1", "Lab", "Bench")
    doc = json.loads(path.read_text())
    f0 = doc["findings"][0]
    for key in ("confidence", "cwe", "cvss_score", "cvss_band", "cvss_nominal", "cve"):
        assert key in f0
    # findings sorted critical first
    assert doc["findings"][0]["severity"] == "critical"


def test_sarif_report(tmp_db):
    _seed()
    path = sarif_report.generate("ENG1", "Lab", "Bench")
    doc = json.loads(path.read_text())
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert len(run["results"]) == 2
    assert all("security-severity" in r["properties"] for r in run["tool"]["driver"]["rules"])
    assert {r["properties"]["confidence"] for r in run["results"]} == {"confirmed", "potential"}
