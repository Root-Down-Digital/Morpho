"""Tests for the triage enrichment layer. Sources: test_triage.py.sources."""

import json

from core import triage


def test_confidence_classes():
    assert triage.confidence("cve_match") == "potential"
    assert triage.confidence("ble_connection_hijacked") == "confirmed"
    assert triage.confidence("ble_hijack_attempted") == "likely"
    assert triage.confidence("some_future_type") == "likely"


def test_severity_rank_order():
    ranks = [triage.severity_rank(s) for s in ("critical", "high", "medium", "low", "info")]
    assert ranks == sorted(ranks) == [0, 1, 2, 3, 4]
    assert triage.severity_rank("bogus") == 99


def test_nominal_cvss_bands():
    score, band = triage.nominal_cvss("critical")
    assert 9.0 <= score <= 10.0 and "Critical" in band
    assert triage.nominal_cvss("info") == (0.0, "0.0 None")


def test_cwe_by_type_and_cve_override():
    assert triage.cwe_for("mousejack_keystroke_injection") == "CWE-306"
    assert triage.cwe_for("cve_match", "CVE-2017-0781") == "CWE-787"
    assert triage.cwe_for("totally_unknown_type") == ""


def test_enrich_reads_cve_from_json_evidence():
    finding = {
        "type": "cve_match",
        "severity": "high",
        "evidence": json.dumps({"cve": "CVE-2019-9506"}),
    }
    meta = triage.enrich(finding)
    assert meta["cve"] == "CVE-2019-9506"
    assert meta["confidence"] == "potential"
    assert meta["cwe"] == "CWE-326"
    assert 7.0 <= meta["cvss_score"] <= 8.9


def test_enrich_handles_dict_evidence():
    meta = triage.enrich({"type": "esb_replay_accepted", "severity": "critical",
                          "evidence": {"cve": ""}})
    assert meta["confidence"] == "confirmed"
    assert meta["cwe"] == "CWE-294"
