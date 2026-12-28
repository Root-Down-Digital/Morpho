"""Regression tests for the vuln knowledge base — including the 0x2A06 false
critical that this work removed. Assumption sources: test_vulndb.py.sources."""

from core import vulndb


def test_2a06_write_matches_only_alert_level():
    matches = vulndb.match_ble_char("2A06", ["write", "write_no_resp"])
    names = [m.name for m in matches]
    sevs = [m.severity for m in matches]
    assert names == ["Alert Level Write (Find Me)"]
    assert "critical" not in sevs
    assert not any("OTA" in n or "DFU" in n for n in names)


def test_real_ota_uuid_still_flags_critical():
    matches = vulndb.match_ble_char("FE59", ["write"])
    assert any(m.severity == "critical" for m in matches)
    assert any("OTA" in m.name or "DFU" in m.name for m in matches)


def test_2a06_without_write_is_clean():
    assert vulndb.match_ble_char("2A06", ["read"]) == []


def test_hid_service_is_critical():
    matches = vulndb.match_ble_service("1812")
    assert matches and matches[0].severity == "critical"


def test_knob_only_below_16_bytes():
    assert vulndb.match_key_size(7) and vulndb.match_key_size(7)[0].cve == "CVE-2019-9506"
    assert vulndb.match_key_size(16) == []


def test_legacy_pairing_flags_passkey_bruteforce():
    vulns = vulndb.match_pairing(legacy=True, just_works=False, mitm=False, sc=False)
    assert any(v.cve == "CVE-2020-26558" for v in vulns)


def test_vulnmatch_has_cwe_field():
    assert hasattr(vulndb.VulnMatch("", "n", "low", "s", "r"), "cwe")
