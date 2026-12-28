"""Parser-core tests for the Phase 2 stages (S27 rtl_433, S28 Sniffle,
S29 BrakTooth, S30 Proxmark). These cover the pure parse/classify/findings
logic; the live-RF drivers are UNVERIFIED pending hardware.
Sources: test_phase2_stages.py.sources."""

from stages import s27_rtl433 as s27
from stages import s28_sniffle as s28
from stages import s29_braktooth as s29
from stages import s30_proxmark as s30


# ── S27 rtl_433 ───────────────────────────────────────────────────────────────

def test_s27_parse_line():
    assert s27.parse_line('{"model":"EV1527","id":42}')["model"] == "EV1527"
    assert s27.parse_line("not json at all") is None
    assert s27.parse_line('{"no":"model-field"}') is None
    assert s27.parse_line("   ") is None


def test_s27_classify():
    assert s27.classify({"model": "PT2262-Remote"}) == ("subghz_fixed_code", "critical")
    assert s27.classify({"model": "KeeLoq"}) == ("subghz_rolling_code", "info")
    assert s27.classify({"model": "Acurite", "temperature_C": 21.5}) == ("subghz_sensor_cleartext", "medium")
    assert s27.classify({"model": "Toyota-TPMS", "id": 9}) == ("subghz_sensor_cleartext", "medium")
    assert s27.classify({"model": "SomethingNew"}) == ("subghz_device_decoded", "info")


def test_s27_aggregate_counts():
    recs = [{"model": "EV1527", "id": 1}, {"model": "EV1527", "id": 1},
            {"model": "Acurite", "temperature_C": 20}]
    agg = s27.aggregate(recs)
    assert len(agg) == 2
    key = s27.device_key({"model": "EV1527", "id": 1})
    assert agg[key]["count"] == 2
    assert agg[key]["finding_type"] == "subghz_fixed_code"


def test_s27_finding_for_fixed_code():
    agg = s27.aggregate([{"model": "PT2262", "id": 7, "freq": 433.92}])
    entry = next(iter(agg.values()))
    f = s27._finding_for(entry, "ENG")
    assert f.type == "subghz_fixed_code" and f.severity == "critical"
    assert "replay" in f.description.lower() or "replay" in f.remediation.lower()


# ── S30 Proxmark ──────────────────────────────────────────────────────────────

def test_s30_lf_search():
    out = s30.parse_lf_search("[+] Valid EM410x ID found 1A2B3C4D5E")
    assert out == {"tech": "EM410x", "id": "1A2B3C4D5E"}
    assert s30.parse_lf_search("nothing here") is None


def test_s30_hf_search():
    out = s30.parse_hf_search("UID : 04 A2 B3 C4\n[+] MIFARE Classic 1K detected")
    assert out["tech"] == "MIFARE Classic"
    assert out["uid"] == "04A2B3C4"


def test_s30_autopwn():
    text = ("[+]  0 | A | FFFFFFFFFFFF | 1\n"
            "[+]  1 | B | A1B2C3D4E5F6 | 1\n"
            "[=] running nested attack\n"
            "[+] Dumped card to dump.bin")
    pwn = s30.parse_autopwn(text)
    assert pwn["default_key_used"] is True
    assert pwn["crypto1_cracked"] is True
    assert pwn["dumped"] is True
    assert pwn["keys_found"] == 2


def test_s30_findings():
    lf = {"tech": "EM410x", "id": "1A2B3C"}
    hf = {"tech": "MIFARE Classic", "uid": "04A2B3C4"}
    pwn = {"default_key_used": True, "crypto1_cracked": True, "dumped": True,
           "keys_found": 2, "keys": ["FFFFFFFFFFFF"]}
    findings = s30.findings_from_scan(lf, hf, pwn, "ENG")
    types = {f.type for f in findings}
    assert {"rfid_cloneable", "nfc_card_detected", "nfc_default_key",
            "nfc_crypto1_cracked"} <= types
    assert s30.findings_from_scan(None, None, None, "ENG") == []


# ── S28 Sniffle ───────────────────────────────────────────────────────────────

def test_s28_summarise():
    events = [{"type": s28.EV_CONNECT},
              {"type": s28.EV_ENC_REQ},
              {"type": s28.EV_DATA, "encrypted": False, "length": 20},
              {"type": s28.EV_DATA, "encrypted": True, "length": 20}]
    summ = s28.summarise(events)
    assert summ["connections"] == 1
    assert summ["encryption_setup"] is True
    assert summ["plaintext_data_pdus"] == 1
    assert summ["encrypted_data_pdus"] == 1


def test_s28_findings():
    summ = {"connections": 1, "encryption_setup": True,
            "plaintext_data_pdus": 2, "encrypted_data_pdus": 0}
    findings = s28.findings_from_summary(summ, "sniffle:dev", "ENG", "cap.pcap")
    types = {f.type for f in findings}
    assert types == {"ble_connection_sniffed", "ble_sniffle_pairing_captured",
                     "ble_plaintext_sniffed"}
    assert s28.findings_from_summary({"connections": 0}, "x", "ENG") == []


# ── S29 BrakTooth ─────────────────────────────────────────────────────────────

def test_s29_classify_outcome():
    assert s29.classify_outcome("crash") == ("braktooth_crash", "high")
    assert s29.classify_outcome("anomaly") == ("braktooth_anomaly", "medium")
    assert s29.classify_outcome("no_effect") == ("braktooth_attempted", "info")


def test_s29_parse_output():
    text = "exploit: feature_resp sent — target crash detected\n"
    results = s29.parse_output(text, "testdev-bt-01")
    assert results[0]["outcome"] == "crash"
    assert results[0]["poc"] == "feature_resp"
    # no recognisable lines -> one no_effect entry so the run is still recorded
    assert s29.parse_output("", "testdev-bt-01")[0]["outcome"] == "no_effect"


def test_s29_findings():
    results = [{"poc": "feature_resp", "target": "testdev-bt-01", "outcome": "crash"}]
    findings = s29.findings_from_results(results, "ENG")
    assert findings[0].type == "braktooth_crash"
    assert findings[0].severity == "high"
