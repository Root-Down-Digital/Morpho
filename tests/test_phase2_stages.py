"""Parser-core tests for the Phase 2 stages (S27 rtl_433, S28 Sniffle,
S29 BrakTooth, S30 Proxmark). These cover the pure parse/classify/findings
logic; the live-RF drivers are UNVERIFIED pending hardware.
Sources: test_phase2_stages.py.sources."""

from stages import s27_rtl433 as s27
from stages import s28_sniffle as s28
from stages import s29_braktooth as s29
from stages import s30_proxmark as s30


# ── S27 rtl_433 ───────────────────────────────────────────────────────────────

# Verbatim rtl_433 -F json -M level lines (from rtl_433_tests recordings).
_GENERIC_REMOTE = '{"time" : "@0.257012s", "model" : "Generic-Remote", "id" : 5069, "cmd" : 192, "tristate" : "0Z01101Z1000", "mod" : "ASK", "freq" : 433.929, "rssi" : 0.720, "snr" : 9.486, "noise" : -9.487}'
_NEXUS_TH = '{"time" : "@0.084672s", "model" : "Nexus-TH", "id" : 201, "channel" : 3, "battery_ok" : 1, "temperature_C" : 29.400, "humidity" : 30, "mod" : "ASK", "freq" : 433.950, "rssi" : 1.129, "snr" : 19.640, "noise" : -19.640}'
_TOYOTA_TPMS = '{"time" : "@0.214176s", "model" : "Toyota", "type" : "TPMS", "id" : "f0d5aee3", "status" : 128, "pressure_PSI" : 34.250, "temperature_C" : 29.000, "mic" : "CRC", "mod" : "FSK", "freq1" : 433.928, "freq2" : 433.881}'
_X10_SECURITY = '{"time" : "@0.411152s", "model" : "X10-Security", "id" : "f58e", "code" : "04", "event" : "DOOR/WINDOW OPEN", "mic" : "CRC"}'


def test_s27_parse_line():
    assert s27.parse_line(_GENERIC_REMOTE)["model"] == "Generic-Remote"
    assert s27.parse_line('{"center_frequency":433920000,"sample_rate":250000}') is None  # SDR event, no model
    assert s27.parse_line("not json at all") is None
    assert s27.parse_line("   ") is None


def test_s27_classify_real_lines():
    assert s27.classify(s27.parse_line(_GENERIC_REMOTE)) == ("subghz_fixed_code", "critical")
    assert s27.classify(s27.parse_line(_X10_SECURITY)) == ("subghz_fixed_code", "critical")
    assert s27.classify(s27.parse_line(_NEXUS_TH)) == ("subghz_sensor_cleartext", "medium")
    # TPMS is identified by the "type" field, not the model ("Toyota")
    assert s27.classify(s27.parse_line(_TOYOTA_TPMS)) == ("subghz_sensor_cleartext", "medium")
    assert s27.classify({"model": "Microchip-HCS200", "id": 1}) == ("subghz_rolling_code", "info")
    assert s27.classify({"model": "Secplus-v2", "id": 1}) == ("subghz_rolling_code", "info")
    assert s27.classify({"model": "Unknown-Thing"}) == ("subghz_device_decoded", "info")


def test_s27_aggregate_counts():
    recs = [s27.parse_line(_GENERIC_REMOTE), s27.parse_line(_GENERIC_REMOTE),
            s27.parse_line(_NEXUS_TH)]
    agg = s27.aggregate(recs)
    assert len(agg) == 2
    key = s27.device_key(s27.parse_line(_GENERIC_REMOTE))
    assert agg[key]["count"] == 2
    assert agg[key]["finding_type"] == "subghz_fixed_code"


def test_s27_finding_for_fixed_code():
    agg = s27.aggregate([s27.parse_line(_GENERIC_REMOTE)])
    entry = next(iter(agg.values()))
    f = s27._finding_for(entry, "ENG")
    assert f.type == "subghz_fixed_code" and f.severity == "critical"
    assert "replay" in f.description.lower() or "replay" in f.remediation.lower()


# ── S30 Proxmark ──────────────────────────────────────────────────────────────

def test_s30_lf_search():
    # Verbatim Iceman/RRG client wording: "EM 410x ID <hex>" + "Valid ... found!"
    em = ("[+] EM 410x ID 2006025D86\n"
          "[+] EM410x ( RF/64 )\n"
          "[+] Unique TAG ID      : 2006025D86\n"
          "[+] \nValid EM410x ID found!")
    out = s30.parse_lf_search(em)
    assert out == {"tech": "EM410x", "id": "2006025D86"}
    assert s30.parse_lf_search("nothing here") is None


def test_s30_hf_search():
    hf = ("[+] Valid ISO 14443-A tag found\n"
          "[=] ---------- ISO14443-A Information ----------\n"
          "[+]  UID: 04 AB CD EF 12 34 56\n"
          "[+] ATQA: 00 04\n"
          "[+]  SAK: 08 [2]\n"
          "[+]    MIFARE Classic 1K")
    out = s30.parse_hf_search(hf)
    assert out["tech"] == "MIFARE Classic"
    assert out["uid"] == "04ABCDEF123456"


def test_s30_autopwn():
    # Real key-table shape: ' Sec | Blk | keyA | res | keyB | res'
    text = ("[+] -----+-----+--------------+---+--------------+----\n"
            "[+]  Sec | Blk | key A        |res| key B        |res\n"
            "[+]  000 | 003 | FFFFFFFFFFFF | 1 | FFFFFFFFFFFF | 1 |\n"
            "[+]  001 | 007 | A0A1A2A3A4A5 | D | ------------ | 0 |\n"
            "[=] --- Enter nested key recovery mode -----------------------------\n"
            "[+] Found keys have been dumped to `hf-mf-04AABBCC-key.bin`\n"
            "[+] Saved 1024 bytes to binary file `hf-mf-04AABBCC-dump.bin`")
    pwn = s30.parse_autopwn(text)
    assert pwn["default_key_used"] is True          # FFFFFFFFFFFF / A0A1A2A3A4A5
    assert pwn["crypto1_cracked"] is True           # nested banner + keys found
    assert pwn["dumped"] is True
    assert "FFFFFFFFFFFF" in pwn["keys"]
    assert "A0A1A2A3A4A5" in pwn["keys"]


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
