"""
core/triage.py — finding enrichment for audit-grade reporting.

Adds three things every professional finding needs, derived deterministically
from data the stages already record (finding type, severity, evidence):

- confidence  : confirmed | likely | potential
      How sure we are this is a real security finding, NOT how severe it is.
      * confirmed  — an action succeeded or material was actually captured on
                     the air (e.g. keystrokes injected, keys recovered, PAN
                     joined, connection hijacked).
      * likely     — a strong observational signal, but the exploit itself was
                     not executed (e.g. frame-counter anomaly, hijack attempted).
      * potential  — presence/heuristic only (a service or CVE-prone profile was
                     observed but the weakness was not demonstrated). These need
                     analyst triage before they go in a client report.

- cwe         : the CWE class of the weakness (categorical, not fabricated).

- cvss        : a NOMINAL CVSS v3.1 base score derived from the qualitative
                severity the stage assigned, using the published CVSS v3.1
                qualitative severity rating scale. This is a band midpoint, NOT
                a looked-up NVD base score. When a CVE is present the report
                links it so the authoritative score can be read from NVD.

Pure module — no WHAD, no hardware, no I/O. Fully unit-testable.
"""

from __future__ import annotations

import json
from typing import Any

# ── Severity ordering ─────────────────────────────────────────────────────────

SEV_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")


def severity_rank(severity: str) -> int:
    """Return a sort key: 0 = critical … 4 = info, 99 = unknown."""
    s = (severity or "").lower()
    return SEV_ORDER.index(s) if s in SEV_ORDER else 99


# ── Nominal CVSS v3.1 (band midpoint from qualitative severity) ───────────────
# CVSS v3.1 qualitative severity rating scale:
#   None 0.0 | Low 0.1–3.9 | Medium 4.0–6.9 | High 7.0–8.9 | Critical 9.0–10.0
# We report the band midpoint, flagged as nominal. The CVE (when present) is the
# authoritative source for the true base score.

_NOMINAL_CVSS: dict[str, tuple[float, str]] = {
    "critical": (9.5, "9.0-10.0 Critical"),
    "high":     (7.9, "7.0-8.9 High"),
    "medium":   (5.4, "4.0-6.9 Medium"),
    "low":      (2.0, "0.1-3.9 Low"),
    "info":     (0.0, "0.0 None"),
}


def nominal_cvss(severity: str) -> tuple[float, str]:
    """Return (nominal_score, band_label) for a qualitative severity."""
    return _NOMINAL_CVSS.get((severity or "").lower(), (0.0, "0.0 None"))


# ── Confidence by finding type ────────────────────────────────────────────────
# confirmed: the stage proved the action succeeded or captured real material.

_CONFIRMED: frozenset[str] = frozenset({
    # BLE active takeovers / relays
    "ble_connection_hijacked", "mitm_proxy", "identity_clone", "ble_spawn_relay",
    "connection_injection", "adv_injection",
    "gatt_auth_escalation_success", "gatt_shell_encryption_accepted",
    "gatt_shell_encrypt_terminate", "gatt_poc", "gatt_fuzz",
    # pairing material actually captured / accepted
    "pairing_key_extracted", "pairing_keys_captured", "pairing_legacy_accepted",
    "pairing_no_mitm", "weak_pairing",
    # ESB / Unifying / MouseJack — injection or capture performed
    "mousejack_keystroke_injection", "mousejack_ducky_injection",
    "mousejack_mouse_injection",
    "unifying_api_mouse_injection", "unifying_api_keyboard_injection",
    "unifying_api_ducky_injection", "unifying_api_raw_frame_injection",
    "unifying_keystrokes_captured", "unifying_mouse_events_captured",
    "unifying_pairing_key_recovered", "unifying_api_dongle_pairing_capture",
    "unifying_raw_packets_captured",
    "esb_ptx_injection", "esb_replay_accepted", "esb_prx_frames_captured",
    "esb_unencrypted_traffic",
    # ZigBee — join / key recovery / decrypt performed
    "zigbee_enddevice_joined", "zigbee_coordinator_join",
    "zigbee_keys_recovered", "zigbee_traffic_decrypted",
    # L2CAP / LoRaWAN / sub-GHz — demonstrated
    "l2cap_coc_open_psm",
    "lorawan_replay_accepted", "lorawan_join_captured", "lorawan_data_frames",
    "subghz_capture_replay",
    # observed-on-air plaintext
    "plaintext_data",
    # Sub-GHz decode (S27, rtl_433) — telemetry read in the clear
    "subghz_sensor_cleartext",
    # Sniffle BLE sniff (S28) — capture actually performed
    "ble_connection_sniffed", "ble_plaintext_sniffed", "ble_sniffle_pairing_captured",
    # BrakTooth (S29) — crash/DoS demonstrated against the target
    "braktooth_crash",
    # Proxmark NFC/RFID (S30) — key accepted / crypto cracked / card cloneable
    "nfc_default_key", "nfc_crypto1_cracked", "rfid_cloneable",
})

# likely: strong signal, exploit not executed.
_LIKELY: frozenset[str] = frozenset({
    "ble_hijack_attempted", "lorawan_replay_attempted", "lorawan_fcnt_anomaly",
    "zigbee_enddevice_rejected",
    # Sub-GHz decode (S27) — fixed-code identified from the air; replay not run
    "subghz_fixed_code",
    # BrakTooth (S29) — probe sent, no crash confirmed
    "braktooth_anomaly", "braktooth_attempted",
})

# potential: presence / heuristic match only — needs triage.
_POTENTIAL: frozenset[str] = frozenset({
    "cve_match",
    "btc_device_found", "btc_exposed_services", "btc_weak_security_mode",
    "btc_piconet_sniffed",
    "esb_device_discovered", "unifying_device_discovered", "mousejack_hid_device",
    "rf4ce_device_observed", "rf4ce_traffic_detected",
    "zigbee_network_discovered",
    "dot15d4_devices_enumerated", "dot15d4_pan_discovered",
    "phy_rf_activity", "phy_subghz_rf_activity", "phy_subghz_ook_activity",
    "subghz_survey_rf_activity", "lora_traffic_detected",
    # Sub-GHz decode (S27) — device/protocol decoded, no weakness demonstrated
    "subghz_device_decoded", "subghz_rolling_code",
    # Proxmark (S30) — a card was seen but not yet attacked
    "nfc_card_detected",
})


def confidence(finding_type: str) -> str:
    """Classify a finding type into confirmed | likely | potential."""
    t = finding_type or ""
    if t in _CONFIRMED:
        return "confirmed"
    if t in _LIKELY:
        return "likely"
    if t in _POTENTIAL:
        return "potential"
    # Unknown types default to the conservative middle so nothing is
    # over-claimed as proven.
    return "likely"


# ── CWE by finding type ───────────────────────────────────────────────────────
# Categorical mapping from vulnerability class to CWE. CWE IDs are determined by
# the weakness class (not scored), so these are defensible, not guessed.

_CWE_BY_TYPE: dict[str, str] = {
    # Missing authentication for a critical function
    "mousejack_keystroke_injection": "CWE-306",
    "mousejack_ducky_injection": "CWE-306",
    "mousejack_mouse_injection": "CWE-306",
    "unifying_api_mouse_injection": "CWE-306",
    "unifying_api_keyboard_injection": "CWE-306",
    "unifying_api_ducky_injection": "CWE-306",
    "unifying_api_raw_frame_injection": "CWE-306",
    "l2cap_coc_open_psm": "CWE-306",
    "gatt_auth_escalation_success": "CWE-306",
    "btc_exposed_services": "CWE-306",
    "zigbee_enddevice_joined": "CWE-306",
    "zigbee_coordinator_join": "CWE-306",
    # Cleartext transmission of sensitive information
    "plaintext_data": "CWE-319",
    "esb_unencrypted_traffic": "CWE-319",
    "unifying_keystrokes_captured": "CWE-319",
    "unifying_mouse_events_captured": "CWE-319",
    "unifying_raw_packets_captured": "CWE-319",
    "esb_prx_frames_captured": "CWE-319",
    # Authentication bypass by capture-replay
    "esb_replay_accepted": "CWE-294",
    "esb_ptx_injection": "CWE-294",
    "lorawan_replay_accepted": "CWE-294",
    "lorawan_replay_attempted": "CWE-294",
    "lorawan_fcnt_anomaly": "CWE-294",
    "subghz_capture_replay": "CWE-294",
    # Weak / broken crypto, inadequate key strength
    "weak_pairing": "CWE-327",
    "pairing_no_mitm": "CWE-327",
    "pairing_legacy_accepted": "CWE-327",
    "btc_weak_security_mode": "CWE-326",
    # Key / credential exposure
    "pairing_key_extracted": "CWE-522",
    "pairing_keys_captured": "CWE-522",
    "unifying_pairing_key_recovered": "CWE-522",
    "unifying_api_dongle_pairing_capture": "CWE-522",
    "zigbee_keys_recovered": "CWE-522",
    "zigbee_traffic_decrypted": "CWE-311",
    # Spoofing / impersonation
    "identity_clone": "CWE-290",
    "ble_spawn_relay": "CWE-290",
    # MITM — channel accessible by non-endpoint
    "mitm_proxy": "CWE-300",
    # Takeover / injection into a live channel
    "ble_connection_hijacked": "CWE-300",
    "ble_hijack_attempted": "CWE-300",
    "connection_injection": "CWE-300",
    "adv_injection": "CWE-290",
    # Memory-safety fuzzing outcomes
    "gatt_fuzz": "CWE-787",
    # Semantic PoC writes (unauthenticated state change)
    "gatt_poc": "CWE-306",
    # Sub-GHz decode (S27)
    "subghz_fixed_code": "CWE-294",         # capture-replay of a static code
    "subghz_sensor_cleartext": "CWE-319",   # telemetry sent in the clear
    # Sniffle BLE sniff (S28)
    "ble_plaintext_sniffed": "CWE-319",
    "ble_sniffle_pairing_captured": "CWE-522",
    # BrakTooth (S29)
    "braktooth_crash": "CWE-400",           # uncontrolled resource consumption / DoS
    "braktooth_anomaly": "CWE-20",
    # Proxmark NFC/RFID (S30)
    "nfc_default_key": "CWE-1392",          # use of default credentials
    "nfc_crypto1_cracked": "CWE-327",       # broken/risky crypto (Crypto1)
    "rfid_cloneable": "CWE-294",            # capture-replay / credential cloning
}

# CVE-specific CWE overrides (buffer-overflow CVE families, etc.)
_CWE_BY_CVE: dict[str, str] = {
    "CVE-2019-19195": "CWE-787",  # SweynTooth truncated L2CAP heap overflow
    "CVE-2019-19196": "CWE-617",  # zero-length L2CAP crash
    "CVE-2019-19197": "CWE-617",  # unexpected public key crash
    "CVE-2019-19199": "CWE-833",  # ATT deadlock
    "CVE-2021-28139": "CWE-787",  # BrakTooth feature-page RCE
    "CVE-2021-34147": "CWE-787",  # LMP auto-rate overflow
    "CVE-2017-0781": "CWE-787",   # BlueBorne BNEP RCE
    "CVE-2017-0785": "CWE-125",   # BlueBorne info leak (OOB read)
    "CVE-2017-0782": "CWE-787",   # BlueBorne L2CAP OOB write
    "CVE-2019-9506": "CWE-326",   # KNOB inadequate encryption strength
    "CVE-2020-26558": "CWE-287",  # passkey brute force
    "CVE-2022-25836": "CWE-290",  # method confusion
    "CVE-2020-9770": "CWE-294",   # BLESA spoofing on reconnection
    "CVE-2020-10135": "CWE-290",  # BIAS impersonation
    "CVE-2020-15802": "CWE-287",  # BLURtooth CTKD downgrade
    "CVE-2016-10761": "CWE-306",  # MouseJack keystroke injection
    "CVE-2016-10762": "CWE-319",  # KeySniffer cleartext
    "CVE-2019-13052": "CWE-522",  # Unifying key extraction
    "CVE-2020-27890": "CWE-319",  # ZigBee plaintext key transport
}


def cwe_for(finding_type: str, cve: str = "") -> str:
    """Best-effort CWE for a finding. CVE override wins when known."""
    if cve and cve in _CWE_BY_CVE:
        return _CWE_BY_CVE[cve]
    return _CWE_BY_TYPE.get(finding_type or "", "")


# ── Evidence helpers ──────────────────────────────────────────────────────────

def _evidence_dict(evidence: Any) -> dict:
    """Return the evidence as a dict whether it arrives as dict or JSON string."""
    if isinstance(evidence, dict):
        return evidence
    if isinstance(evidence, str) and evidence:
        try:
            parsed = json.loads(evidence)
            return parsed if isinstance(parsed, dict) else {}
        except (TypeError, ValueError):
            return {}
    return {}


def cve_of(finding: dict) -> str:
    """Pull the CVE id out of a finding's evidence, '' if none."""
    return _evidence_dict(finding.get("evidence")).get("cve", "") or ""


# ── Top-level enrichment ──────────────────────────────────────────────────────

def enrich(finding: dict) -> dict:
    """Return triage metadata for one finding row/dict.

    Keys: confidence, cwe, cvss_score (float), cvss_band (str), cve (str).
    Non-mutating; callers merge the result into their output structure.
    """
    ftype = finding.get("type", "") or ""
    sev = finding.get("severity", "info") or "info"
    cve = cve_of(finding)
    score, band = nominal_cvss(sev)
    return {
        "confidence": confidence(ftype),
        "cwe": cwe_for(ftype, cve),
        "cvss_score": score,
        "cvss_band": band,
        "cve": cve,
    }
