"""
Stage 28 — Sniffle (TI CC1352) BLE Sniffing

Adds a far better BLE sniffer backend than the Ubertooth path: Sniffle on a TI
CC1352/CC26x2 follows connections reliably (channel-map + hop recovery), which
is exactly the input Stage 2 and the Stage 20 hijack depend on. Sniffle captures
to a PCAP; Morpho then summarises the connection(s) seen.

Findings:
  ble_connection_sniffed        (info)  — a connection was followed and captured
  ble_sniffle_pairing_captured  (high)  — pairing/encryption setup captured
  ble_plaintext_sniffed         (high)  — data PDUs seen before encryption

Hardware: TI CC1352 / CC26x2 flashed with Sniffle firmware. Host tool: Sniffle's
`sniff_receiver.py` (path in config.SNIFFLE_RECEIVER or on PATH).

NOTE: the capture + PCAP-parse driver (_capture) is UNVERIFIED on hardware. The
summarise/findings core operates on normalised events and is unit-tested
(tests/test_s28_sniffle.py), so it does not depend on Sniffle's exact output or
on scapy being installed.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import time
from datetime import datetime
from typing import Iterable

from core.models import Finding
from core.db import insert_finding
from core.logger import get_logger
import config

log = get_logger("s28_sniffle")

# normalised event kinds the core understands
EV_CONNECT = "CONNECT_IND"
EV_ENC_REQ = "LL_ENC_REQ"      # encryption/pairing setup begins
EV_DATA = "DATA"               # an L2CAP/ATT data PDU


def summarise(events: Iterable[dict]) -> dict:
    """Reduce normalised capture events to a summary. Pure — unit-tested.

    Each event: {"type": EV_*, "encrypted": bool (data only), "length": int}.
    """
    connections = 0
    enc_setup = False
    plaintext_data = 0
    encrypted_data = 0
    for ev in events:
        t = ev.get("type")
        if t == EV_CONNECT:
            connections += 1
        elif t == EV_ENC_REQ:
            enc_setup = True
        elif t == EV_DATA:
            if ev.get("encrypted"):
                encrypted_data += 1
            elif ev.get("length", 0) > 0:
                plaintext_data += 1
    return {
        "connections": connections,
        "encryption_setup": enc_setup,
        "plaintext_data_pdus": plaintext_data,
        "encrypted_data_pdus": encrypted_data,
    }


def findings_from_summary(summary: dict, target_addr: str,
                          engagement_id: str, pcap_path: str | None = None) -> list[Finding]:
    """Build findings from a capture summary. Pure — unit-tested."""
    out: list[Finding] = []
    if summary.get("connections", 0) <= 0:
        return out

    out.append(Finding(
        type="ble_connection_sniffed", severity="info", target_addr=target_addr,
        description=(f"Followed {summary['connections']} BLE connection(s) with "
                     "Sniffle (CC1352) — connection parameters and traffic captured"),
        remediation="Inventory only; input to Stage 2 / Stage 20",
        evidence={k: summary[k] for k in summary},
        pcap_path=pcap_path, engagement_id=engagement_id,
    ))

    if summary.get("encryption_setup"):
        out.append(Finding(
            type="ble_sniffle_pairing_captured", severity="high",
            target_addr=target_addr,
            description=("Pairing / encryption setup was captured over the air — "
                         "if legacy pairing is used the session key is derivable "
                         "(feed to Stage 2 key extraction)"),
            remediation="Use LE Secure Connections; avoid pairing in hostile RF range",
            evidence={"connections": summary["connections"]},
            pcap_path=pcap_path, engagement_id=engagement_id,
        ))

    if summary.get("plaintext_data_pdus", 0) > 0:
        out.append(Finding(
            type="ble_plaintext_sniffed", severity="high", target_addr=target_addr,
            description=(f"{summary['plaintext_data_pdus']} data PDU(s) were "
                         "readable in the clear on the connection — the link is "
                         "unencrypted or data flows before encryption starts"),
            remediation=("Require encryption before any ATT/L2CAP data; enable "
                         "LESC and reject plaintext GATT operations"),
            evidence={"plaintext_data_pdus": summary["plaintext_data_pdus"]},
            pcap_path=pcap_path, engagement_id=engagement_id,
        ))
    return out


def _receiver_cmd() -> list[str] | None:
    """Resolve how to launch Sniffle's receiver, or None if not installed."""
    configured = getattr(config, "SNIFFLE_RECEIVER", None)
    if configured and os.path.isfile(configured):
        return [config.PYTHON_BIN, configured] if configured.endswith(".py") else [configured]
    on_path = shutil.which("sniff_receiver.py")
    if on_path:
        return [config.PYTHON_BIN, on_path]
    return None


def tool_available() -> bool:
    return _receiver_cmd() is not None


def _normalise_scapy(pcap_file: str) -> list[dict]:
    """Convert a Sniffle PCAP to normalised events via scapy. UNVERIFIED.

    Returns [] if scapy or its BTLE layers are unavailable, so the stage degrades
    to "nothing captured" rather than crashing.
    """
    # Sniffle writes DLT_BLUETOOTH_LE_LL_WITH_PHDR (256); scapy registers BTLE_RF
    # for it and binds BTLE on top. The connect PDU class is BTLE_CONNECT_REQ
    # (BTLE_CONNECT_IND does not exist). LL_ENC_REQ is a control PDU: BTLE_CTRL
    # opcode 0x03. After encryption starts, opcode bytes are ciphertext and must
    # not be trusted, so we stop reading opcodes for the rest of the connection.
    try:
        from scapy.all import rdpcap  # type: ignore
        from scapy.layers.bluetooth4LE import (  # type: ignore
            BTLE_CONNECT_REQ, BTLE_DATA, BTLE_CTRL,
        )
    except Exception:
        log.warning("[S28] scapy BTLE layers unavailable — cannot parse capture.")
        return []

    events: list[dict] = []
    try:
        packets = rdpcap(pcap_file)
    except Exception as exc:
        log.error(f"[S28] could not read capture {pcap_file}: {exc}")
        return []

    enc_started = False
    for pkt in packets:
        if pkt.haslayer(BTLE_CONNECT_REQ):
            events.append({"type": EV_CONNECT})
            enc_started = False
        elif pkt.haslayer(BTLE_DATA):
            data = pkt[BTLE_DATA]
            llid = getattr(data, "LLID", None)
            length = getattr(data, "len", 0) or 0
            if not enc_started and llid == 3 and pkt.haslayer(BTLE_CTRL) \
                    and getattr(pkt[BTLE_CTRL], "opcode", None) == 0x03:
                enc_started = True
                events.append({"type": EV_ENC_REQ})
            elif llid in (1, 2) and length > 0:
                events.append({"type": EV_DATA, "encrypted": enc_started,
                               "length": length})
    return events


def _capture(device: str, duration: int, out_pcap: str) -> list[dict]:
    """Run Sniffle to a PCAP for `duration` seconds, then normalise it. UNVERIFIED.

    sniff_receiver.py has no duration flag: it follows connections by default and
    stops on Ctrl-C, handling only KeyboardInterrupt. So we time the window and
    send SIGINT (SIGTERM is NOT handled and would drop the capture). The caller
    passes a fresh out_pcap path each run — Sniffle buffers writes to a file that
    already exists and writes unbuffered only to a new one.
    """
    cmd = _receiver_cmd()
    if cmd is None:
        return []
    full = cmd + ["-s", device, "-o", out_pcap]
    log.info(f"[S28] Sniffle capturing {duration}s to {out_pcap} ...")
    try:
        proc = subprocess.Popen(full, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
    except OSError as exc:
        log.error(f"[S28] could not launch Sniffle: {exc}")
        return []
    try:
        time.sleep(duration)
    finally:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    if not os.path.isfile(out_pcap):
        log.info("[S28] Sniffle produced no capture file (board never synced?).")
        return []
    return _normalise_scapy(out_pcap)


def run(engagement_id: str, device: str | None = None,
        duration: int | None = None) -> int:
    """Capture BLE with Sniffle and summarise. Returns the finding count."""
    if not tool_available():
        log.warning(
            "[S28] Sniffle (sniff_receiver.py) not found — install it "
            "(scripts/install.sh) and flash a CC1352 with Sniffle firmware. "
            "Stage skipped."
        )
        return 0

    device = device or config.SNIFFLE_DEVICE
    duration = duration if duration is not None else config.SNIFFLE_CAPTURE_SECS
    config.PCAP_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    out_pcap = str(config.PCAP_DIR / f"s28_sniffle_{engagement_id}_{stamp}.pcap")

    events = _capture(device, duration, out_pcap)
    summary = summarise(events)
    if summary["connections"] <= 0:
        log.info("[S28] No BLE connection captured (no connection in range during "
                 "the window, or no CC1352 present).")
        return 0

    log.info(f"[S28] Captured {summary['connections']} connection(s); "
             f"{summary['plaintext_data_pdus']} plaintext data PDU(s).")
    findings = findings_from_summary(summary, device and f"sniffle:{device}" or "sniffle",
                                     engagement_id, out_pcap)
    for f in findings:
        insert_finding(f)
        log.info(f"FINDING [{f.severity}] {f.type}: {f.target_addr}")
    return len(findings)
