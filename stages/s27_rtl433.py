"""
Stage 27 — RTL-SDR Sub-GHz Protocol Decode (rtl_433)

Turns the sub-GHz survey stages (which only report energy) into actual protocol
decode. Drives `rtl_433 -F json` over an RTL-SDR dongle, parses every decoded
transmission, and classifies each device:

  - fixed-code OOK remotes (PT2262/EV1527/Princeton/X10 …) — replayable, so a
    captured burst can be re-sent indefinitely. Flagged via vulndb.match_subghz.
  - rolling-code remotes (KeeLoq …) — recorded, not flagged as replayable.
  - sensor telemetry (weather, TPMS, soil, energy) — personal/operational data
    sent in the clear.

Findings:
  subghz_device_decoded     (info)      — a device/protocol was decoded
  subghz_rolling_code       (info)      — rolling-code remote observed
  subghz_fixed_code         (critical)  — fixed-code remote, capture-replayable
  subghz_sensor_cleartext   (medium)    — telemetry readable in the clear

Hardware: RTL-SDR (RTL2832U). Host tool: rtl_433. If either is absent the stage
logs a warning and returns — it never aborts the run.

NOTE: the live-capture path (_capture) requires an RTL-SDR on the bench and has
not been exercised on hardware yet. The parse/classify core below is pure and
unit-tested (tests/test_s27_rtl433.py) against the documented rtl_433 JSON
schema.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from typing import Iterable

from core.models import Finding
from core.db import insert_finding
from core.logger import get_logger
from core.vulndb import match_subghz
import config

log = get_logger("s27_rtl433")

TOOL = "rtl_433"

# Real rtl_433 "model" strings for fixed-code (no-crypto) remotes and security
# sensors — a recorded burst replays forever. The PT2262/SC226x/EV1527 chip
# family decodes as "Generic-Remote" in the built-in decoder; EV1527-* appear via
# optional conf/ decoders. (Verified against merbanan/rtl_433 src/devices and the
# rtl_433_tests sample recordings — there is no built-in "PT2262"/"Princeton"
# model string.)
_FIXED_CODE_MODELS: tuple[str, ...] = (
    "Generic-Remote", "X10-RF", "X10-Security", "Interlogix-Security",
    "Waveman-Switch", "HT680-Remote", "Kerui-Security", "Chamberlain-Code",
    "Megacode-Remote", "Chuango-Security", "EV1527", "PT2262", "Nice-FLO",
    "CAME", "Linear-",
)

# Rolling-code encoders (Security+ / Microchip KeeLoq HCS) — NOT naive-replayable.
_ROLLING_CODE_MODELS: tuple[str, ...] = (
    "Secplus", "Microchip-HCS", "HCS200", "HCS301", "HCS361", "HCS362",
    "KeeLoq", "Rolling",
)

# Telemetry field names that indicate sensor data readable in the clear.
# (rtl_433 emits pressure_PSI / pressure_kPa with those exact casings.)
_SENSOR_FIELDS: tuple[str, ...] = (
    "temperature_C", "temperature_F", "humidity", "pressure_kPa", "pressure_PSI",
    "wind_avg_km_h", "rain_mm", "moisture", "power_W", "energy_kWh",
)


def _model_matches(model: str, needles: Iterable[str]) -> bool:
    m = (model or "").lower()
    return any(n.lower() in m for n in needles)


def parse_line(line: str) -> dict | None:
    """Parse one line of `rtl_433 -F json` output.

    Returns the decoded record dict, or None for blank lines, non-JSON log
    noise, or JSON objects that are not a device decode (no "model").
    """
    line = line.strip()
    if not line:
        return None
    try:
        rec = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(rec, dict) or "model" not in rec:
        return None
    return rec


def device_key(rec: dict) -> str:
    """Stable identity for a decoded device: model + id/channel when present."""
    model = str(rec.get("model", "unknown"))
    ident = rec.get("id", rec.get("channel", rec.get("code", "")))
    return f"rf:{model}:{ident}" if ident != "" else f"rf:{model}"


def classify(rec: dict) -> tuple[str, str]:
    """Return (finding_type, severity) for a decoded record.

    rtl_433 marks tyre sensors with a "type":"TPMS" field (the model is the
    vehicle/maker, e.g. "Toyota"/"Schrader"), so TPMS is detected on `type`, not
    the model name.
    """
    model = str(rec.get("model", ""))
    is_tpms = str(rec.get("type", "")).upper() == "TPMS"
    if is_tpms or any(k in rec for k in _SENSOR_FIELDS):
        return "subghz_sensor_cleartext", "medium"
    if _model_matches(model, _ROLLING_CODE_MODELS):
        return "subghz_rolling_code", "info"
    if _model_matches(model, _FIXED_CODE_MODELS):
        return "subghz_fixed_code", "critical"
    return "subghz_device_decoded", "info"


def aggregate(records: Iterable[dict]) -> dict[str, dict]:
    """Collapse a stream of decodes into one entry per device.

    Returns {device_key: {record, count, finding_type, severity}}.
    """
    out: dict[str, dict] = {}
    for rec in records:
        key = device_key(rec)
        ftype, sev = classify(rec)
        if key in out:
            out[key]["count"] += 1
        else:
            out[key] = {"record": rec, "count": 1, "finding_type": ftype,
                        "severity": sev, "key": key}
    return out


def _finding_for(entry: dict, engagement_id: str) -> Finding:
    rec = entry["record"]
    model = str(rec.get("model", "unknown"))
    freq = rec.get("freq", rec.get("freq1", ""))
    ftype = entry["finding_type"]
    sev = entry["severity"]

    if ftype == "subghz_fixed_code":
        vm = match_subghz(fixed_code=True, protocol=model)
        summary = vm[0].summary if vm else (
            f"Fixed-code OOK device ({model}) — a captured transmission replays "
            "indefinitely")
        remediation = vm[0].remediation if vm else (
            "Replace with a rolling-code or challenge-response system")
    elif ftype == "subghz_sensor_cleartext":
        summary = (f"{model} transmits telemetry in the clear over sub-GHz — "
                   "readable and trackable by any passive receiver in range")
        remediation = ("Use an encrypted sensor link where the data is sensitive; "
                       "treat the device id as a tracking identifier")
    elif ftype == "subghz_rolling_code":
        summary = f"Rolling-code remote observed ({model}) — recorded for inventory"
        remediation = "No action — rolling code resists naive replay"
    else:
        summary = f"Sub-GHz device decoded: {model}"
        remediation = "Inventory only"

    return Finding(
        type=ftype,
        severity=sev,
        target_addr=entry["key"],
        description=f"{summary} [{entry['count']} transmission(s)"
                    + (f", {freq}" if freq else "") + "]",
        remediation=remediation,
        evidence={
            "model": model, "freq": freq, "count": entry["count"],
            "sample": {k: rec.get(k) for k in list(rec)[:12]},
        },
        engagement_id=engagement_id,
    )


def _capture(device: str, freqs: list[float], dwell: int) -> list[dict]:
    """Run rtl_433 and collect decoded records.

    UNVERIFIED on hardware. Hops each frequency for `dwell` seconds, parsing the
    JSON stream. Terminates the process at the end of the budget.
    """
    records: list[dict] = []
    for freq in freqs:
        # -M level adds freq/rssi/snr/mod to each record (absent otherwise);
        # -M time:iso:utc gives an unambiguous timestamp. -F json goes to stdout.
        cmd = [TOOL, "-F", "json", "-M", "level", "-M", "time:iso:utc",
               "-d", str(device), "-f", f"{freq}M"]
        log.info(f"[S27] rtl_433 on {freq} MHz for {dwell}s ...")
        try:
            proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
            )
        except OSError as exc:
            log.error(f"[S27] could not launch {TOOL}: {exc}")
            return records
        deadline = time.monotonic() + dwell
        try:
            while time.monotonic() < deadline:
                line = proc.stdout.readline() if proc.stdout else ""
                if not line:
                    if proc.poll() is not None:
                        break
                    continue
                rec = parse_line(line)
                if rec is not None:
                    records.append(rec)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
    return records


def tool_available() -> bool:
    return shutil.which(TOOL) is not None


def run(engagement_id: str, device: str | None = None,
        freqs: list[float] | None = None, dwell: int | None = None) -> int:
    """Decode sub-GHz protocols with an RTL-SDR. Returns the finding count."""
    if not tool_available():
        log.warning(
            f"[S27] {TOOL} not found — install it (scripts/install.sh) and connect "
            "an RTL-SDR. Stage skipped."
        )
        return 0

    device = device if device is not None else config.RTL433_DEVICE
    freqs = freqs if freqs is not None else config.RTL433_FREQS
    dwell = dwell if dwell is not None else config.RTL433_DWELL_SECS

    records = _capture(device, freqs, dwell)
    if not records:
        log.info("[S27] No sub-GHz protocols decoded (no devices transmitting, "
                 "or no RTL-SDR present).")
        return 0

    devices = aggregate(records)
    log.info(f"[S27] Decoded {len(devices)} device(s) from {len(records)} transmission(s).")

    n = 0
    for entry in devices.values():
        f = _finding_for(entry, engagement_id)
        insert_finding(f)
        n += 1
        log.info(f"FINDING [{f.severity}] {f.type}: {f.target_addr}")
    return n
