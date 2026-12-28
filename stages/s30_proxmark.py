"""
Stage 30 — Proxmark3 NFC / RFID Assessment

Extends Morpho onto the physical-credential surface (door badges, fobs) that
clients care about. Drives the Proxmark3 client (`pm3 -c "<cmd>"`) to identify a
presented card and test it for the classic weaknesses:

  - 125 kHz fixed-ID tags (EM410x, HID Prox, Indala, T55xx) — the id is static
    and trivially cloneable onto a blank/T55xx.
  - MIFARE Classic — default transport keys still in place, or Crypto1 keys
    recoverable (darkside/nested/hardnested) which allows a full dump + clone.

Findings:
  nfc_card_detected    (info)      — a card/tag was identified
  rfid_cloneable       (critical)  — fixed-ID LF tag, cloneable onto a blank
  nfc_default_key      (high)      — MIFARE sector protected by a default key
  nfc_crypto1_cracked  (high)      — MIFARE Classic keys recovered via Crypto1

Hardware: Proxmark3 (RDV4 / Easy). Host tool: pm3 (or proxmark3). If absent the
stage logs a warning and returns.

NOTE: the client-driver path (_pm3) is UNVERIFIED on hardware. The output
parsers below are pure and unit-tested (tests/test_s30_proxmark.py) against real
pm3 client output strings.
"""

from __future__ import annotations

import re
import shutil
import subprocess

from core.models import Finding
from core.db import insert_finding
from core.logger import get_logger
import config

log = get_logger("s30_proxmark")

_CLIENTS = ("pm3", "proxmark3")

# 125 kHz fixed-ID technologies — cloneable onto a T55xx/blank.
# Wording matched against current Iceman/RRG client output (PrintAndLogEx format
# strings): "Valid EM410x ID found!", the ID line "EM 410x ID <hex>" (space, no
# colon) and "Unique TAG ID : <hex>"; "Valid HID Prox ID found!".
_LF_FIXED = (
    (re.compile(r"EM\s?410x|EM4100", re.I), "EM410x"),
    (re.compile(r"HID\s*Prox", re.I), "HID Prox"),
    (re.compile(r"Indala", re.I), "Indala"),
    (re.compile(r"\bAWID\b", re.I), "AWID"),
    (re.compile(r"\bioProx\b", re.I), "ioProx"),
    (re.compile(r"\bParadox\b", re.I), "Paradox"),
)
_LF_ID = re.compile(
    r"(?:EM\s?410x ID|Unique TAG ID|Prox ID|Indala.*?Raw)\s*:?\s*([0-9A-Fa-f]{6,})",
    re.I,
)


def client_available() -> str | None:
    for c in _CLIENTS:
        if shutil.which(c):
            return c
    return None


def parse_lf_search(text: str) -> dict | None:
    """Parse `lf search` output into {tech, id} for a fixed-ID tag, else None."""
    for pattern, tech in _LF_FIXED:
        if pattern.search(text):
            m = _LF_ID.search(text)
            return {"tech": tech, "id": (m.group(1) if m else "").upper()}
    return None


def parse_hf_search(text: str) -> dict | None:
    """Parse `hf search` output into {tech, uid} when a card is present."""
    uid = ""
    mu = re.search(r"UID\s*:?\s*((?:[0-9A-Fa-f]{2}[\s:]?){4,10})", text)
    if mu:
        uid = re.sub(r"[\s:]", "", mu.group(1)).upper()
    if re.search(r"MIFARE Classic", text, re.I):
        return {"tech": "MIFARE Classic", "uid": uid}
    if re.search(r"MIFARE Ultralight", text, re.I):
        return {"tech": "MIFARE Ultralight", "uid": uid}
    if re.search(r"MIFARE DESFire", text, re.I):
        return {"tech": "MIFARE DESFire", "uid": uid}
    if uid:
        return {"tech": "ISO14443A", "uid": uid}
    return None


# Common MIFARE Classic default keys (subset of the client's mfc_default_keys.dic).
_MFC_DEFAULT_KEYS = frozenset({
    "FFFFFFFFFFFF", "000000000000", "A0A1A2A3A4A5", "A5A4A3A2A1A0",
    "89ECA97F8C2A", "D3F7D3F7D3F7", "1A2B3C4D5E6F", "4D3A99C351DD",
    "AABBCCDDEEFF", "B0B1B2B3B4B5",
})


def parse_autopwn(text: str) -> dict:
    """Parse `hf mf autopwn` output.

    The Iceman/RRG client prints a key table whose rows are
    ` Sec | Blk | keyA | res | keyB | res` with 12-hex keys and "------------"
    for unknown keys, plus "--- Enter {darkside,nested,hardnested,static nested}
    key recovery mode ---" banners and "dumped to"/"Saved ... binary file" lines.
    Returns {keys_found, default_key_used, crypto1_cracked, dumped, keys}.
    """
    # 12-hex keys anywhere in the output (table rows and "found valid key [ ]").
    # \b boundaries stop a 14-hex UID from yielding a spurious 12-hex match.
    found = {m.upper() for m in re.findall(r"\b[0-9A-Fa-f]{12}\b", text)}
    default_used = bool(found & _MFC_DEFAULT_KEYS)
    # Crypto1 cracking = a recovery-mode banner AND at least one key found.
    crypto1 = bool(re.search(r"darkside|nested|hardnested", text, re.I)) and bool(found)
    dumped = bool(re.search(
        r"dumped to|Saved\s+\d+\s+bytes to binary file|Saved to json file",
        text, re.I))
    return {
        "keys_found": len(found),
        "default_key_used": default_used,
        "crypto1_cracked": crypto1,
        "dumped": dumped,
        "keys": sorted(found),
    }


def findings_from_scan(lf: dict | None, hf: dict | None, pwn: dict | None,
                       engagement_id: str) -> list[Finding]:
    """Build findings from parsed scan results. Pure — unit-tested."""
    out: list[Finding] = []

    if lf:
        addr = f"rfid:{lf['tech']}:{lf.get('id') or '?'}"
        out.append(Finding(
            type="rfid_cloneable", severity="critical", target_addr=addr,
            description=(f"125 kHz {lf['tech']} tag has a static id "
                         f"({lf.get('id') or 'unknown'}) and can be cloned onto a "
                         "blank/T55xx — any holder of the badge for a moment can "
                         "duplicate it"),
            remediation=("Migrate to a cryptographic credential (e.g. MIFARE "
                         "DESFire EV3, SEOS, iCLASS SE) with mutual authentication"),
            evidence={"tech": lf["tech"], "id": lf.get("id", "")},
            engagement_id=engagement_id,
        ))

    if hf:
        addr = f"nfc:{hf['tech']}:{hf.get('uid') or '?'}"
        out.append(Finding(
            type="nfc_card_detected", severity="info", target_addr=addr,
            description=f"{hf['tech']} card detected (UID {hf.get('uid') or 'unknown'})",
            remediation="Inventory only",
            evidence={"tech": hf["tech"], "uid": hf.get("uid", "")},
            engagement_id=engagement_id,
        ))
        if pwn and pwn.get("default_key_used"):
            out.append(Finding(
                type="nfc_default_key", severity="high", target_addr=addr,
                description=(f"{hf['tech']} card has sectors protected by a default "
                             "transport key — contents are readable/writable without "
                             "the real key"),
                remediation=("Provision unique per-card diversified keys; never ship "
                             "cards with default keys"),
                evidence={"tech": hf["tech"], "uid": hf.get("uid", ""),
                          "keys": pwn.get("keys", [])},
                engagement_id=engagement_id,
            ))
        if pwn and pwn.get("crypto1_cracked"):
            out.append(Finding(
                type="nfc_crypto1_cracked", severity="high", target_addr=addr,
                description=(f"{hf['tech']} keys were recovered via Crypto1 "
                             f"weaknesses ({pwn.get('keys_found', 0)} key(s))"
                             + (" and the card was dumped — it is fully cloneable"
                                if pwn.get("dumped") else "")),
                remediation=("Replace MIFARE Classic (Crypto1 is broken) with "
                             "AES-based cards such as DESFire EV3"),
                evidence={"tech": hf["tech"], "uid": hf.get("uid", ""),
                          "keys_found": pwn.get("keys_found", 0),
                          "dumped": pwn.get("dumped", False)},
                engagement_id=engagement_id,
            ))

    return out


def _pm3(client: str, command: str, timeout: int) -> str:
    """Run one pm3 client command and return its output. UNVERIFIED on hardware.

    `proxmark3 <port> -c "<cmd>"` / `pm3 -c` runs one command and quits. ERR-level
    lines go to stderr, everything else to stdout, so both streams are merged.
    """
    try:
        res = subprocess.run(
            [client, "-c", command],
            capture_output=True, text=True, timeout=timeout,
        )
        return (res.stdout or "") + (res.stderr or "")
    except subprocess.TimeoutExpired:
        log.warning(f"[S30] '{command}' timed out")
        return ""
    except OSError as exc:
        log.error(f"[S30] could not run {client}: {exc}")
        return ""


def run(engagement_id: str, autopwn: bool | None = None) -> int:
    """Identify a presented card and test it. Returns the finding count."""
    client = client_available()
    if client is None:
        log.warning(
            "[S30] Proxmark3 client (pm3) not found — install it (scripts/install.sh) "
            "and connect a Proxmark3. Stage skipped."
        )
        return 0

    autopwn = config.PROXMARK_AUTOPWN if autopwn is None else autopwn
    to = config.PROXMARK_CMD_TIMEOUT

    log.info("[S30] Identifying LF (125 kHz) tag ...")
    lf = parse_lf_search(_pm3(client, "lf search", to))
    log.info("[S30] Identifying HF (13.56 MHz) card ...")
    hf = parse_hf_search(_pm3(client, "hf search", to))

    pwn = None
    if hf and hf["tech"] == "MIFARE Classic" and autopwn:
        log.info("[S30] MIFARE Classic — attempting key recovery (hf mf autopwn) ...")
        pwn = parse_autopwn(_pm3(client, "hf mf autopwn", config.PROXMARK_AUTOPWN_TIMEOUT))

    findings = findings_from_scan(lf, hf, pwn, engagement_id)
    if not findings:
        log.info("[S30] No card detected (present a card to the Proxmark antenna).")
        return 0

    for f in findings:
        insert_finding(f)
        log.info(f"FINDING [{f.severity}] {f.type}: {f.target_addr}")
    return len(findings)
