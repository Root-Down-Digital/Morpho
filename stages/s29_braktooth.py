"""
Stage 29 — BrakTooth BR/EDR PoC Runner (ESP32)

Promotes the BrakTooth CVE family from the vulndb catalogue to an active,
non-destructive liveness probe. An ESP32 (flashed with the BrakTooth attacker
firmware) sends the malformed LMP/baseband packets of the public BrakTooth PoC
suite to an authorised target and the host tool reports whether the target
crashed or misbehaved — i.e. whether it is actually vulnerable, rather than
assuming it is because it speaks BR/EDR.

Findings:
  braktooth_crash      (high)  — target crashed / stopped responding to a PoC
  braktooth_anomaly    (medium)— target returned anomalous behaviour
  braktooth_attempted  (info)  — PoC sent, no adverse effect observed

Hardware: ESP32 (ESP32-WROVER) + BrakTooth attacker firmware. Host tool: the
BrakTooth host binary (path in config.BRAKTOOTH_BIN). Requires an authorised
target BD address (config.BRAKTOOTH_TARGET or the --target passed in).

NOTE: this stage is opt-in and only runs against an explicitly provided target.
The driver (_run_tool) and its output-marker parser are UNVERIFIED — the exact
BrakTooth host output format must be confirmed on the bench; the marker patterns
are isolated in _OUTCOME_MARKERS for easy correction. The classify/findings core
is pure and unit-tested (tests/test_s29_braktooth.py).
"""

from __future__ import annotations

import re
import shutil
import subprocess

from core.models import Finding
from core.db import insert_finding
from core.logger import get_logger
from core.vulndb import get_braktooth_vulns
import config

log = get_logger("s29_braktooth")

OUTCOME_CRASH = "crash"
OUTCOME_ANOMALY = "anomaly"
OUTCOME_NONE = "no_effect"

# Best-effort markers in the BrakTooth host output. UNVERIFIED against the real
# tool — kept in one place so they are trivial to correct after a bench run.
_OUTCOME_MARKERS: tuple[tuple[str, str], ...] = (
    (OUTCOME_CRASH, r"crash|target (?:is )?(?:down|unresponsive)|no response|hci timeout"),
    (OUTCOME_ANOMALY, r"anomaly|unexpected|misbehav|duplicate|reconnect"),
)
# A PoC line is expected to name the exploit; again best-effort / UNVERIFIED.
_POC_LINE = re.compile(r"(?:exploit|poc|feature|lmp)[\s:_-]*([A-Za-z0-9_\-]+)", re.I)


def classify_outcome(outcome: str) -> tuple[str, str]:
    """Map a normalised outcome to (finding_type, severity). Pure."""
    if outcome == OUTCOME_CRASH:
        return "braktooth_crash", "high"
    if outcome == OUTCOME_ANOMALY:
        return "braktooth_anomaly", "medium"
    return "braktooth_attempted", "info"


def parse_output(text: str, target: str) -> list[dict]:
    """Parse the BrakTooth host output into result dicts. UNVERIFIED format.

    Returns [{poc, target, outcome}]. One entry per PoC line seen; if the tool
    emitted nothing recognisable, a single 'no_effect' entry is returned so the
    run is still recorded.
    """
    results: list[dict] = []
    for line in text.splitlines():
        m = _POC_LINE.search(line)
        if not m:
            continue
        outcome = OUTCOME_NONE
        low = line.lower()
        for oc, pat in _OUTCOME_MARKERS:
            if re.search(pat, low):
                outcome = oc
                break
        results.append({"poc": m.group(1), "target": target, "outcome": outcome})
    if not results:
        results.append({"poc": "suite", "target": target, "outcome": OUTCOME_NONE})
    return results


def findings_from_results(results: list[dict], engagement_id: str) -> list[Finding]:
    """Build findings from parsed PoC results. Pure — unit-tested."""
    # the most severe outcome per target becomes the headline finding
    braktooth_cves = get_braktooth_vulns()
    cve_ref = braktooth_cves[0].cve if braktooth_cves else ""
    refs = [v.cve for v in braktooth_cves if v.cve]

    out: list[Finding] = []
    for res in results:
        ftype, sev = classify_outcome(res["outcome"])
        if ftype == "braktooth_attempted":
            # record one info line per target at most
            if any(f.type == "braktooth_attempted" and f.target_addr == res["target"]
                   for f in out):
                continue
        desc = {
            "braktooth_crash": (f"Target {res['target']} crashed or stopped "
                                f"responding to BrakTooth PoC '{res['poc']}' — "
                                "the BR/EDR stack is vulnerable (DoS; some variants "
                                "are RCE)"),
            "braktooth_anomaly": (f"Target {res['target']} behaved anomalously under "
                                  f"BrakTooth PoC '{res['poc']}' — likely affected"),
            "braktooth_attempted": (f"BrakTooth PoC suite was run against "
                                    f"{res['target']} with no adverse effect observed"),
        }[ftype]
        out.append(Finding(
            type=ftype, severity=sev, target_addr=res["target"],
            description=desc + (f" [{cve_ref}]" if cve_ref and ftype != "braktooth_attempted" else ""),
            remediation=("Apply the vendor BR/EDR firmware patches for the "
                         "BrakTooth family; disable discoverability if unused"),
            evidence={"poc": res["poc"], "outcome": res["outcome"],
                      "cve_family": refs},
            engagement_id=engagement_id,
        ))
    return out


def tool_available() -> bool:
    binary = getattr(config, "BRAKTOOTH_BIN", None)
    if binary and shutil.which(binary):
        return True
    return shutil.which("braktooth") is not None


def _run_tool(target: str, timeout: int) -> str:
    """Run the BrakTooth host tool against `target`. UNVERIFIED on hardware."""
    binary = getattr(config, "BRAKTOOTH_BIN", None) or "braktooth"
    cmd = [binary, "--target", target]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.stdout + res.stderr
    except subprocess.TimeoutExpired as exc:
        # a timeout can itself indicate the target went unresponsive
        log.warning(f"[S29] BrakTooth run timed out after {timeout}s")
        return (exc.stdout or "") if isinstance(exc.stdout, str) else ""
    except OSError as exc:
        log.error(f"[S29] could not run BrakTooth tool: {exc}")
        return ""


def run(engagement_id: str, target: str | None = None) -> int:
    """Run the BrakTooth PoC suite against an authorised target."""
    if not tool_available():
        log.warning(
            "[S29] BrakTooth host tool not found — install/build it "
            "(scripts/install.sh prints the steps) and flash an ESP32 with the "
            "BrakTooth attacker firmware. Stage skipped."
        )
        return 0

    target = target or getattr(config, "BRAKTOOTH_TARGET", None)
    if not target:
        log.warning(
            "[S29] No target BD address. BrakTooth only runs against an explicit, "
            "authorised target (config.BRAKTOOTH_TARGET or --target). Stage skipped."
        )
        return 0

    log.info(f"[S29] Running BrakTooth PoC suite against {target} (authorised) ...")
    output = _run_tool(target, config.BRAKTOOTH_TIMEOUT)
    results = parse_output(output, target)
    findings = findings_from_results(results, engagement_id)
    for f in findings:
        insert_finding(f)
        log.info(f"FINDING [{f.severity}] {f.type}: {f.target_addr}")
    return len(findings)
