from datetime import datetime, timezone
from pathlib import Path

from core.db import get_targets, get_findings
from core.logger import get_logger
from core.triage import enrich, severity_rank, SEV_ORDER
import config

log = get_logger("markdown_report")

_CONF_ORDER = ("confirmed", "likely", "potential")

# finding-type prefix / name -> protocol label, for the dynamic title line
_PROTO_HINTS = (
    ("ble", "BLE"),
    ("gatt", "BLE"),
    ("pairing", "BLE"),
    ("l2cap", "BLE"),
    ("mitm", "BLE"),
    ("identity_clone", "BLE"),
    ("weak_pairing", "BLE"),
    ("cve_match", "BLE"),
    ("esb", "ESB"),
    ("unifying", "Logitech Unifying"),
    ("mousejack", "Logitech Unifying"),
    ("zigbee", "ZigBee"),
    ("dot15d4", "802.15.4"),
    ("rf4ce", "RF4CE"),
    ("lora", "LoRaWAN"),
    ("btc", "Bluetooth Classic"),
    ("subghz", "Sub-GHz"),
    ("phy", "Sub-GHz"),
)


def _protocols(findings: list[dict]) -> list[str]:
    labels: list[str] = []
    for f in findings:
        t = f.get("type", "") or ""
        for prefix, label in _PROTO_HINTS:
            if t.startswith(prefix) and label not in labels:
                labels.append(label)
    return labels


def _row(finding: dict) -> dict:
    """Merge a finding row with its triage enrichment."""
    meta = enrich(finding)
    merged = dict(finding)
    # a stage-set value wins over the derived one
    merged["confidence"] = finding.get("confidence") or meta["confidence"]
    merged["cwe"] = finding.get("cwe") or meta["cwe"]
    merged["cvss_display"] = (
        f"{finding['cvss_score']:.1f}"
        if finding.get("cvss_score") is not None
        else f"{meta['cvss_score']:.1f} (nominal)"
    )
    merged["cvss_band"] = meta["cvss_band"]
    merged["cve"] = meta["cve"]
    return merged


def generate(engagement_id: str, name: str, location: str) -> Path:
    targets = get_targets(engagement_id)
    findings = [_row(f) for f in get_findings(engagement_id)]

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    protos = _protocols(findings)
    title = "Wireless Red Team Report"

    sev_counts: dict[str, int] = {}
    conf_counts: dict[str, int] = {}
    for f in findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
        conf_counts[f["confidence"]] = conf_counts.get(f["confidence"], 0) + 1

    actionable = sum(
        c for s, c in sev_counts.items() if s in ("critical", "high", "medium")
    )
    confirmed = conf_counts.get("confirmed", 0)
    potential = conf_counts.get("potential", 0)

    lines: list[str] = [
        f"# {title}",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Engagement | {name} ({engagement_id}) |",
        f"| Location | {location or 'unspecified'} |",
        f"| Generated | {ts} |",
        f"| Protocols assessed | {', '.join(protos) or 'none'} |",
        f"| Targets | {len(targets)} |",
        f"| Findings | {len(findings)} |",
        "",
        "## Executive Summary",
        "",
        f"This engagement surveyed **{len(targets)} wireless device(s)** across "
        f"{', '.join(protos) or 'the available RF protocols'} and recorded "
        f"**{len(findings)} finding(s)**, of which **{actionable}** are rated "
        f"medium severity or higher.",
        "",
        f"**{confirmed}** finding(s) are *confirmed* — an action was demonstrated "
        f"or key material was captured on the air. **{potential}** finding(s) are "
        f"*potential* — a vulnerable-looking service or profile was observed but "
        f"the weakness was not actively demonstrated, and these require analyst "
        f"triage before remediation is prioritised.",
        "",
        "Confidence is reported separately from severity: severity is the impact "
        "if the weakness is real; confidence is how strongly this engagement "
        "demonstrated it. CVSS figures marked *(nominal)* are the band midpoint "
        "derived from the qualitative severity — for findings tied to a CVE, the "
        "linked NVD entry is the authoritative base score.",
        "",
    ]

    # ── summary tables ─────────────────────────────────────────────────────
    lines += ["## Finding Summary", "", "| Severity | Count |", "|---|---|"]
    for s in SEV_ORDER:
        if sev_counts.get(s):
            lines.append(f"| {s.upper()} | {sev_counts[s]} |")
    lines += ["", "| Confidence | Count |", "|---|---|"]
    for c in _CONF_ORDER:
        if conf_counts.get(c):
            lines.append(f"| {c.capitalize()} | {conf_counts[c]} |")
    lines.append("")

    # ── findings detail, sorted by severity then confidence ────────────────
    if findings:
        findings.sort(
            key=lambda f: (
                severity_rank(f["severity"]),
                _CONF_ORDER.index(f["confidence"])
                if f["confidence"] in _CONF_ORDER
                else 9,
            )
        )
        lines += ["## Findings Detail", ""]
        for i, f in enumerate(findings, 1):
            lines.append(
                f"### {i}. [{f['severity'].upper()}] "
                f"[{f['confidence'].upper()}] {f['type']} — {f['target_addr']}"
            )
            lines.append("")
            lines.append("| Attribute | Value |")
            lines.append("|---|---|")
            lines.append(f"| Severity | {f['severity'].upper()} |")
            lines.append(f"| Confidence | {f['confidence']} |")
            lines.append(f"| CVSS (v3.1) | {f['cvss_display']} — {f['cvss_band']} |")
            if f["cwe"]:
                lines.append(f"| CWE | {f['cwe']} |")
            if f["cve"]:
                lines.append(
                    f"| CVE | [{f['cve']}](https://nvd.nist.gov/vuln/detail/{f['cve']}) |"
                )
            lines.append(f"| Target | {f['target_addr']} |")
            if f.get("pcap_path"):
                lines.append(f"| Evidence PCAP | `{f['pcap_path']}` |")
            lines.append("")
            lines.append(f"**Description:** {f['description']}")
            lines.append("")
            lines.append(f"**Remediation:** {f['remediation']}")
            lines.append("")
            lines.append("---")
            lines.append("")

    # ── target inventory ───────────────────────────────────────────────────
    lines += [
        "## Target Inventory",
        "",
        "| BD Address | Type | Class | Conn | Risk | RSSI | Name |",
        "|---|---|---|---|---|---|---|",
    ]
    for t in targets:
        lines.append(
            f"| {t['bd_address']} | {t['address_type']} | "
            f"{t['device_class']} | "
            f"{'Y' if t['connectable'] else 'N'} | "
            f"{t['risk_score']} | "
            f"{t['rssi_avg']:.0f} | "
            f"{t['name'] or '--'} |"
        )
    lines.append("")

    report_path = config.REPORT_DIR / f"report_{engagement_id}.md"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("\n".join(lines), encoding="utf-8")
    log.info(f"Markdown report written to {report_path}")
    return report_path
