"""
output/sarif_report.py — SARIF 2.1.0 export.

SARIF is the standard interchange format for security findings: GitHub code
scanning, DefectDojo, and most triage platforms ingest it directly. One result
per finding; one rule per finding type. RF findings have no source file, so the
target BD address is recorded as a logical location and any evidence PCAP as an
artifact.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from core.db import get_findings
from core.logger import get_logger
from core.triage import enrich
import config

log = get_logger("sarif_report")

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

# SARIF result levels
_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _level(severity: str) -> str:
    return _LEVEL.get((severity or "").lower(), "note")


def generate(engagement_id: str, name: str, location: str) -> Path:
    findings = get_findings(engagement_id)

    rules: dict[str, dict] = {}
    results: list[dict] = []

    for f in findings:
        meta = enrich(f)
        ftype = f.get("type", "unknown") or "unknown"
        severity = f.get("severity", "info") or "info"
        confidence = f.get("confidence") or meta["confidence"]
        cwe = f.get("cwe") or meta["cwe"]
        cve = meta["cve"]
        score = f["cvss_score"] if f.get("cvss_score") is not None else meta["cvss_score"]

        # one rule per finding type
        if ftype not in rules:
            rule: dict = {
                "id": ftype,
                "name": ftype,
                "shortDescription": {"text": f.get("description", ftype)},
                "properties": {"security-severity": f"{score:.1f}"},
            }
            if cwe:
                rule["properties"]["tags"] = ["security", cwe]
                rule["relationships"] = [{
                    "target": {
                        "id": cwe,
                        "toolComponent": {"name": "CWE"},
                    },
                    "kinds": ["relevant"],
                }]
            if cve:
                rule["helpUri"] = f"https://nvd.nist.gov/vuln/detail/{cve}"
            rules[ftype] = rule

        result: dict = {
            "ruleId": ftype,
            "level": _level(severity),
            "message": {"text": f.get("description", "")},
            "locations": [{
                "logicalLocations": [{
                    "name": f.get("target_addr", "unknown"),
                    "kind": "module",
                }],
            }],
            "partialFingerprints": {
                "morpho/v1": f"{engagement_id}:{ftype}:{f.get('target_addr','')}",
            },
            "properties": {
                "severity": severity,
                "confidence": confidence,
                "cvss_score": score,
                "cvss_nominal": f.get("cvss_score") is None,
                "cwe": cwe,
                "cve": cve,
                "remediation": f.get("remediation", ""),
            },
        }
        pcap = f.get("pcap_path")
        if pcap:
            result["locations"][0]["physicalLocation"] = {
                "artifactLocation": {"uri": str(pcap)},
            }
        results.append(result)

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Morpho",
                    "informationUri": "https://github.com/lukeswitz/Morpho",
                    "rules": list(rules.values()),
                },
            },
            "automationDetails": {
                "id": f"{name}/{engagement_id}",
                "description": {"text": f"Morpho engagement at {location or 'unspecified'}"},
            },
            "invocations": [{
                "executionSuccessful": True,
                "endTimeUtc": ts,
            }],
            "results": results,
        }],
    }

    report_path = config.REPORT_DIR / f"report_{engagement_id}.sarif"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(doc, indent=2, default=str), encoding="utf-8")
    log.info(f"SARIF report written to {report_path}")
    return report_path
