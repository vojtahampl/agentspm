"""SARIF 2.1.0 renderer — hand-built (no SARIF library dependency).

Mapping (FR-09 / AK-07):

* rules come from ``controls.yaml`` (id, title, description, remediation,
  default level from the control severity),
* results come from the findings: ``fail`` -> kind ``fail`` with the
  severity-derived level (high -> error, medium -> warning, low -> note),
  ``pass`` -> kind ``pass``, and **unknown -> kind ``review``** with level
  ``none`` — a coverage gap is something to review, never a failure (INV-02),
* the subject URN is reported as a logical location; the stable finding id
  becomes a partial fingerprint,
* the report header (graph hash, retention, coverage, disclaimer) rides in
  ``runs[0].properties`` so SARIF consumers keep the evidence context.

Output is deterministic: sorted keys, no clock (FR-10).
"""

from __future__ import annotations

import json
from typing import Any

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/"
    "sarif-schema-2.1.0.json"
)
_INFORMATION_URI = "https://github.com/vojtahampl/agentspm"

_SEVERITY_LEVEL = {"high": "error", "medium": "warning", "low": "note"}


def _rule(control: dict[str, Any]) -> dict[str, Any]:
    severity = str(control.get("severity", "medium"))
    rule: dict[str, Any] = {
        "id": str(control["id"]),
        "shortDescription": {"text": str(control.get("title", control["id"]))},
        "defaultConfiguration": {"level": _SEVERITY_LEVEL.get(severity, "warning")},
        "properties": {
            "domain": str(control.get("domain", "")),
            "severity": severity,
        },
    }
    description = control.get("description")
    if description:
        rule["fullDescription"] = {"text": str(description).strip()}
    remediation = control.get("remediation")
    if remediation:
        rule["help"] = {"text": str(remediation).strip()}
    return rule


def _result(
    finding: dict[str, Any], rule_index: dict[str, int], titles: dict[str, str]
) -> dict[str, Any]:
    control_id = str(finding["control_id"])
    result = str(finding["result"])
    severity = str(finding["severity"])
    if result == "fail":
        kind = "fail"
        level = _SEVERITY_LEVEL.get(severity, "warning")
        verb = "fail"
    elif result == "pass":
        kind = "pass"
        level = "none"
        verb = "pass"
    else:
        # INV-02: unknown is a coverage gap — review, never a failure.
        kind = "review"
        level = "none"
        verb = "unknown (decisive attribute not collected)"
    title = titles.get(control_id, control_id)
    message = f"{control_id} ({title}): {verb} for {finding['subject_id']}"
    reasons = finding["evidence"].get("unknown_if")
    if result == "unknown" and isinstance(reasons, list) and reasons:
        message += " — " + "; ".join(str(reason) for reason in reasons)
    sarif_result: dict[str, Any] = {
        "ruleId": control_id,
        "kind": kind,
        "level": level,
        "message": {"text": message},
        "locations": [
            {
                "logicalLocations": [
                    {"fullyQualifiedName": str(finding["subject_id"])}
                ]
            }
        ],
        "partialFingerprints": {"agentspmFindingId/v1": str(finding["id"])},
        "properties": {
            "result": result,
            "severity": severity,
            # Use the finding-level label computed from the decisive inputs'
            # provenance (same as md/json), not the asset source block — SARIF
            # feeds code-scanning, so an attested label on a declared-decided
            # finding would mislead a machine consumer (audit 2A8).
            "trust_class": str(
                finding.get("trust_class", finding["source"].get("trust_class", "declared"))
            ),
        },
    }
    if control_id in rule_index:
        sarif_result["ruleIndex"] = rule_index[control_id]
    return sarif_result


def render_sarif(report: dict[str, Any], controls: list[dict[str, Any]]) -> str:
    """Render the report model to a SARIF 2.1.0 document."""
    header = report["header"]
    ordered_controls = sorted(controls, key=lambda control: str(control["id"]))
    rules = [_rule(control) for control in ordered_controls]
    rule_index = {rule["id"]: index for index, rule in enumerate(rules)}
    titles = {
        str(control["id"]): str(control.get("title", "")) for control in ordered_controls
    }

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "agentspm",
                "informationUri": _INFORMATION_URI,
                "semanticVersion": str(header["policy_pack_version"]),
                "rules": rules,
            }
        },
        "automationDetails": {"id": f"agentspm/{header['scan_id']}"},
        "results": [
            _result(finding, rule_index, titles) for finding in report["findings"]
        ],
        "properties": {
            "profile": header["profile"],
            "classification": header["classification"],
            "generated_at": header["generated_at"],
            "graph_hash": header["graph_hash"],
            "retention": header["retention"],
            "coverage": report["coverage"],
            "suspected_duplicates": report["suspected_duplicates"],
            "urn_conflicts": report.get("urn_conflicts") or [],
            "disclaimer": header["disclaimer"],
            "synthetic_data": header["synthetic_data"],
        },
    }
    if header.get("synthetic_note"):
        run["properties"]["synthetic_note"] = header["synthetic_note"]

    document = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run],
    }
    return (
        json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False)
        + "\n"
    )


__all__ = ["SARIF_SCHEMA", "SARIF_VERSION", "render_sarif"]
