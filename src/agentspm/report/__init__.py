"""Reporter: assembles the report model consumed by the md/json/sarif renderers.

Header contract (AK-11 / FR-09 / FR-10): every report carries the
deterministic ``graph_hash`` (canonical serialization), ``scan_id``,
``policy_pack_version``, the ACTIVE retention from the deployment config, the
coverage block (pass/fail/unknown counted separately — unknown is NEVER a
fail, INV-02 — plus dropped-document counters from validation), the
``maps_to`` verify disclaimer, the document classification, and — whenever
the data came from the mock collector — the "generated over synthetic
fixtures" note (claims rule from the F4 delta addendum).

Determinism (FR-10): the report timestamp is the persisted scan time from
``meta``, never the rendering clock; two renders over the same graph and
findings are byte-identical.
"""

from __future__ import annotations

# NOTE: aliased import — importing the agentspm.report.json submodule sets a
# "json" attribute on this package, which would shadow a plain `import json`.
import json as _stdlib_json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from agentspm.graph.derive import (
    EVENTS_TRUNCATED_META,
    GRAPH_HASH_META,
    SHADOW_AGENTS_META,
    UNATTESTED_DECLARATIONS_META,
)
from agentspm.graph.merge import (
    PARTIAL_SCAN_META,
    SUSPECTED_DUPLICATES_META,
    URN_CONFLICTS_META,
)
from agentspm.graph.store import GraphStore

# meta keys written by the scan/evaluate commands and read back here.
META_SCAN_ID = "scan_id"
META_SCAN_TIME = "scan_time"
META_SCAN_COLLECTORS = "scan_collectors"
META_DROPPED_DOCUMENTS = "dropped_documents"
META_SYNTHETIC_DATA = "synthetic_data"
META_POLICY_PACK_VERSION = "policy_pack_version"
META_POLICY_PACK_HASH = "policy_pack_hash"
META_FINDINGS_DROPPED = "findings_dropped"

ENV_EVIDENCE_STORE = "AGENTSPM_EVIDENCE_STORE"

DEFAULT_RETENTION_DAYS = 90
DEFAULT_CLASSIFICATION = "internal"

REPORT_FORMATS = ("md", "json", "sarif")
REPORT_PROFILES = ("redacted", "full")

#: maps_to verify disclaimer — honest language only (AK-10): the report
#: checks posture signals; it never promises a regulatory outcome.
VERIFY_DISCLAIMER = (
    "All framework mappings (maps_to) in the policy pack carry status "
    "'verify': they are working references that no person in a compliance "
    "role has confirmed yet. This report checks posture signals against the "
    "policy pack; it is not legal advice and it does not certify any "
    "regulatory outcome."
)

#: claims rule (F4 delta addendum, section 6): until a live collector run,
#: every output states that it was generated over synthetic fixtures.
SYNTHETIC_NOTE = (
    "Generated over synthetic fixtures (mock gateway collector): the "
    "findings describe test data, not a live environment."
)


class ReportError(Exception):
    """The report cannot be assembled (missing scan/evaluate state)."""


def resolve_evidence_store(
    config: Mapping[str, Any], env: Mapping[str, str] | None = None
) -> Path | None:
    """Evidence store path: config value (env-expanded) first, env var second."""
    environment = env if env is not None else os.environ
    configured = config.get("evidence_store")
    if isinstance(configured, str) and configured:
        return Path(configured)
    from_env = environment.get(ENV_EVIDENCE_STORE)
    if from_env:
        return Path(from_env)
    return None


def active_retention(config: Mapping[str, Any]) -> dict[str, int]:
    """ACTIVE retention (K-1): config values, built-in default 90/90 days."""
    retention = config.get("retention")
    block = retention if isinstance(retention, Mapping) else {}
    return {
        "raw_days": int(block.get("raw_days", DEFAULT_RETENTION_DAYS)),
        "redacted_days": int(block.get("redacted_days", DEFAULT_RETENTION_DAYS)),
    }


def load_controls(policies_dir: Path) -> list[dict[str, Any]]:
    """Controls metadata from ``controls.yaml`` (SARIF rules, MD titles)."""
    path = policies_dir / "controls.yaml"
    if not path.is_file():
        raise ReportError(f"controls.yaml not found at {path}")
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict) or not isinstance(loaded.get("controls"), list):
        raise ReportError(f"controls.yaml at {path} has an unexpected shape")
    return [dict(item) for item in loaded["controls"]]


def _coverage(
    findings: list[dict[str, Any]], store: GraphStore
) -> dict[str, Any]:
    passed = sum(1 for f in findings if f["result"] == "pass")
    failed = sum(1 for f in findings if f["result"] == "fail")
    unknown = sum(1 for f in findings if f["result"] == "unknown")
    total = len(findings)
    decided = passed + failed
    coverage_percent = round(100.0 * decided / total, 1) if total else 0.0

    asset_rows = store.list_asset_rows()
    by_kind: dict[str, int] = {}
    for row in asset_rows:
        by_kind[row.kind] = by_kind.get(row.kind, 0) + 1

    dropped = store.get_meta_json(META_DROPPED_DOCUMENTS) or {
        "total": 0,
        "by_collector": {},
    }
    findings_dropped_raw = store.get_meta(META_FINDINGS_DROPPED)
    return {
        "findings_total": total,
        "pass": passed,
        "fail": failed,
        # INV-02: unknown is coverage, never a failure — reported separately.
        "unknown": unknown,
        "coverage_percent": coverage_percent,
        "dropped_documents": dropped,
        "findings_dropped": int(findings_dropped_raw) if findings_dropped_raw else 0,
        "assets_total": len(asset_rows),
        "assets_by_kind": dict(sorted(by_kind.items())),
        "collectors": store.get_meta_json(META_SCAN_COLLECTORS) or {},
        "partial_scan": store.get_meta_json(PARTIAL_SCAN_META) or {},
        "shadow_agents": store.get_meta_json(SHADOW_AGENTS_META) or [],
        "unattested_declarations": store.get_meta_json(
            UNATTESTED_DECLARATIONS_META
        ) or [],
        # Explicit accumulator-truncation marker (audit 2A2): eviction of shadow
        # observation records is data loss and must be visible, never silent.
        "events_observed_truncated": store.get_meta_json(EVENTS_TRUNCATED_META) or {},
    }


def _finding_trust_class(
    store: GraphStore,
    inputs_by_control: Mapping[str, list[str]],
    kind_by_id: Mapping[str, str],
    finding: Mapping[str, Any],
) -> str:
    """Trust label from the per-attribute provenance of the control's INPUTS,
    weakest class wins — NOT the asset's primary ``source`` block.

    ``finding.source`` is the source of the asset's latest contribution, which
    can be ``attested`` even when the attribute that decided the result (e.g.
    ``owner`` for INV-001) was merged from a ``declared`` collector. The label
    is only ``attested`` when every decisive input attribute of the subject has
    attested provenance; any declared input, or no provable provenance, yields
    ``declared`` (audit 0.1.5). Cross-asset inputs (a neighbour's attribute)
    are bounded out: only the subject's own attributes are assessed here."""
    subject_id = str(finding["subject_id"])
    subject_kind = kind_by_id.get(subject_id)
    inputs = inputs_by_control.get(str(finding["control_id"]), [])
    provenance = {row.attr: row.trust_class for row in store.provenance_for(subject_id)}
    classes: list[str] = []
    for spec in inputs:
        kind, _, attr = spec.partition(".")
        if not attr or (subject_kind and kind != subject_kind):
            continue
        trust = provenance.get(attr)
        if trust:
            classes.append(trust)
    if not classes:
        return "declared"  # no provable attested input → never claim attested
    return "attested" if all(trust == "attested" for trust in classes) else "declared"


def build_report(
    store: GraphStore,
    config: Mapping[str, Any],
    *,
    profile: str,
    controls: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Assemble the (unredacted) report model from the store and the config.

    When ``controls`` is supplied, each finding's ``trust_class`` is recomputed
    from the per-attribute provenance of the control's inputs (audit 0.1.5);
    without it the display falls back to the asset source block."""
    scan_id = store.get_meta(META_SCAN_ID)
    scan_time = store.get_meta(META_SCAN_TIME)
    graph_hash = store.get_meta(GRAPH_HASH_META)
    if not scan_id or not scan_time or not graph_hash:
        raise ReportError(
            "no scan state found in the database — run `agentspm scan` first"
        )
    policy_pack_version = store.get_meta(META_POLICY_PACK_VERSION)
    if not policy_pack_version:
        raise ReportError(
            "no evaluation state found in the database — run `agentspm evaluate` first"
        )

    findings = [
        {
            "id": row.id,
            "control_id": row.control_id,
            "subject_id": row.subject_id,
            "result": row.result,
            "severity": row.severity,
            "evidence": _stdlib_json.loads(row.evidence),
            "source": _stdlib_json.loads(row.source),
            "scan_id": row.scan_id,
            "policy_pack_version": row.policy_pack_version,
        }
        for row in store.list_findings()
    ]
    # A report must describe the graph its findings were evaluated over: if a
    # newer `scan` ran without a fresh `evaluate`, the header scan_id advances
    # while the stored findings still carry the previous one (audit 2A9).
    stale_scan_ids = {f["scan_id"] for f in findings if f["scan_id"] != scan_id}
    if stale_scan_ids:
        raise ReportError(
            f"findings were evaluated over a different scan ({sorted(stale_scan_ids)}) "
            f"than the current scan {scan_id!r} — run `agentspm evaluate` before "
            "`report`"
        )
    # Trust label from the decisive inputs' provenance, not the asset source.
    inputs_by_control: dict[str, list[str]] = {}
    for control in controls or []:
        cid = control.get("id")
        inp = control.get("inputs")
        if isinstance(cid, str) and isinstance(inp, list):
            inputs_by_control[cid] = [str(item) for item in inp]
    kind_by_id = {row.id: row.kind for row in store.list_asset_rows()}
    for finding in findings:
        finding["trust_class"] = _finding_trust_class(
            store, inputs_by_control, kind_by_id, finding
        )
    report_config = config.get("report")
    report_block = report_config if isinstance(report_config, Mapping) else {}
    classification = str(report_block.get("classification", DEFAULT_CLASSIFICATION))
    synthetic = store.get_meta(META_SYNTHETIC_DATA) == "true"
    duplicates = store.get_meta_json(SUSPECTED_DUPLICATES_META) or []

    report: dict[str, Any] = {
        "header": {
            "title": "agentspm posture report",
            "profile": profile,
            "classification": classification,
            # Deterministic (FR-10): the persisted scan time, never "now".
            "generated_at": scan_time,
            "scan_id": scan_id,
            "graph_hash": graph_hash,
            "policy_pack_version": policy_pack_version,
            "policy_pack_hash": store.get_meta(META_POLICY_PACK_HASH) or "",
            "retention": active_retention(config),
            "disclaimer": VERIFY_DISCLAIMER,
            "synthetic_data": synthetic,
        },
        "coverage": _coverage(findings, store),
        "findings": findings,
        "suspected_duplicates": [list(pair) for pair in duplicates],
        # Cross-collector conflicts on the same URN attribute (audit 2A5): the
        # attested winner holds, but the dispute is part of the report.
        "urn_conflicts": store.get_meta_json(URN_CONFLICTS_META) or [],
    }
    if synthetic:
        report["header"]["synthetic_note"] = SYNTHETIC_NOTE
    return report


__all__ = [
    "DEFAULT_CLASSIFICATION",
    "DEFAULT_RETENTION_DAYS",
    "ENV_EVIDENCE_STORE",
    "META_DROPPED_DOCUMENTS",
    "META_FINDINGS_DROPPED",
    "META_POLICY_PACK_VERSION",
    "META_SCAN_COLLECTORS",
    "META_SCAN_ID",
    "META_SCAN_TIME",
    "META_SYNTHETIC_DATA",
    "REPORT_FORMATS",
    "REPORT_PROFILES",
    "SYNTHETIC_NOTE",
    "VERIFY_DISCLAIMER",
    "ReportError",
    "active_retention",
    "build_report",
    "load_controls",
    "resolve_evidence_store",
]
