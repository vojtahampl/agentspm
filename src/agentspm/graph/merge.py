"""Merge stage: snapshot-replace per collector + attested precedence (INV-08).

Binding rules (consensus 07 / dev plan 09):

* **Snapshot-replace per collector, only after a successful COMPLETE
  collect.** A partial batch never touches the previous snapshot; it only
  sets the partial-scan marker (the report shows the staleness).
* **Cross-collector identity is exact URN equality only.** Near-identical
  URNs are never auto-merged; they are reported as *suspected duplicates*.
* **Attested precedence (INV-08):** for the attributes in
  :data:`ATTESTED_ONLY`, a gateway-attested value beats any declared value —
  regardless of recency. Last-wins applies only INSIDE a trust class.
  For all other attributes, plain last-wins per attribute (by
  ``source.collected_at``).
* **A known value is never clobbered by unknown:** a ``null`` candidate
  (unknown, INV-02) only wins when no non-null candidate exists.
* **``ai_act`` is declared-only and human-written.** A collector document
  carrying ``ai_act`` has the block ignored (and logged); merge never
  overwrites the human-maintained block (stored via
  :meth:`set_human_ai_act`).
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import structlog

from agentspm.canonical import canonical_json
from agentspm.graph.store import ContributionRow, EdgeRow, GraphStore, ProvenanceRow
from agentspm.models import AssetDocument

log = structlog.get_logger(__name__)

#: Attribute paths with attested precedence (INV-08). "status" applies to
#: EnforcementPoint documents only (EnforcementPoint.status).
ATTESTED_ONLY = frozenset(
    {
        "edges.routed_via",
        "controls.dlp_profile",
        "controls.audit_sink",
        "controls.human_in_loop",
        "status",
    }
)

PARTIAL_SCAN_META = "partial_scan"
SUSPECTED_DUPLICATES_META = "suspected_duplicates"
#: Cross-collector conflicts on the same URN attribute (audit 2A5): the
#: attested winner holds, but the conflict is persisted and listed in the
#: report — a log line alone is not "visible".
URN_CONFLICTS_META = "urn_attribute_conflicts"
_HUMAN_AI_ACT_PREFIX = "ai_act:"

_ENVELOPE_KEYS = frozenset({"id", "kind", "schema_version", "source", "ai_act", "edges"})
_LIST_EDGE_TYPES = ("consumed_by", "delegates_to", "loads", "reads", "uses_model", "writes")
_SINGLE_EDGE_TYPES = ("runs_as", "routed_via")
_TRUST_RANK = {"declared": 0, "attested": 1}


@dataclass(frozen=True)
class CollectorBatch:
    """One collect result. ``complete=False`` marks an aborted/partial collect."""

    collector: str
    documents: Sequence[AssetDocument]
    complete: bool = True
    reason: str | None = None


@dataclass(frozen=True)
class MergeResult:
    collector: str
    replaced: bool
    partial: bool
    merged_asset_ids: tuple[str, ...] = ()
    removed_asset_ids: tuple[str, ...] = ()
    suspected_duplicates: tuple[tuple[str, str], ...] = ()
    ignored_ai_act: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Candidate:
    value: Any
    trust_class: str
    collected_at: datetime
    collector: str
    raw_ref: str
    collected_at_raw: str

    def sort_key(self, *, attested_precedence: bool) -> tuple[int, datetime, str]:
        rank = _TRUST_RANK.get(self.trust_class, 0) if attested_precedence else 0
        return (rank, self.collected_at, self.collector)


@dataclass
class _MergedAsset:
    doc: dict[str, Any]
    provenance: list[ProvenanceRow] = field(default_factory=list)
    primary_collector: str = ""
    conflicts: list[dict[str, Any]] = field(default_factory=list)


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _flatten(doc: dict[str, Any]) -> dict[str, Any]:
    """Attribute paths for the per-attribute merge (envelope keys excluded).

    Plain dict blocks (controls, runtime, publisher) are flattened one level
    so the INV-08 granularity works; ``x-<org>`` extension blocks merge as a
    whole (their inner shape is not core contract).
    """
    paths: dict[str, Any] = {}
    for key, value in doc.items():
        if key in _ENVELOPE_KEYS:
            continue
        if isinstance(value, dict) and not key.startswith("x-"):
            for sub_key, sub_value in value.items():
                paths[f"{key}.{sub_key}"] = sub_value
        else:
            paths[key] = value
    return paths


def _set_path(doc: dict[str, Any], path: str, value: Any) -> None:
    head, _, tail = path.partition(".")
    if tail:
        block = doc.setdefault(head, {})
        block[tail] = value
    else:
        doc[head] = value


def _pick_winner(candidates: list[_Candidate], *, attested_precedence: bool) -> _Candidate:
    """Winner per attribute: known beats unknown, then (class, recency, name)."""
    non_null = [c for c in candidates if c.value is not None]
    pool = non_null if non_null else candidates
    return max(pool, key=lambda c: c.sort_key(attested_precedence=attested_precedence))


def _dump_document(model: AssetDocument) -> dict[str, Any]:
    """Model -> JSON dict preserving which keys the collector actually sent."""
    doc: dict[str, Any] = model.model_dump(mode="json", exclude_unset=True)
    # Normalize serialized timestamps to the Z suffix for stable comparisons.
    source = doc.get("source")
    if isinstance(source, dict) and isinstance(source.get("collected_at"), str):
        source["collected_at"] = source["collected_at"].replace("+00:00", "Z")
    if isinstance(doc.get("last_seen"), str):
        doc["last_seen"] = str(doc["last_seen"]).replace("+00:00", "Z")
    return doc


def _edge_rows_for(doc: dict[str, Any], collector: str, collected_at: str) -> list[EdgeRow]:
    edges = doc.get("edges") or {}
    rows: list[EdgeRow] = []

    def add(edge_type: str, dst: Any, attrs: dict[str, Any] | None = None) -> None:
        if isinstance(dst, str) and dst:
            rows.append(
                EdgeRow(
                    src=str(doc["id"]),
                    type=edge_type,
                    dst=dst,
                    source_collector=collector,
                    attrs=canonical_json(attrs) if attrs else None,
                    collected_at=collected_at,
                )
            )

    for edge_type in _SINGLE_EDGE_TYPES:
        add(edge_type, edges.get(edge_type))
    for edge_type in _LIST_EDGE_TYPES:
        for dst in edges.get(edge_type) or []:
            add(edge_type, dst)
    for invocation in edges.get("invokes") or []:
        if isinstance(invocation, dict):
            scopes = invocation.get("scopes")
            add("invokes", invocation.get("tool"), {"scopes": scopes} if scopes else None)
    return rows


def _merge_edges(
    contributions: list[tuple[_Candidate, dict[str, Any]]],
    kind: str,
    provenance: list[ProvenanceRow],
    asset_id: str,
) -> dict[str, Any]:
    merged: dict[str, Any] = {}

    def record(path: str, winner: _Candidate) -> None:
        provenance.append(
            ProvenanceRow(
                asset_id=asset_id,
                attr=path,
                collector=winner.collector,
                collected_at=winner.collected_at_raw,
                raw_ref=winner.raw_ref,
                trust_class=winner.trust_class,
            )
        )

    for edge_type in _SINGLE_EDGE_TYPES:
        path = f"edges.{edge_type}"
        candidates = [
            _Candidate(
                value=(meta_doc.get("edges") or {}).get(edge_type),
                trust_class=candidate.trust_class,
                collected_at=candidate.collected_at,
                collector=candidate.collector,
                raw_ref=candidate.raw_ref,
                collected_at_raw=candidate.collected_at_raw,
            )
            for candidate, meta_doc in contributions
            if edge_type in (meta_doc.get("edges") or {})
        ]
        if not candidates:
            continue
        winner = _pick_winner(candidates, attested_precedence=True)
        if winner.value is not None:
            merged[edge_type] = winner.value
        record(path, winner)

    for edge_type in _LIST_EDGE_TYPES:
        values: set[str] = set()
        latest: _Candidate | None = None
        for candidate, meta_doc in contributions:
            block = (meta_doc.get("edges") or {}).get(edge_type)
            if block is None:
                continue
            values.update(str(v) for v in block)
            if latest is None or candidate.sort_key(attested_precedence=False) > (
                latest.sort_key(attested_precedence=False)
            ):
                latest = candidate
        if latest is not None:
            merged[edge_type] = sorted(values)
            record(f"edges.{edge_type}", latest)

    invokes: dict[str, tuple[_Candidate, dict[str, Any]]] = {}
    for candidate, meta_doc in contributions:
        for invocation in (meta_doc.get("edges") or {}).get("invokes") or []:
            if not isinstance(invocation, dict):
                continue
            tool = str(invocation.get("tool"))
            current = invokes.get(tool)
            if current is None or candidate.sort_key(attested_precedence=False) > (
                current[0].sort_key(attested_precedence=False)
            ):
                invokes[tool] = (candidate, invocation)
    if invokes:
        merged["invokes"] = [invokes[tool][1] for tool in sorted(invokes)]
        latest_invoke = max(
            (candidate for candidate, _ in invokes.values()),
            key=lambda c: c.sort_key(attested_precedence=False),
        )
        record("edges.invokes", latest_invoke)

    return merged


def _merge_contributions(
    asset_id: str, rows: list[ContributionRow]
) -> _MergedAsset:
    contributions: list[tuple[_Candidate, dict[str, Any]]] = []
    for row in rows:
        doc = json.loads(row.doc)
        contributions.append(
            (
                _Candidate(
                    value=None,
                    trust_class=row.trust_class,
                    collected_at=_parse_ts(row.collected_at),
                    collector=row.collector,
                    raw_ref=row.raw_ref,
                    collected_at_raw=row.collected_at,
                ),
                doc,
            )
        )
    # Document-level primary = most recent contribution (collector tie-break).
    primary_candidate, primary_doc = max(
        contributions, key=lambda item: item[0].sort_key(attested_precedence=False)
    )
    kind = str(primary_doc["kind"])
    merged: dict[str, Any] = {
        "id": asset_id,
        "kind": kind,
        "schema_version": str(primary_doc.get("schema_version", "0.1")),
        "source": primary_doc["source"],
    }
    result = _MergedAsset(doc=merged, primary_collector=primary_candidate.collector)

    flattened = [(candidate, _flatten(doc)) for candidate, doc in contributions]
    all_paths: set[str] = set()
    for _, flat in flattened:
        all_paths.update(flat)
    for path in sorted(all_paths):
        candidates = [
            _Candidate(
                value=flat[path],
                trust_class=candidate.trust_class,
                collected_at=candidate.collected_at,
                collector=candidate.collector,
                raw_ref=candidate.raw_ref,
                collected_at_raw=candidate.collected_at_raw,
            )
            for candidate, flat in flattened
            if path in flat
        ]
        # Attested beats declared for EVERY attribute, not a fixed allowlist
        # (audit 2A5): a declared manifest in any scanned repo must not be able
        # to override an attested lifecycle/owner (or any attested value). It
        # may still FILL an attribute no attested source set.
        winner = _pick_winner(candidates, attested_precedence=True)
        _set_path(merged, path, winner.value)
        # Surface a cross-collector collision on the same URN attribute (audit
        # 2A5): two different collectors assert different non-null values. The
        # attested winner now holds, but the conflict is worth seeing.
        valued = [c for c in candidates if c.value is not None]
        distinct_values = {json.dumps(c.value, sort_keys=True, default=str) for c in valued}
        distinct_collectors = {c.collector for c in valued}
        if len(distinct_values) > 1 and len(distinct_collectors) > 1:
            log.warning(
                "urn_attribute_conflict",
                urn=asset_id,
                attribute=path,
                winner_collector=winner.collector,
                winner_trust=winner.trust_class,
                sources=sorted(distinct_collectors),
            )
            # Persisted (values deliberately excluded — a conflicting value can
            # be personal data; attribute + collectors identify the dispute).
            result.conflicts.append(
                {
                    "urn": asset_id,
                    "attribute": path,
                    "winner_collector": winner.collector,
                    "winner_trust": winner.trust_class,
                    "sources": sorted(distinct_collectors),
                }
            )
        result.provenance.append(
            ProvenanceRow(
                asset_id=asset_id,
                attr=path,
                collector=winner.collector,
                collected_at=winner.collected_at_raw,
                raw_ref=winner.raw_ref,
                trust_class=winner.trust_class,
            )
        )

    edges = _merge_edges(contributions, kind, result.provenance, asset_id)
    if edges:
        merged["edges"] = edges
    return result


def _suspected_duplicates(asset_ids: Sequence[str]) -> list[tuple[str, str]]:
    """Near-identical URNs (same kind segment, same normalized name) — never merged."""

    def normalized(urn: str) -> tuple[str, str]:
        parts = urn.split(":")
        kind_segment = parts[1] if len(parts) > 2 else ""
        name = parts[-1]
        return (kind_segment, re.sub(r"[-_.]", "", name.lower()))

    groups: dict[tuple[str, str], list[str]] = {}
    for urn in asset_ids:
        groups.setdefault(normalized(urn), []).append(urn)
    pairs: list[tuple[str, str]] = []
    for members in groups.values():
        unique = sorted(set(members))
        if len(unique) > 1:
            pairs.extend(
                (unique[i], unique[j])
                for i in range(len(unique))
                for j in range(i + 1, len(unique))
            )
    return sorted(pairs)


def rebuild_assets(store: GraphStore) -> tuple[list[str], list[str]]:
    """Recompute every merged document from the stored contributions.

    Returns ``(merged_ids, removed_ids)``. Also re-applies the human-written
    ``ai_act`` block (never collector-sourced) and refreshes the suspected
    duplicates list in ``meta``.
    """
    contribution_ids = store.all_contribution_asset_ids()
    existing_ids = [str(doc["id"]) for doc in store.list_assets()]
    removed = sorted(set(existing_ids) - set(contribution_ids))
    for urn in removed:
        store.delete_asset(urn)

    conflicts: list[dict[str, Any]] = []
    for asset_id in contribution_ids:
        rows = store.contributions_for(asset_id)
        merged = _merge_contributions(asset_id, rows)
        human_ai_act = store.get_meta_json(_HUMAN_AI_ACT_PREFIX + asset_id)
        if human_ai_act is not None:
            merged.doc["ai_act"] = human_ai_act
            merged.provenance.append(
                ProvenanceRow(
                    asset_id=asset_id,
                    attr="ai_act",
                    collector="human",
                    collected_at=str(merged.doc["source"].get("collected_at", "")),
                    raw_ref="declared:ai_act",
                    trust_class="declared",
                )
            )
        store.clear_asset_provenance(asset_id)
        store.set_provenance(merged.provenance)
        store.save_merged_doc(merged.doc, source_collector=merged.primary_collector)
        conflicts.extend(merged.conflicts)

    store.set_meta_json(
        SUSPECTED_DUPLICATES_META,
        [list(pair) for pair in _suspected_duplicates(contribution_ids)],
    )
    # Recomputed wholesale on every rebuild — stale conflicts clear themselves.
    store.set_meta_json(URN_CONFLICTS_META, conflicts)
    return contribution_ids, removed


def set_human_ai_act(store: GraphStore, asset_id: str, block: dict[str, Any]) -> None:
    """Record the human-declared ``ai_act`` block (the ONLY write path for it)."""
    store.set_meta_json(_HUMAN_AI_ACT_PREFIX + asset_id, block)
    doc = store.get_asset(asset_id)
    if doc is not None:
        row = next(r for r in store.list_asset_rows() if r.id == asset_id)
        doc["ai_act"] = block
        store.save_merged_doc(doc, source_collector=row.source_collector)
        store.set_provenance(
            [
                ProvenanceRow(
                    asset_id=asset_id,
                    attr="ai_act",
                    collector="human",
                    collected_at=str((doc.get("source") or {}).get("collected_at", "")),
                    raw_ref="declared:ai_act",
                    trust_class="declared",
                )
            ]
        )


def merge_batch(store: GraphStore, batch: CollectorBatch) -> MergeResult:
    """Merge one collector batch according to the binding rules above."""
    ignored_ai_act: list[str] = []
    contributions: list[ContributionRow] = []
    edge_rows: list[EdgeRow] = []

    for model in batch.documents:
        doc = _dump_document(model)
        if doc.pop("ai_act", None) is not None:
            # Declared-only, human-written: a collector can NEVER set it.
            ignored_ai_act.append(str(doc["id"]))
            log.warning(
                "collector_ai_act_ignored",
                collector=batch.collector,
                asset_id=doc["id"],
            )
        source = doc["source"]
        collected_at = str(source["collected_at"])
        contributions.append(
            ContributionRow(
                asset_id=str(doc["id"]),
                collector=batch.collector,
                doc=canonical_json(doc),
                collected_at=collected_at,
                trust_class=str(source.get("trust_class", "declared")),
                raw_ref=str(source["raw_ref"]),
            )
        )
        edge_rows.extend(_edge_rows_for(doc, batch.collector, collected_at))

    if not batch.complete:
        # Previous snapshot stays untouched; the report must show staleness.
        markers = store.get_meta_json(PARTIAL_SCAN_META) or {}
        markers[batch.collector] = {
            "reason": batch.reason or "incomplete collect",
            "documents_seen": len(batch.documents),
            "last_collected_at": max(
                (row.collected_at for row in contributions), default=None
            ),
        }
        store.set_meta_json(PARTIAL_SCAN_META, markers)
        log.warning(
            "partial_scan_snapshot_kept",
            collector=batch.collector,
            reason=batch.reason,
            documents_seen=len(batch.documents),
        )
        return MergeResult(
            collector=batch.collector,
            replaced=False,
            partial=True,
            ignored_ai_act=tuple(ignored_ai_act),
        )

    # Snapshot-replace ONLY now, after a successful complete collect.
    store.replace_collector_contributions(batch.collector, contributions)
    store.replace_collector_edges(batch.collector, edge_rows)
    markers = store.get_meta_json(PARTIAL_SCAN_META) or {}
    if batch.collector in markers:
        del markers[batch.collector]
        store.set_meta_json(PARTIAL_SCAN_META, markers)

    merged_ids, removed_ids = rebuild_assets(store)
    duplicates = store.get_meta_json(SUSPECTED_DUPLICATES_META) or []
    return MergeResult(
        collector=batch.collector,
        replaced=True,
        partial=False,
        merged_asset_ids=tuple(merged_ids),
        removed_asset_ids=tuple(removed_ids),
        suspected_duplicates=tuple((pair[0], pair[1]) for pair in duplicates),
        ignored_ai_act=tuple(ignored_ai_act),
    )
