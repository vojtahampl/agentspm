"""Retention enforcement (GAP-GDPR-08): delete what the declared retention says.

The report header has always PRINTED the active retention (K-1); this module is
the part that ENFORCES it. Two targets, both raw-tier (``retention.raw_days``):

* graph rows whose ``collected_at`` is older than the cutoff — assets,
  contributions, edges, plus the provenance and findings that pointed at them;
* files under ``<evidence_store>/reports/`` older than the cutoff (full-profile
  reports; age is the file mtime because reports carry no embedded timestamp).

Deliberately out of scope (documented in the CLI help): redacted reports the
operator wrote outside the evidence store (the tool cannot know where they
live), and the pseudonymization key + alias mapping — deleting the mapping
would break the linkability of reports that are still WITHIN retention.

Rows without a parseable ``collected_at`` are never deleted: purge removes
what is provably old, not what is merely undated.

Every real purge leaves a ``purge:last`` marker in ``meta`` (cutoff, counts,
timestamp) so the next audit can show WHEN retention was enforced, not just
that a policy existed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from sqlmodel import col, delete, select

from agentspm.collectors.base import STATE_META_PREFIX
from agentspm.graph.store import (
    AssetRow,
    ContributionRow,
    EdgeRow,
    FindingRow,
    GraphStore,
    ProvenanceRow,
)

#: meta key carrying the evidence of the last enforced purge.
PURGE_MARKER_KEY = "purge:last"


@dataclass
class PurgeResult:
    """What a purge (or dry run) would remove / removed."""

    cutoff: str
    assets: int = 0
    contributions: int = 0
    edges: int = 0
    provenance: int = 0
    findings: int = 0
    report_files: list[str] = field(default_factory=list)
    dry_run: bool = False

    @property
    def total_rows(self) -> int:
        return self.assets + self.contributions + self.edges + self.provenance + self.findings


def _parse_dt(value: str) -> datetime | None:
    """Tolerant ISO-8601 parse; naive values are treated as UTC."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _is_older(value: str, cutoff: datetime) -> bool:
    parsed = _parse_dt(value)
    return parsed is not None and parsed < cutoff


def purge_store(store: GraphStore, cutoff: datetime, *, dry_run: bool = False) -> PurgeResult:
    """Delete graph rows older than ``cutoff``; always sweep orphaned rows.

    Orphan sweep (provenance/findings/edges whose asset no longer exists) runs
    even when no row aged out: an orphan is stale by construction, whatever its
    timestamp claims. Edges are swept whenever either endpoint is one of the
    assets being deleted now — including undated derived edges such as
    ``delegates_to_closure``, which never age out on their own and would
    otherwise dangle at a URN retention has just removed.

    A real purge (not a dry run, and something was actually deleted) ends with
    ``VACUUM`` so the deleted bytes leave no trace in the file an ``export``
    would ship (GAP-GDPR-08); ``secure_delete`` zeroes freed pages in the
    meantime. VACUUM cannot run inside a transaction, so it runs after the
    session has committed and closed.
    """
    result = PurgeResult(cutoff=cutoff.isoformat(), dry_run=dry_run)
    with store.session() as session:
        if not dry_run:
            # Zero freed pages as we delete, so purged content does not linger
            # in free pages even on SQLite builds compiled with secure_delete
            # off (the upstream default). VACUUM below is the full guarantee.
            session.connection().exec_driver_sql("PRAGMA secure_delete = ON")

        old_asset_ids = [
            row.id
            for row in session.exec(select(AssetRow))
            if _is_older(row.collected_at, cutoff)
        ]
        old_contribs = [
            (row.asset_id, row.collector)
            for row in session.exec(select(ContributionRow))
            if _is_older(row.collected_at, cutoff)
        ]
        deleted_asset_ids = set(old_asset_ids)
        # An edge is removed when it aged out OR when either endpoint is an
        # asset being deleted now (the edge would otherwise dangle). Dedup via
        # a dict keyed by edge identity keeps the count and the deletes honest.
        edges_to_delete: dict[tuple[str, str, str, str], None] = {}
        for row in session.exec(select(EdgeRow)):
            key = (row.src, row.type, row.dst, row.source_collector)
            if (
                _is_older(row.collected_at, cutoff)
                or row.src in deleted_asset_ids
                or row.dst in deleted_asset_ids
            ):
                edges_to_delete[key] = None

        surviving_assets = {
            row.id for row in session.exec(select(AssetRow))
        } - deleted_asset_ids
        orphan_provenance = [
            (row.asset_id, row.attr)
            for row in session.exec(select(ProvenanceRow))
            if row.asset_id not in surviving_assets
        ]
        orphan_findings = [
            row.id
            for row in session.exec(select(FindingRow))
            if row.subject_id not in surviving_assets
        ]

        result.assets = len(old_asset_ids)
        result.contributions = len(old_contribs)
        result.edges = len(edges_to_delete)
        result.provenance = len(orphan_provenance)
        result.findings = len(orphan_findings)

        if dry_run:
            return result

        for asset_id in old_asset_ids:
            session.exec(delete(AssetRow).where(col(AssetRow.id) == asset_id))
        for asset_id, collector in old_contribs:
            session.exec(
                delete(ContributionRow)
                .where(col(ContributionRow.asset_id) == asset_id)
                .where(col(ContributionRow.collector) == collector)
            )
        for src, type_, dst, source_collector in edges_to_delete:
            session.exec(
                delete(EdgeRow)
                .where(col(EdgeRow.src) == src)
                .where(col(EdgeRow.type) == type_)
                .where(col(EdgeRow.dst) == dst)
                .where(col(EdgeRow.source_collector) == source_collector)
            )
        for asset_id, attr in orphan_provenance:
            session.exec(
                delete(ProvenanceRow)
                .where(col(ProvenanceRow.asset_id) == asset_id)
                .where(col(ProvenanceRow.attr) == attr)
            )
        for finding_id in orphan_findings:
            session.exec(delete(FindingRow).where(col(FindingRow.id) == finding_id))
        session.commit()

    # Collector state (ETag / since / tail) is not dated, so the deletes above
    # never touch it — but a stale inventory ETag then makes the next scan a
    # 304 "unchanged", and the inventory this purge just removed would never
    # reload (audit 2A3). Invalidate the state of every collector that lost a
    # contribution so the next scan re-fetches in full and the graph self-heals.
    affected_collectors = {collector for _, collector in old_contribs}
    for collector in affected_collectors:
        store.delete_meta(STATE_META_PREFIX + collector)

    # Outside the transaction: rewrite the file so purged rows leave no residue
    # in free pages (what `export` would otherwise package). Only worth it when
    # a real purge actually removed something.
    if not dry_run and result.total_rows > 0:
        store.vacuum()
    return result


def purge_report_files(
    evidence_store: Path | None, cutoff: datetime, *, dry_run: bool = False
) -> list[str]:
    """Delete files under ``<evidence_store>/reports/`` older than ``cutoff`` (mtime)."""
    if evidence_store is None:
        return []
    reports_dir = evidence_store / "reports"
    if not reports_dir.is_dir():
        return []
    removed: list[str] = []
    for path in sorted(reports_dir.iterdir()):
        if not path.is_file():
            continue
        mtime = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC)
        if mtime < cutoff:
            removed.append(str(path))
            if not dry_run:
                path.unlink()
    return removed


def write_purge_marker(store: GraphStore, result: PurgeResult) -> None:
    """Record the enforcement evidence in ``meta`` (never for dry runs)."""
    store.set_meta(
        PURGE_MARKER_KEY,
        json.dumps(
            {
                "purged_at": datetime.now(tz=UTC).isoformat(),
                "cutoff": result.cutoff,
                "rows": {
                    "assets": result.assets,
                    "contributions": result.contributions,
                    "edges": result.edges,
                    "provenance": result.provenance,
                    "findings": result.findings,
                },
                "report_files": len(result.report_files),
            },
            sort_keys=True,
        ),
    )
