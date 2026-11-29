"""SQLite-backed graph store (SQLModel) — tables per the data model in 09.

Tables: ``assets`` (merged document view, PK = URN), ``edges``
(PK src+type+dst+source_collector — snapshot-replace per collector),
``provenance`` (per-attribute: trust class, collector, ``raw_ref`` pointer —
NEVER a payload), ``findings`` (policy -> reporter contract) and ``meta``
(scan_id, graph_hash, active retention, markers).

One documented extension beyond the five planned tables: ``contributions``
keeps the last complete document each collector delivered per asset.
Snapshot-replace per collector combined with per-attribute attested
precedence (INV-08) is only deterministic when every collector's latest
complete contribution is still available for the re-merge — the merged
``assets`` row alone cannot be un-merged. Same justification pattern as the
``meta`` table in the plan (FR-10 determinism needs persistent run state).
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from sqlalchemy import Index
from sqlalchemy.pool import StaticPool
from sqlmodel import Field, Session, SQLModel, col, create_engine, delete, select

from agentspm.canonical import canonical_json, content_hash, sha256_hex, strip_timestamps

#: source_collector value reserved for the derive stage (never a collector name).
DERIVE_COLLECTOR = "derive"


class AssetRow(SQLModel, table=True):
    """Merged document view: one row per asset URN."""

    __tablename__ = "assets"

    id: str = Field(primary_key=True)
    kind: str = Field(index=True)
    schema_version: str
    doc: str  # canonical JSON of the merged document
    source_collector: str = Field(index=True)  # most recent contributing collector
    collected_at: str
    content_hash: str


class ContributionRow(SQLModel, table=True):
    """Last complete document per (asset, collector) — merge input (see module doc)."""

    __tablename__ = "contributions"

    asset_id: str = Field(primary_key=True)
    collector: str = Field(primary_key=True)
    doc: str
    collected_at: str
    trust_class: str
    raw_ref: str


class EdgeRow(SQLModel, table=True):
    """Edge identity = (src, type, dst); contributions kept per collector."""

    __tablename__ = "edges"
    __table_args__ = (Index("ix_edges_dst_type", "dst", "type"),)

    src: str = Field(primary_key=True)
    type: str = Field(primary_key=True)
    dst: str = Field(primary_key=True)
    source_collector: str = Field(primary_key=True)
    attrs: str | None = None  # JSON (e.g. scopes), never a payload
    collected_at: str = ""


class ProvenanceRow(SQLModel, table=True):
    """Per-attribute provenance of the current merged value (pass attested/declared)."""

    __tablename__ = "provenance"

    asset_id: str = Field(primary_key=True)
    attr: str = Field(primary_key=True)
    collector: str
    collected_at: str
    raw_ref: str  # pointer into the source, NEVER a payload
    trust_class: str


class FindingRow(SQLModel, table=True):
    """Findings per findings.schema.json (policy -> reporter contract)."""

    __tablename__ = "findings"
    __table_args__ = (Index("ix_findings_control_result", "control_id", "result"),)

    id: str = Field(primary_key=True)
    control_id: str
    subject_id: str
    result: str
    severity: str
    evidence: str  # JSON
    source: str  # JSON
    scan_id: str
    policy_pack_version: str


class MetaRow(SQLModel, table=True):
    """Run metadata: scan_id, graph_hash, active retention, markers (FR-10)."""

    __tablename__ = "meta"

    key: str = Field(primary_key=True)
    value: str


class GraphStore:
    """Thin, typed facade over the SQLite database."""

    def __init__(self, path: str | Path | None = None) -> None:
        if path is None:
            # Shared in-memory database: one connection for all sessions.
            self._engine = create_engine(
                "sqlite://",
                poolclass=StaticPool,
                connect_args={"check_same_thread": False},
            )
        else:
            self._engine = create_engine(f"sqlite:///{path}")
        # The graph DB holds the full asset graph (personal data); SQLite creates
        # the file under the umask (commonly 0644). Tighten a freshly created file
        # to 0600 so group/other cannot read it (audit #5). create_all() opens the
        # first connection, which is what actually creates the file on disk.
        db_file = Path(path) if path is not None else None
        db_is_new = db_file is not None and not db_file.exists()
        SQLModel.metadata.create_all(self._engine)
        if db_file is not None and db_is_new:
            db_file.chmod(0o600)

    def session(self) -> Session:
        return Session(self._engine)

    def vacuum(self) -> None:
        """Rewrite the database file so deleted content leaves no trace (GAP-GDPR-08).

        SQLite keeps the content of deleted rows in free pages until the file is
        rewritten; an evidence ``export`` of the raw ``.sqlite`` would otherwise
        still carry purged PII (it lives in those free pages, not in any row).
        ``VACUUM`` rewrites the file without the free pages, so the purged bytes
        are physically gone. It cannot run inside a transaction, hence a
        dedicated AUTOCOMMIT connection.
        """
        with self._engine.connect().execution_options(
            isolation_level="AUTOCOMMIT"
        ) as conn:
            conn.exec_driver_sql("VACUUM")

    # -- meta -----------------------------------------------------------------

    def set_meta(self, key: str, value: str) -> None:
        with self.session() as session:
            session.merge(MetaRow(key=key, value=value))
            session.commit()

    def get_meta(self, key: str) -> str | None:
        with self.session() as session:
            row = session.get(MetaRow, key)
            return row.value if row else None

    def delete_meta(self, key: str) -> None:
        with self.session() as session:
            row = session.get(MetaRow, key)
            if row:
                session.delete(row)
                session.commit()

    def set_meta_json(self, key: str, value: Any) -> None:
        self.set_meta(key, canonical_json(value))

    def get_meta_json(self, key: str) -> Any:
        raw = self.get_meta(key)
        return json.loads(raw) if raw is not None else None

    # -- assets / contributions -------------------------------------------------

    def get_asset(self, urn: str) -> dict[str, Any] | None:
        with self.session() as session:
            row = session.get(AssetRow, urn)
            if row is None:
                return None
            doc: dict[str, Any] = json.loads(row.doc)
            return doc

    def list_assets(self, kind: str | None = None) -> list[dict[str, Any]]:
        return [json.loads(row.doc) for row in self.list_asset_rows(kind)]

    def list_asset_rows(self, kind: str | None = None) -> list[AssetRow]:
        with self.session() as session:
            statement = select(AssetRow).order_by(AssetRow.id)
            if kind is not None:
                statement = statement.where(AssetRow.kind == kind)
            return list(session.exec(statement))

    def upsert_asset_row(self, row: AssetRow) -> None:
        with self.session() as session:
            session.merge(row)
            session.commit()

    def delete_asset(self, urn: str) -> None:
        with self.session() as session:
            row = session.get(AssetRow, urn)
            if row:
                session.delete(row)
            session.exec(
                delete(ProvenanceRow).where(col(ProvenanceRow.asset_id) == urn)
            )
            session.commit()

    def save_merged_doc(self, doc: dict[str, Any], *, source_collector: str) -> None:
        """Persist one merged document (canonical JSON + content hash)."""
        source = doc.get("source") or {}
        self.upsert_asset_row(
            AssetRow(
                id=str(doc["id"]),
                kind=str(doc["kind"]),
                schema_version=str(doc.get("schema_version", "")),
                doc=canonical_json(doc),
                source_collector=source_collector,
                collected_at=str(source.get("collected_at", "")),
                content_hash=content_hash(doc),
            )
        )

    def contributions_for(self, asset_id: str) -> list[ContributionRow]:
        with self.session() as session:
            statement = (
                select(ContributionRow)
                .where(ContributionRow.asset_id == asset_id)
                .order_by(ContributionRow.collector)
            )
            return list(session.exec(statement))

    def all_contribution_asset_ids(self) -> list[str]:
        with self.session() as session:
            statement = select(ContributionRow.asset_id).distinct()
            return sorted(session.exec(statement))

    def collectors_with_contributions(self) -> list[str]:
        """Collector names that currently contribute to the graph."""
        with self.session() as session:
            statement = select(ContributionRow.collector).distinct()
            return sorted(session.exec(statement))

    def replace_collector_contributions(
        self, collector: str, rows: Sequence[ContributionRow]
    ) -> None:
        """Snapshot-replace this collector's contributions (one transaction)."""
        with self.session() as session:
            session.exec(
                delete(ContributionRow).where(col(ContributionRow.collector) == collector)
            )
            for row in rows:
                session.add(row)
            session.commit()

    def touch_collector_contributions(self, collector: str, collected_at: str) -> int:
        """Refresh ``collected_at`` on this collector's contributions (audit 2A3).

        Used when a collect came back *unchanged* (e.g. inventory ETag/304):
        the source re-attested its snapshot as current, so its freshness is
        ``collected_at`` = now-of-verification, not the time of the last full
        fetch. Updates both the row column and the embedded document's
        ``source.collected_at`` (the merge reads the document). Returns the
        number of touched rows; callers re-merge afterwards so the refreshed
        timestamps propagate to assets and provenance.
        """
        with self.session() as session:
            rows = list(
                session.exec(
                    select(ContributionRow).where(
                        ContributionRow.collector == collector
                    )
                )
            )
            for row in rows:
                doc = json.loads(row.doc)
                source = doc.get("source")
                if isinstance(source, dict):
                    source["collected_at"] = collected_at
                row.doc = canonical_json(doc)
                row.collected_at = collected_at
                session.add(row)
            session.commit()
            return len(rows)

    # -- edges ------------------------------------------------------------------

    def replace_collector_edges(self, collector: str, rows: Sequence[EdgeRow]) -> None:
        """Snapshot-replace this collector's edge contributions (one transaction)."""
        with self.session() as session:
            session.exec(
                delete(EdgeRow).where(col(EdgeRow.source_collector) == collector)
            )
            seen: set[tuple[str, str, str, str]] = set()
            for row in rows:
                key = (row.src, row.type, row.dst, row.source_collector)
                if key in seen:
                    continue
                seen.add(key)
                session.add(row)
            session.commit()

    def list_edges(
        self,
        *,
        src: str | None = None,
        type: str | None = None,
        dst: str | None = None,
    ) -> list[EdgeRow]:
        with self.session() as session:
            statement = select(EdgeRow)
            if src is not None:
                statement = statement.where(EdgeRow.src == src)
            if type is not None:
                statement = statement.where(EdgeRow.type == type)
            if dst is not None:
                statement = statement.where(EdgeRow.dst == dst)
            rows = list(session.exec(statement))
        return sorted(rows, key=lambda r: (r.src, r.type, r.dst, r.source_collector))

    def add_edges(self, rows: Iterable[EdgeRow]) -> None:
        with self.session() as session:
            for row in rows:
                session.merge(row)
            session.commit()

    # -- provenance ---------------------------------------------------------------

    def set_provenance(self, rows: Iterable[ProvenanceRow]) -> None:
        with self.session() as session:
            for row in rows:
                session.merge(row)
            session.commit()

    def provenance_for(self, asset_id: str) -> list[ProvenanceRow]:
        with self.session() as session:
            statement = (
                select(ProvenanceRow)
                .where(ProvenanceRow.asset_id == asset_id)
                .order_by(ProvenanceRow.attr)
            )
            return list(session.exec(statement))

    def clear_asset_provenance(self, asset_id: str) -> None:
        with self.session() as session:
            session.exec(
                delete(ProvenanceRow).where(col(ProvenanceRow.asset_id) == asset_id)
            )
            session.commit()

    # -- findings ---------------------------------------------------------------

    def replace_findings(self, rows: Sequence[FindingRow]) -> None:
        """Replace the findings of the previous evaluation (one transaction)."""
        with self.session() as session:
            session.exec(delete(FindingRow))
            for row in rows:
                session.add(row)
            session.commit()

    def add_findings(self, rows: Iterable[FindingRow]) -> None:
        with self.session() as session:
            for row in rows:
                session.merge(row)
            session.commit()

    def list_findings(
        self, *, control_id: str | None = None, result: str | None = None
    ) -> list[FindingRow]:
        with self.session() as session:
            statement = select(FindingRow).order_by(FindingRow.id)
            if control_id is not None:
                statement = statement.where(FindingRow.control_id == control_id)
            if result is not None:
                statement = statement.where(FindingRow.result == result)
            return list(session.exec(statement))

    # -- deterministic graph hash (FR-10) ----------------------------------------

    def compute_graph_hash(self) -> str:
        """Canonical hash over merged assets + edges, timestamps excluded.

        Deterministic by construction: sorted keys, sorted rows, no clock and
        no randomness — two runs over the same graph yield the same hash
        regardless of insertion order (TC-16 / AK-08).
        """
        assets = [strip_timestamps(doc) for doc in self.list_assets()]
        edges = [
            {
                "src": row.src,
                "type": row.type,
                "dst": row.dst,
                "source_collector": row.source_collector,
                "attrs": json.loads(row.attrs) if row.attrs else None,
            }
            for row in self.list_edges()
        ]
        return sha256_hex(canonical_json({"assets": assets, "edges": edges}))
