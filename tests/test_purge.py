"""Retention enforcement (GAP-GDPR-08): purge deletes exactly the provably old.

Synthetic data only (NFR-D1). The cutoff is passed explicitly — no wall clock
in assertions, so the suite stays deterministic.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from sqlmodel import select
from typer.testing import CliRunner

from agentspm.cli import app
from agentspm.graph.store import (
    AssetRow,
    ContributionRow,
    EdgeRow,
    FindingRow,
    GraphStore,
    ProvenanceRow,
)
from agentspm.purge import (
    PURGE_MARKER_KEY,
    purge_report_files,
    purge_store,
    write_purge_marker,
)

OLD = "2026-01-01T00:00:00Z"
NEW = "2026-10-15T12:00:00Z"
CUTOFF = datetime(2026, 6, 1, tzinfo=UTC)

URN_OLD = "agentspm:agent:contoso:agent-old"
URN_NEW = "agentspm:agent:contoso:agent-new"


def _seed(store: GraphStore) -> None:
    with store.session() as session:
        session.add(
            AssetRow(
                id=URN_OLD, kind="Agent", schema_version="0.1", doc="{}",
                source_collector="gateway", collected_at=OLD, content_hash="h1",
            )
        )
        session.add(
            AssetRow(
                id=URN_NEW, kind="Agent", schema_version="0.1", doc="{}",
                source_collector="gateway", collected_at=NEW, content_hash="h2",
            )
        )
        session.add(
            ContributionRow(
                asset_id=URN_OLD, collector="gateway", doc="{}",
                collected_at=OLD, trust_class="attested", raw_ref="r1",
            )
        )
        session.add(
            ContributionRow(
                asset_id=URN_NEW, collector="gateway", doc="{}",
                collected_at=NEW, trust_class="attested", raw_ref="r2",
            )
        )
        session.add(
            EdgeRow(src=URN_OLD, type="uses", dst=URN_NEW,
                    source_collector="gateway", collected_at=OLD)
        )
        session.add(
            EdgeRow(src=URN_NEW, type="uses", dst=URN_OLD,
                    source_collector="gateway", collected_at=NEW)
        )
        # Edge without a timestamp: must survive (undated is not provably old).
        session.add(
            EdgeRow(src=URN_NEW, type="calls", dst=URN_NEW,
                    source_collector="derive", collected_at="")
        )
        session.add(
            ProvenanceRow(asset_id=URN_OLD, attr="owner", collector="gateway",
                          collected_at=OLD, raw_ref="r1", trust_class="attested")
        )
        session.add(
            ProvenanceRow(asset_id=URN_NEW, attr="owner", collector="gateway",
                          collected_at=NEW, raw_ref="r2", trust_class="attested")
        )
        session.add(
            FindingRow(id="f-old", control_id="ID-001", subject_id=URN_OLD,
                       result="fail", severity="high", evidence="{}", source="{}",
                       scan_id="s1", policy_pack_version="0.1")
        )
        session.add(
            FindingRow(id="f-new", control_id="ID-001", subject_id=URN_NEW,
                       result="pass", severity="low", evidence="{}", source="{}",
                       scan_id="s1", policy_pack_version="0.1")
        )
        session.commit()


def test_purge_deletes_old_rows_and_orphans_only():
    store = GraphStore()
    _seed(store)
    result = purge_store(store, CUTOFF)

    assert result.assets == 1
    assert result.contributions == 1
    # two edges go: the aged (URN_OLD, uses, URN_NEW) AND the dated-new
    # (URN_NEW, uses, URN_OLD), which now dangles at the purged URN_OLD.
    assert result.edges == 2
    # orphan sweep: provenance + finding of the deleted asset go with it
    assert result.provenance == 1
    assert result.findings == 1

    with store.session() as session:
        assets = {row.id for row in list(session.exec(select(AssetRow)))}
        assert assets == {URN_NEW}
        findings = {row.id for row in list(session.exec(select(FindingRow)))}
        assert findings == {"f-new"}
        edges = {
            (row.src, row.type, row.dst)
            for row in list(session.exec(select(EdgeRow)))
        }
        # the undated derive edge between surviving assets survived
        assert (URN_NEW, "calls", URN_NEW) in edges
        # both edges touching the purged URN_OLD are gone (no dangling edge)
        assert (URN_OLD, "uses", URN_NEW) not in edges
        assert (URN_NEW, "uses", URN_OLD) not in edges


def test_purge_dry_run_counts_without_deleting():
    store = GraphStore()
    _seed(store)
    result = purge_store(store, CUTOFF, dry_run=True)
    # assets=1 + contribs=1 + edges=2 (aged + dangling) + provenance=1 + findings=1
    assert result.total_rows == 6
    with store.session() as session:
        assert len(list(session.exec(select(AssetRow)))) == 2
        assert len(list(session.exec(select(FindingRow)))) == 2


def test_purge_sweeps_undated_orphan_derived_edge():
    """Finding #4: an undated derived edge to a purged asset must not survive.

    ``delegates_to_closure`` edges carry no ``collected_at`` (derive writes
    ""), so they never age out on their own; when their endpoint asset is
    purged the edge would dangle at a URN retention has removed. The orphan
    sweep must take it, while leaving the undated derive edge whose endpoints
    both survive untouched.
    """
    store = GraphStore()
    _seed(store)
    with store.session() as session:
        session.add(
            EdgeRow(src=URN_NEW, type="delegates_to_closure", dst=URN_OLD,
                    source_collector="derive", collected_at="")
        )
        session.commit()

    purge_store(store, CUTOFF)

    with store.session() as session:
        remaining = {
            (row.src, row.type, row.dst)
            for row in list(session.exec(select(EdgeRow)))
        }
    # dangling undated closure edge to the purged URN_OLD is gone ...
    assert (URN_NEW, "delegates_to_closure", URN_OLD) not in remaining
    # ... but the undated derive self-edge between surviving assets stays.
    assert (URN_NEW, "calls", URN_NEW) in remaining


def test_purge_vacuums_so_deleted_content_leaves_no_file_trace(tmp_path: Path):
    """Finding #4: after a real purge the raw .sqlite carries no purged content.

    SQLite keeps deleted rows' bytes in free pages until the file is rewritten,
    and ``export`` packages that raw file -> purged PII would leak. The leak is
    forced deterministically regardless of the local SQLite build's
    ``secure_delete`` default: a side connection with ``secure_delete`` OFF
    deletes marker rows, leaving their bytes in free pages that only ``VACUUM``
    (the fix) reclaims.
    """
    marker = b"claims-triage-UNIQUE-7f3a2b"
    db = tmp_path / "graph.sqlite"
    store = GraphStore(db)
    _seed(store)  # URN_OLD ages out -> this purge really deletes something

    # Accumulate leaked free-page content the way a vulnerable build would over
    # prior scans: secure_delete OFF, insert marker rows, delete them (no vacuum).
    raw = sqlite3.connect(db)
    raw.execute("PRAGMA secure_delete=OFF")
    for i in range(300):
        raw.execute(
            "INSERT INTO assets VALUES (?,?,?,?,?,?,?)",
            (
                f"leak-{i}", "Agent", "0.1",
                f'{{"owner":"claims-triage-UNIQUE-7f3a2b-{i}-padpadpadpadpad"}}',
                "gateway", OLD, f"h{i}",
            ),
        )
    raw.commit()
    raw.execute("DELETE FROM assets WHERE id LIKE 'leak-%'")
    raw.commit()
    raw.close()
    assert db.read_bytes().count(marker) > 0  # leak is present before purge

    result = purge_store(store, CUTOFF)
    assert result.assets == 1  # a real purge occurred -> VACUUM runs

    # VACUUM rewrote the file: no purged bytes remain and no free pages linger.
    assert db.read_bytes().count(marker) == 0
    with GraphStore(db).session() as session:
        free = session.connection().exec_driver_sql(
            "PRAGMA freelist_count"
        ).fetchone()
    assert free[0] == 0


def test_purge_marker_records_enforcement():
    store = GraphStore()
    _seed(store)
    result = purge_store(store, CUTOFF)
    write_purge_marker(store, result)
    marker = json.loads(store.get_meta(PURGE_MARKER_KEY))
    assert marker["cutoff"] == CUTOFF.isoformat()
    assert marker["rows"]["assets"] == 1
    assert "purged_at" in marker


def test_purge_report_files_by_mtime(tmp_path: Path):
    reports = tmp_path / "reports"
    reports.mkdir()
    old_file = reports / "agentspm-report-full.md"
    new_file = reports / "agentspm-report-full.json"
    old_file.write_text("old", encoding="utf-8")
    new_file.write_text("new", encoding="utf-8")
    old_ts = datetime(2026, 1, 1, tzinfo=UTC).timestamp()
    os.utime(old_file, (old_ts, old_ts))

    removed = purge_report_files(tmp_path, CUTOFF)
    assert removed == [str(old_file)]
    assert not old_file.exists()
    assert new_file.exists()

    # dry run leaves files in place
    removed_dry = purge_report_files(tmp_path, datetime(2100, 1, 1, tzinfo=UTC), dry_run=True)
    assert removed_dry == [str(new_file)]
    assert new_file.exists()


def test_cli_purge_dry_run_end_to_end(tmp_path: Path):
    db = tmp_path / "graph.sqlite"
    store = GraphStore(db)
    _seed(store)

    runner = CliRunner()
    result = runner.invoke(
        app, ["purge", "--older-than", "30d", "--dry-run", "--db", str(db)]
    )
    assert result.exit_code == 0, result.output
    assert "dry run" in result.output
    # nothing deleted on dry run
    with GraphStore(db).session() as session:
        assert len(list(session.exec(select(AssetRow)))) == 2


def test_cli_purge_rejects_garbage_threshold(tmp_path: Path):
    db = tmp_path / "graph.sqlite"
    GraphStore(db)
    runner = CliRunner()
    result = runner.invoke(app, ["purge", "--older-than", "soon", "--db", str(db)])
    assert result.exit_code == 2
    assert "invalid --older-than" in result.output


def test_purge_invalidates_collector_state() -> None:
    """Audit 2A3: purging a collector's aged contributions drops that collector's
    cached state (ETag / since / tail), so the next scan re-fetches in full
    instead of getting a 304 and never reloading the purged inventory."""
    from agentspm.collectors.base import STATE_META_PREFIX

    store = GraphStore()
    _seed(store)
    state_key = STATE_META_PREFIX + "gateway"
    store.set_meta_json(state_key, {"inventory_etag": 'W/"abc"', "events_since": NEW})
    assert store.get_meta_json(state_key) is not None

    result = purge_store(store, CUTOFF)
    assert result.contributions >= 1  # the OLD gateway contribution aged out
    assert store.get_meta_json(state_key) is None  # collector state invalidated
