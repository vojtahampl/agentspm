"""Store semantics: per-attribute provenance, edge identity, persistence."""

from __future__ import annotations

import json

from agentspm.graph import CollectorBatch, GraphStore, merge_batch
from agentspm.graph.store import EdgeRow, FindingRow

from .conftest import AGENT_A, ENFORCEMENT, T0, T2, make_doc, source


def test_provenance_is_per_attribute_with_trust_classes(store):
    """TC-08 substrate: pass(attested) vs pass(declared) is decidable per attribute."""
    attested = make_doc(
        source=source("gateway", T0, "attested", "inventory/agents/agent-a"),
        controls={"dlp_profile": "strict"},
    )
    declared = make_doc(
        source=source("gitrepo", T2, "declared", "repo/agents/agent-a.yaml"),
        owner="team-a",
    )
    merge_batch(store, CollectorBatch("gateway", [attested]))
    merge_batch(store, CollectorBatch("gitrepo", [declared]))

    rows = {p.attr: p for p in store.provenance_for(AGENT_A)}
    assert rows["controls.dlp_profile"].trust_class == "attested"
    assert rows["controls.dlp_profile"].collector == "gateway"
    assert rows["owner"].trust_class == "declared"
    assert rows["owner"].collector == "gitrepo"
    # raw_ref is a POINTER into the source, never a payload.
    assert rows["controls.dlp_profile"].raw_ref == "inventory/agents/agent-a"
    assert rows["owner"].raw_ref == "repo/agents/agent-a.yaml"
    for row in rows.values():
        assert not row.raw_ref.strip().startswith("{")


def test_edge_identity_includes_source_collector(store):
    edge = {"src": AGENT_A, "type": "routed_via", "dst": ENFORCEMENT}
    store.add_edges(
        [
            EdgeRow(**edge, source_collector="gateway", collected_at=T0),
            EdgeRow(**edge, source_collector="gitrepo", collected_at=T2),
        ]
    )
    assert len(store.list_edges(src=AGENT_A)) == 2

    # Snapshot-replace drops only the named collector's contributions.
    store.replace_collector_edges("gitrepo", [])
    remaining = store.list_edges(src=AGENT_A)
    assert [row.source_collector for row in remaining] == ["gateway"]


def test_findings_roundtrip_with_indexed_query(store):
    store.add_findings(
        [
            FindingRow(
                id=f"finding-{i:04d}",
                control_id="EGRESS-001",
                subject_id=AGENT_A,
                result=result,
                severity="high",
                evidence=json.dumps({"routed_via": None}),
                source=json.dumps({"collector": "gateway"}),
                scan_id="44444444-4444-4444-8444-444444444444",
                policy_pack_version="0.1.0",
            )
            for i, result in enumerate(["fail", "pass", "unknown"])
        ]
    )
    fails = store.list_findings(control_id="EGRESS-001", result="fail")
    assert [row.id for row in fails] == ["finding-0000"]
    assert len(store.list_findings()) == 3


def test_store_persists_to_sqlite_file(tmp_path):
    path = tmp_path / "graph.db"
    first = GraphStore(path)
    merge_batch(first, CollectorBatch("gateway", [make_doc()]))
    first.set_meta("scan_id", "44444444-4444-4444-8444-444444444444")

    reopened = GraphStore(path)
    assert [doc["id"] for doc in reopened.list_assets()] == [AGENT_A]
    assert reopened.get_meta("scan_id") == "44444444-4444-4444-8444-444444444444"
