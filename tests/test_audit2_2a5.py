"""Audit 2A5: a declared manifest (in any scanned repo) must not override an
attested attribute. Attested beats declared for EVERY attribute, not a fixed
allowlist — but declared may still FILL an attribute the attested source left
unset. Synthetic data only.
"""
from __future__ import annotations

from typing import Any

from agentspm.graph import CollectorBatch, merge_batch
from agentspm.graph.store import GraphStore
from agentspm.models import ASSET_ADAPTER

AGENT = "agentspm:agent:contoso:payments-bot"


def _src(collector: str, at: str, trust: str) -> dict[str, Any]:
    return {"collector": collector, "collected_at": at, "raw_ref": f"{collector}/ref",
            "trust_class": trust}


def _agent(source: dict[str, Any], *, lifecycle: str | None = None, owner: str | None = None):
    doc: dict[str, Any] = {
        "kind": "Agent", "id": AGENT, "schema_version": "0.1",
        "name": "Payments bot", "source": source,
    }
    if lifecycle is not None:
        doc["lifecycle"] = lifecycle
    if owner is not None:
        doc["owner"] = owner
    return ASSET_ADAPTER.validate_python(doc)


def test_declared_manifest_cannot_override_attested_lifecycle() -> None:
    store = GraphStore()
    merge_batch(store, CollectorBatch("gateway", [
        _agent(_src("gateway", "2026-11-01T08:00:00Z", "attested"), lifecycle="prod")]))
    # A declared git manifest in some repo, with a NEWER timestamp, claims dev.
    merge_batch(store, CollectorBatch("gitrepo", [
        _agent(_src("gitrepo", "2026-11-02T08:00:00Z", "declared"),
               lifecycle="dev", owner="someone-else")]))
    doc = store.get_asset(AGENT)
    assert doc is not None
    assert doc["lifecycle"] == "prod"  # attested wins despite the newer declared value


def test_declared_still_fills_an_attribute_the_attested_source_omitted() -> None:
    store = GraphStore()
    merge_batch(store, CollectorBatch("gateway", [
        _agent(_src("gateway", "2026-11-01T08:00:00Z", "attested"), lifecycle="prod")]))
    merge_batch(store, CollectorBatch("gitrepo", [
        _agent(_src("gitrepo", "2026-11-02T08:00:00Z", "declared"), owner="team-x")]))
    doc = store.get_asset(AGENT)
    assert doc is not None
    assert doc["lifecycle"] == "prod"
    assert doc.get("owner") == "team-x"  # declared fills the gap attested left


def test_2a5_attribute_conflict_is_visible_in_the_report() -> None:
    """Acceptance 2A5(b): the cross-collector collision is IN the report
    (md + json model + SARIF properties), not only a structlog line."""
    from agentspm.graph.derive import GRAPH_HASH_META
    from agentspm.graph.merge import URN_CONFLICTS_META
    from agentspm.report import (
        META_POLICY_PACK_VERSION,
        META_SCAN_ID,
        META_SCAN_TIME,
        build_report,
    )
    from agentspm.report.md import render_md
    from agentspm.report.sarif import render_sarif

    store = GraphStore()
    merge_batch(store, CollectorBatch("gateway", [
        _agent(_src("gateway", "2026-11-01T08:00:00Z", "attested"), lifecycle="prod")]))
    merge_batch(store, CollectorBatch("gitrepo", [
        _agent(_src("gitrepo", "2026-11-02T08:00:00Z", "declared"), lifecycle="dev")]))

    conflicts = store.get_meta_json(URN_CONFLICTS_META)
    assert conflicts == [
        {
            "urn": AGENT,
            "attribute": "lifecycle",
            "winner_collector": "gateway",
            "winner_trust": "attested",
            "sources": ["gateway", "gitrepo"],
        }
    ]

    store.set_meta(META_SCAN_ID, "scan-2a5")
    store.set_meta(META_SCAN_TIME, "2026-11-02T09:00:00Z")
    store.set_meta(GRAPH_HASH_META, store.compute_graph_hash())
    store.set_meta(META_POLICY_PACK_VERSION, "0.1.0")
    model = build_report(store, {}, profile="full")
    assert model["urn_conflicts"] == conflicts

    rendered_md = render_md(model)
    assert "URN attribute conflicts (1)" in rendered_md
    assert "lifecycle" in rendered_md
    rendered_sarif = render_sarif(model, [])
    assert '"urn_conflicts"' in rendered_sarif and '"lifecycle"' in rendered_sarif


def test_2a5_gateway_git_join_on_one_urn_produces_no_conflict() -> None:
    """The intended join: gateway attests the agent, the repo manifest fills
    complementary attributes under the SAME URN — one merged asset, zero
    conflicts (the binding change must not break this)."""
    from agentspm.graph.merge import URN_CONFLICTS_META

    store = GraphStore()
    merge_batch(store, CollectorBatch("gateway", [
        _agent(_src("gateway", "2026-11-01T08:00:00Z", "attested"), lifecycle="prod")]))
    merge_batch(store, CollectorBatch("gitrepo", [
        _agent(_src("gitrepo", "2026-11-02T08:00:00Z", "declared"), owner="team-x")]))

    assert [row.id for row in store.list_asset_rows()] == [AGENT]
    assert store.get_meta_json(URN_CONFLICTS_META) == []
    doc = store.get_asset(AGENT)
    assert doc is not None and doc["lifecycle"] == "prod" and doc["owner"] == "team-x"
