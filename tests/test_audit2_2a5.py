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
