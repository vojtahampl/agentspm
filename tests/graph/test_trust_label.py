"""Audit 0.1.5 #1: the report trust label comes from the per-attribute
provenance of the control's INPUTS (weakest class wins), not the asset's
primary source block."""

from __future__ import annotations

from agentspm.canonical import canonical_json
from agentspm.graph import CollectorBatch, merge_batch
from agentspm.graph.derive import GRAPH_HASH_META
from agentspm.graph.store import FindingRow
from agentspm.report import (
    META_POLICY_PACK_VERSION,
    META_SCAN_ID,
    META_SCAN_TIME,
    build_report,
)

from .conftest import AGENT_A, make_doc, source

_CONTROLS = [{"id": "INV-001", "inputs": ["Agent.lifecycle", "Agent.owner"]}]


def _seed_meta(store) -> None:
    store.set_meta(META_SCAN_ID, "11111111-1111-4111-8111-111111111111")
    store.set_meta(META_SCAN_TIME, "2026-11-28T08:00:00Z")
    store.set_meta(GRAPH_HASH_META, "0" * 64)
    store.set_meta(META_POLICY_PACK_VERSION, "0.1.0")


def _add_pass_finding(store) -> None:
    asset = store.get_asset(AGENT_A)
    store.replace_findings([
        FindingRow(
            id="INV-001:" + AGENT_A,
            control_id="INV-001",
            subject_id=AGENT_A,
            result="pass",
            severity="high",
            evidence=canonical_json({"owner": "alice"}),
            source=canonical_json(asset["source"]),  # primary source = attested
            scan_id="11111111-1111-4111-8111-111111111111",
            policy_pack_version="0.1.0",
        )
    ])


def test_label_is_declared_when_decisive_input_came_from_declared(store) -> None:
    # gitrepo (declared) contributes owner; gateway (attested, LATER) becomes the
    # primary source but carries no owner → owner provenance stays declared.
    merge_batch(store, CollectorBatch("gitrepo", [
        make_doc(owner="alice", lifecycle="prod",
                 source=source("gitrepo", "2026-11-28T06:00:00Z", "declared"))
    ]))
    merge_batch(store, CollectorBatch("gateway", [
        make_doc(lifecycle="prod",
                 source=source("gateway", "2026-11-28T07:00:00Z", "attested"))
    ]))
    asset = store.get_asset(AGENT_A)
    assert asset["source"]["trust_class"] == "attested"  # primary source IS attested
    provenance = {r.attr: r.trust_class for r in store.provenance_for(AGENT_A)}
    assert provenance["owner"] == "declared"  # ...but the decisive input is declared

    _seed_meta(store)
    _add_pass_finding(store)
    report = build_report(store, {}, profile="redacted", controls=_CONTROLS)
    finding = report["findings"][0]
    # The label must follow the decisive input, not the asset source block.
    assert finding["trust_class"] == "declared"


def test_label_is_attested_only_when_all_inputs_attested(store) -> None:
    merge_batch(store, CollectorBatch("gateway", [
        make_doc(owner="alice", lifecycle="prod",
                 source=source("gateway", "2026-11-28T07:00:00Z", "attested"))
    ]))
    _seed_meta(store)
    _add_pass_finding(store)
    report = build_report(store, {}, profile="redacted", controls=_CONTROLS)
    assert report["findings"][0]["trust_class"] == "attested"
