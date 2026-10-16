"""Merge rules (AK-02, TC-06/07/09/10/18): attested precedence, snapshot-replace.

INV-08: a declared value must NEVER overwrite a gateway-attested value for
the ATTESTED_ONLY attributes — regardless of which arrived later. Last-wins
applies only inside a trust class.
"""

from __future__ import annotations

import pytest

from agentspm.graph import ATTESTED_ONLY, CollectorBatch, merge_batch, set_human_ai_act
from agentspm.graph.merge import PARTIAL_SCAN_META, SUSPECTED_DUPLICATES_META
from agentspm.validate import DocumentValidator

from .conftest import AGENT_A, ENFORCEMENT, T0, T1, T2, enforcement_doc, make_doc, source


def test_attested_only_set_matches_the_consensus():
    assert {
        "edges.routed_via",
        "controls.dlp_profile",
        "controls.audit_sink",
        "controls.human_in_loop",
        "status",
    } == ATTESTED_ONLY


@pytest.mark.parametrize(
    ("attested_patch", "declared_patch", "path"),
    [
        (
            {"edges": {"routed_via": ENFORCEMENT}},
            {"edges": {"routed_via": None}},
            ("edges", "routed_via"),
        ),
        (
            {"controls": {"dlp_profile": "strict"}},
            {"controls": {"dlp_profile": "weak"}},
            ("controls", "dlp_profile"),
        ),
        (
            {"controls": {"audit_sink": "siem"}},
            {"controls": {"audit_sink": "none-claimed"}},
            ("controls", "audit_sink"),
        ),
        (
            {"controls": {"human_in_loop": "write-actions"}},
            {"controls": {"human_in_loop": "disabled"}},
            ("controls", "human_in_loop"),
        ),
    ],
)
def test_later_declared_never_overwrites_attested(
    store, attested_patch, declared_patch, path
):
    """TC-07: gitrepo declares LATER, but the gateway-attested value stays."""
    attested = make_doc(source=source("gateway", T0, "attested"), **attested_patch)
    declared = make_doc(source=source("gitrepo", T2, "declared"), **declared_patch)
    merge_batch(store, CollectorBatch("gateway", [attested]))
    merge_batch(store, CollectorBatch("gitrepo", [declared]))

    doc = store.get_asset(AGENT_A)
    block, attr = path
    expected = attested_patch[block][attr]
    assert doc[block][attr] == expected

    provenance = {p.attr: p for p in store.provenance_for(AGENT_A)}
    row = provenance[f"{block}.{attr}"]
    assert row.trust_class == "attested"
    assert row.collector == "gateway"


def test_enforcement_point_status_is_attested_only(store):
    attested = enforcement_doc()  # gateway, T1, attested, status=active
    declared_doc = {
        "kind": "EnforcementPoint",
        "id": ENFORCEMENT,
        "schema_version": "0.1",
        "status": "inactive",
        "source": source("gitrepo", T2, "declared"),
    }
    from agentspm.models import ASSET_ADAPTER

    merge_batch(store, CollectorBatch("gateway", [attested]))
    merge_batch(
        store,
        CollectorBatch("gitrepo", [ASSET_ADAPTER.validate_python(declared_doc)]),
    )
    assert store.get_asset(ENFORCEMENT)["status"] == "active"


def test_last_wins_inside_the_same_trust_class(store):
    """TC-06: two declared sources -> newer collected_at wins per attribute."""
    older = make_doc(
        source=source("gitrepo", T0, "declared"), owner="owner-old", team="team-x"
    )
    newer = make_doc(source=source("entra", T2, "declared"), owner="owner-new")
    merge_batch(store, CollectorBatch("gitrepo", [older]))
    merge_batch(store, CollectorBatch("entra", [newer]))

    doc = store.get_asset(AGENT_A)
    assert doc["owner"] == "owner-new"  # newer declared wins
    assert doc["team"] == "team-x"  # only the older source claimed it
    provenance = {p.attr: p.collector for p in store.provenance_for(AGENT_A)}
    assert provenance["owner"] == "entra"
    assert provenance["team"] == "gitrepo"


def test_newer_attested_wins_inside_attested_class(store):
    first = make_doc(
        source=source("gateway", T0, "attested"),
        controls={"dlp_profile": "v1"},
    )
    second = make_doc(
        source=source("gateway2", T2, "attested"),
        controls={"dlp_profile": "v2"},
    )
    merge_batch(store, CollectorBatch("gateway", [first]))
    merge_batch(store, CollectorBatch("gateway2", [second]))
    assert store.get_asset(AGENT_A)["controls"]["dlp_profile"] == "v2"


def test_null_never_clobbers_a_known_value(store):
    """INV-02 in merge: unknown (null) only wins when nothing is known."""
    known = make_doc(source=source("gitrepo", T0, "declared"), owner="owner-known")
    unknown = make_doc(source=source("entra", T2, "declared"), owner=None)
    merge_batch(store, CollectorBatch("gitrepo", [known]))
    merge_batch(store, CollectorBatch("entra", [unknown]))
    assert store.get_asset(AGENT_A)["owner"] == "owner-known"


def test_partial_collect_never_touches_the_previous_snapshot(store):
    """TC-10: snapshot-replace happens ONLY after a complete collect."""
    full = [
        make_doc(),
        make_doc(
            id="agentspm:agent:contoso:agent-two",
            name="Agent two",
            source=source("gateway", T1, "attested", "inventory/agents/agent-two"),
        ),
    ]
    merge_batch(store, CollectorBatch("gateway", full))
    assert len(store.list_assets()) == 2

    # The same collector fails mid-collect: one doc, complete=False.
    partial = CollectorBatch(
        "gateway",
        [make_doc(owner="should-not-land", source=source("gateway", T2, "attested"))],
        complete=False,
        reason="throttled at page 2",
    )
    result = merge_batch(store, partial)
    assert result.partial and not result.replaced

    assert len(store.list_assets()) == 2  # previous snapshot intact
    assert store.get_asset(AGENT_A).get("owner") is None
    marker = store.get_meta_json(PARTIAL_SCAN_META)
    assert marker["gateway"]["reason"] == "throttled at page 2"
    assert marker["gateway"]["documents_seen"] == 1

    # A later COMPLETE collect replaces the snapshot and clears the marker.
    done = merge_batch(store, CollectorBatch("gateway", [full[0]]))
    assert done.replaced
    assert len(store.list_assets()) == 1
    assert store.get_meta_json(PARTIAL_SCAN_META) == {}


def test_snapshot_replace_is_scoped_to_one_collector(store):
    gateway_doc = make_doc(source=source("gateway", T1, "attested"))
    gitrepo_only = make_doc(
        id="agentspm:agent:contoso:repo-agent",
        name="Repo agent",
        source=source("gitrepo", T1, "declared", "repo/agents/repo-agent.yaml"),
    )
    merge_batch(store, CollectorBatch("gateway", [gateway_doc]))
    merge_batch(store, CollectorBatch("gitrepo", [gitrepo_only]))
    assert len(store.list_assets()) == 2

    # gateway's next snapshot is empty -> only gateway's asset disappears.
    result = merge_batch(store, CollectorBatch("gateway", []))
    assert result.removed_asset_ids == (AGENT_A,)
    remaining = [doc["id"] for doc in store.list_assets()]
    assert remaining == ["agentspm:agent:contoso:repo-agent"]


def test_exact_urn_match_merges_near_match_does_not(store):
    """TC-09: cross-collector identity is exact URN equality only."""
    merge_batch(store, CollectorBatch("gateway", [make_doc()]))
    near_duplicate = make_doc(
        id="agentspm:agent:contoso:agent.a",  # normalizes equal, differs as URN
        source=source("gitrepo", T2, "declared"),
    )
    result = merge_batch(store, CollectorBatch("gitrepo", [near_duplicate]))

    ids = [doc["id"] for doc in store.list_assets()]
    assert ids == ["agentspm:agent:contoso:agent-a", "agentspm:agent:contoso:agent.a"]
    expected_pair = ("agentspm:agent:contoso:agent-a", "agentspm:agent:contoso:agent.a")
    assert expected_pair in result.suspected_duplicates
    assert [list(expected_pair)] == store.get_meta_json(SUSPECTED_DUPLICATES_META)


def test_ai_act_is_never_written_by_a_collector(store):
    """TC-18: declared-only, human-written; collector blocks are ignored."""
    merge_batch(store, CollectorBatch("gateway", [make_doc()]))
    set_human_ai_act(store, AGENT_A, {"risk_category": "high", "role": "deployer"})
    assert store.get_asset(AGENT_A)["ai_act"] == {
        "risk_category": "high",
        "role": "deployer",
    }

    smuggled = make_doc(
        source=source("gitrepo", T2, "declared"),
        ai_act={"risk_category": "minimal"},
    )
    result = merge_batch(store, CollectorBatch("gitrepo", [smuggled]))
    assert result.ignored_ai_act == (AGENT_A,)

    doc = store.get_asset(AGENT_A)
    assert doc["ai_act"] == {"risk_category": "high", "role": "deployer"}
    provenance = {p.attr: p for p in store.provenance_for(AGENT_A)}
    assert provenance["ai_act"].collector == "human"
    assert provenance["ai_act"].trust_class == "declared"


def test_merged_documents_stay_schema_valid(store):
    merge_batch(
        store,
        CollectorBatch(
            "gateway",
            [
                make_doc(
                    controls={"dlp_profile": "strict"},
                    edges={"routed_via": ENFORCEMENT, "reads": []},
                ),
                enforcement_doc(),
            ],
        ),
    )
    merge_batch(
        store,
        CollectorBatch(
            "gitrepo",
            [make_doc(source=source("gitrepo", T2, "declared"), owner="team-a")],
        ),
    )
    validator = DocumentValidator()
    for doc in store.list_assets():
        assert validator.validate_asset(doc, collector="merge", raw_ref="t") is not None
    assert validator.dropped_total == 0
