"""Derive stage (TC-11, DATA-002/EGRESS-001 inputs): events -> derived state.

The hard invariant: a new Agent node NEVER appears from events — unknown
agent ids become shadow-agent policy input, not graph nodes (EGRESS-001).
"""

from __future__ import annotations

import pytest

from agentspm.graph import CollectorBatch, derive, merge_batch
from agentspm.graph.derive import (
    EVENTS_OBSERVED_META,
    EVENTS_TRUNCATED_META,
    SHADOW_AGENTS_META,
    UNATTESTED_DECLARATIONS_META,
    DeriveConfigError,
    DeriveSettings,
)
from agentspm.graph.store import DERIVE_COLLECTOR
from agentspm.validate import DocumentValidator

from .conftest import (
    AGENT_A,
    AGENT_B,
    AGENT_C,
    DS_INTERNAL,
    DS_PERSONAL,
    ENFORCEMENT,
    MODEL_M,
    T1,
    datastore,
    enforcement_doc,
    make_doc,
    model_doc,
    source,
)

SHADOW = "agentspm:agent:contoso:unregistered-notetaker"


def _event(
    agent,
    *,
    time="2026-10-15T17:00:00Z",
    model=None,
    enforcement=None,
    attested=True,
    decision="allow",
):
    return {
        "time": time,
        "class_uid": 6003,
        "category_uid": 6,
        "activity_name": "model_invocation",
        "agent_id": agent,
        "attested": attested,
        "model_id": model,
        "tool_id": None,
        "enforcement_id": enforcement,
        "decision": decision,
    }


def _seed(store):
    """agent-a --delegates_to--> agent-b --delegates_to--> agent-c."""
    docs = [
        make_doc(
            edges={
                "reads": [DS_PERSONAL],
                "delegates_to": [AGENT_B],
                "routed_via": ENFORCEMENT,
            }
        ),
        make_doc(
            id=AGENT_B,
            name="Agent B",
            source=source("gateway", T1, "attested", "inventory/agents/agent-b"),
            edges={"writes": [DS_INTERNAL], "delegates_to": [AGENT_C]},
        ),
        make_doc(
            id=AGENT_C,
            name="Agent C",
            source=source("gateway", T1, "attested", "inventory/agents/agent-c"),
        ),
        model_doc(),
        datastore(DS_PERSONAL, "personal"),
        datastore(DS_INTERNAL, "internal"),
        enforcement_doc(),
    ]
    merge_batch(store, CollectorBatch("gateway", docs))


def test_shadow_agent_persists_across_scans_without_replayed_events(store):
    """Audit 2A2: a shadow agent seen once must not vanish on the next scan when
    events are not replayed (the incremental stream cursor has advanced)."""
    _seed(store)
    r1 = derive(store, [_event(SHADOW, model=MODEL_M, enforcement=ENFORCEMENT)])
    assert r1.shadow_agent_ids == (SHADOW,)
    assert store.get_meta_json(SHADOW_AGENTS_META) == [SHADOW]
    # Next scan returns no new events — the shadow agent must still be reported.
    r2 = derive(store, [])
    assert r2.shadow_agent_ids == (SHADOW,)
    assert store.get_meta_json(SHADOW_AGENTS_META) == [SHADOW]


def test_shadow_agent_clears_once_registered(store):
    """Audit 2A2: the shadow label clears by itself when the agent later appears
    in the inventory — without replaying the triggering event."""
    _seed(store)
    derive(store, [_event(SHADOW, model=MODEL_M)])
    assert store.get_meta_json(SHADOW_AGENTS_META) == [SHADOW]
    merge_batch(
        store,
        CollectorBatch(
            "gateway",
            [
                make_doc(
                    id=SHADOW,
                    name="Now registered",
                    source=source("gateway", T1, "attested", "inventory/agents/shadow"),
                )
            ],
        ),
    )
    derive(store, [])  # no event replay
    assert store.get_meta_json(SHADOW_AGENTS_META) == []


def test_new_agent_node_never_appears_from_events(store):
    """TC-11 / EGRESS-001: unknown agent -> shadow list, NEVER a node."""
    _seed(store)
    before = [doc["id"] for doc in store.list_assets()]
    result = derive(store, [_event(SHADOW, model=MODEL_M, enforcement=ENFORCEMENT)])

    assert [doc["id"] for doc in store.list_assets()] == before
    assert result.shadow_agent_ids == (SHADOW,)
    assert store.get_meta_json(SHADOW_AGENTS_META) == [SHADOW]
    # And nothing was derived FOR the shadow id either.
    assert store.list_edges(src=SHADOW) == []


def test_last_seen_and_uses_model_derived_from_events(store):
    _seed(store)
    events = [
        _event(AGENT_A, time="2026-10-15T17:05:00Z", model=MODEL_M),
        _event(AGENT_A, time="2026-10-15T17:09:00Z", model=MODEL_M),
    ]
    result = derive(store, events)

    doc = store.get_asset(AGENT_A)
    assert doc["last_seen"] == "2026-10-15T17:09:00Z"
    assert MODEL_M in doc["edges"]["uses_model"]
    assert result.derived_uses_model == ((AGENT_A, MODEL_M),)
    rows = store.list_edges(src=AGENT_A, type="uses_model")
    assert [(r.dst, r.source_collector) for r in rows] == [(MODEL_M, DERIVE_COLLECTOR)]

    provenance = {p.attr: p for p in store.provenance_for(AGENT_A)}
    assert provenance["last_seen"].collector == DERIVE_COLLECTOR
    assert provenance["last_seen"].trust_class == "attested"
    assert provenance["last_seen"].raw_ref == "posture/events"


def test_routed_via_is_confirmed_from_events(store):
    _seed(store)
    derive(store, [_event(AGENT_A, enforcement=ENFORCEMENT)])
    block = store.get_asset(AGENT_A)["x-derived"]
    assert block["routed_via_observed"] == [ENFORCEMENT]
    assert block["routed_via_confirmed"] is True

    # Observed routing without a declared routed_via: observed only, no claim.
    derive(store, [_event(AGENT_B, enforcement=ENFORCEMENT)])
    block_b = store.get_asset(AGENT_B)["x-derived"]
    assert block_b["routed_via_observed"] == [ENFORCEMENT]
    assert "routed_via_confirmed" not in block_b


def test_delegates_to_transitive_closure(store):
    _seed(store)
    result = derive(store)
    assert set(result.closure_edges) == {
        (AGENT_A, AGENT_B),
        (AGENT_A, AGENT_C),
        (AGENT_B, AGENT_C),
    }
    assert store.get_asset(AGENT_A)["x-derived"]["delegates_to_closure"] == [
        AGENT_B,
        AGENT_C,
    ]
    rows = store.list_edges(type="delegates_to_closure")
    assert all(row.source_collector == DERIVE_COLLECTOR for row in rows)
    assert len(rows) == 3


def test_closure_is_cycle_safe(store):
    docs = [
        make_doc(edges={"delegates_to": [AGENT_B]}),
        make_doc(
            id=AGENT_B,
            source=source("gateway", T1, "attested", "inventory/agents/agent-b"),
            edges={"delegates_to": [AGENT_A]},
        ),
    ]
    merge_batch(store, CollectorBatch("gateway", docs))
    result = derive(store)
    assert set(result.closure_edges) == {(AGENT_A, AGENT_B), (AGENT_B, AGENT_A)}


def test_classification_propagates_over_reads_writes_and_delegation(store):
    """DATA-002 input: the delegate handles the delegator's data."""
    _seed(store)
    derive(store)

    a = store.get_asset(AGENT_A)["x-derived"]
    assert a["data_classifications"] == ["personal"]
    assert a["max_data_classification"] == "personal"

    # agent-b: own writes (internal) + inherited from delegator agent-a.
    b = store.get_asset(AGENT_B)["x-derived"]
    assert b["data_classifications"] == ["internal", "personal"]
    assert b["max_data_classification"] == "personal"

    # agent-c: nothing direct, everything inherited through the closure.
    c = store.get_asset(AGENT_C)["x-derived"]
    assert c["data_classifications"] == ["internal", "personal"]


def test_derive_is_idempotent_and_docs_stay_schema_valid(store):
    _seed(store)
    events = [_event(AGENT_A, model=MODEL_M, enforcement=ENFORCEMENT), _event(SHADOW)]
    first = derive(store, events)
    second = derive(store, events)
    assert first.graph_hash == second.graph_hash
    assert len(store.list_edges(type="uses_model")) == len(
        {(r.src, r.dst) for r in store.list_edges(type="uses_model")}
    )
    validator = DocumentValidator()
    for doc in store.list_assets():
        assert validator.validate_asset(doc, collector="derive", raw_ref="t") is not None
    assert validator.dropped_total == 0


# -- Z2: attested/decision gating (audit 2026-11-28) --------------------------


def test_unattested_declaration_writes_no_provenance(store):
    """A known agent id declared WITHOUT attestation is a caller claim, not
    evidence: no last_seen, no uses_model, no routing — only a meta record."""
    _seed(store)
    derive(
        store,
        [_event(AGENT_A, model=MODEL_M, enforcement=ENFORCEMENT, attested=False)],
    )
    doc = store.get_asset(AGENT_A)
    assert "last_seen" not in doc
    assert MODEL_M not in (doc.get("edges", {}).get("uses_model") or [])
    assert store.list_edges(src=AGENT_A, type="uses_model") == []
    assert "last_seen" not in {p.attr for p in store.provenance_for(AGENT_A)}
    assert store.get_meta_json(UNATTESTED_DECLARATIONS_META) == [AGENT_A]
    assert store.get_meta_json(SHADOW_AGENTS_META) == []


def test_denied_attested_event_sets_last_seen_but_no_model_or_routing(store):
    """A DENIED request did not use the model or route anywhere: it proves the
    agent was active (last_seen) but must not add uses_model / routed_via."""
    _seed(store)
    derive(
        store,
        [
            _event(
                AGENT_A,
                time="2026-10-15T18:00:00Z",
                model=MODEL_M,
                enforcement=ENFORCEMENT,
                decision="deny",
            )
        ],
    )
    doc = store.get_asset(AGENT_A)
    assert doc["last_seen"] == "2026-10-15T18:00:00Z"
    assert MODEL_M not in (doc.get("edges", {}).get("uses_model") or [])
    assert "x-derived" not in doc or "routed_via_observed" not in doc["x-derived"]


def test_attested_declaration_for_unknown_agent_is_still_shadow(store):
    """Attestation never conjures an Agent node: an attested id outside the
    inventory is still shadow input (EGRESS-001), not unattested."""
    _seed(store)
    derive(store, [_event(SHADOW, model=MODEL_M, attested=True)])
    assert store.get_meta_json(SHADOW_AGENTS_META) == [SHADOW]
    assert store.get_meta_json(UNATTESTED_DECLARATIONS_META) == []
    assert store.get_asset(SHADOW) is None


def test_2a2_shadow_observation_ages_out_by_data_time_not_wall_clock(store):
    """Audit 2A2 follow-up: the explicit age-out rule. The cutoff is measured
    against the NEWEST event time in the accumulator — a pure function of the
    data — so the rule cannot flap with the wall clock."""
    _seed(store)
    settings = DeriveSettings(shadow_agent_max_age_days=90)
    result = derive(
        store,
        [
            _event(SHADOW, time="2026-01-01T00:00:00Z", model=MODEL_M),
            _event(AGENT_A, time="2026-10-15T17:00:00Z", model=MODEL_M),
        ],
        settings,
    )
    assert result.shadow_agent_ids == ()
    assert store.get_meta_json(SHADOW_AGENTS_META) == []
    # the pruned record no longer grows the accumulator
    assert SHADOW not in store.get_meta_json(EVENTS_OBSERVED_META)


def test_2a2_aging_disabled_with_zero_keeps_old_shadow(store):
    """`shadow_agent_max_age_days: 0` disables aging — documented opt-out."""
    _seed(store)
    settings = DeriveSettings(shadow_agent_max_age_days=0)
    result = derive(
        store,
        [
            _event(SHADOW, time="2026-01-01T00:00:00Z", model=MODEL_M),
            _event(AGENT_A, time="2026-10-15T17:00:00Z", model=MODEL_M),
        ],
        settings,
    )
    assert result.shadow_agent_ids == (SHADOW,)


def test_2a2_shadow_within_max_age_stays_and_rescans_are_deterministic(store):
    """Acceptance 2A2: three scans of an unchanged source -> the same
    graph_hash and the same shadow list, with the aging rule ACTIVE."""
    _seed(store)
    settings = DeriveSettings()  # defaults: 90 days, cap 1000
    r1 = derive(
        store, [_event(SHADOW, time="2026-10-01T00:00:00Z", model=MODEL_M)], settings
    )
    r2 = derive(store, [], settings)
    r3 = derive(store, [], settings)
    assert r1.shadow_agent_ids == r2.shadow_agent_ids == r3.shadow_agent_ids == (SHADOW,)
    assert r1.graph_hash == r2.graph_hash == r3.graph_hash
    assert store.get_meta_json(SHADOW_AGENTS_META) == [SHADOW]


def test_2a2_events_observed_cap_evicts_oldest_with_explicit_marker(store):
    """Audit 2A2 follow-up: the accumulator cap. Eviction is oldest-first,
    deterministic, and NEVER silent — the marker lands in meta (and from there
    in the report coverage block)."""
    _seed(store)
    shadows = [f"agentspm:agent:contoso:shadow-{i}" for i in (1, 2, 3)]
    events = [
        _event(shadows[0], time="2026-10-15T15:00:00Z"),
        _event(shadows[1], time="2026-10-15T16:00:00Z"),
        _event(shadows[2], time="2026-10-15T17:00:00Z"),
    ]
    settings = DeriveSettings(events_observed_max_agents=2)
    result = derive(store, events, settings)
    assert result.shadow_agent_ids == (shadows[1], shadows[2])
    assert shadows[0] not in store.get_meta_json(EVENTS_OBSERVED_META)
    assert store.get_meta_json(EVENTS_TRUNCATED_META) == {
        "evicted_total": 1,
        "last_eviction_count": 1,
        "max_agents": 2,
    }
    # a re-scan without new events evicts nothing further (no counter drift)
    again = derive(store, [], settings)
    assert again.shadow_agent_ids == (shadows[1], shadows[2])
    assert store.get_meta_json(EVENTS_TRUNCATED_META)["evicted_total"] == 1


def test_2a2_derive_settings_from_config_validates():
    """The config block is explicit: unknown shapes fail loudly (exit 2 path)."""
    assert DeriveSettings.from_config(None) == DeriveSettings()
    assert DeriveSettings.from_config({}) == DeriveSettings()
    custom = DeriveSettings.from_config(
        {"derive": {"shadow_agent_max_age_days": 7, "events_observed_max_agents": 5}}
    )
    assert custom.shadow_agent_max_age_days == 7
    assert custom.events_observed_max_agents == 5
    with pytest.raises(DeriveConfigError):
        DeriveSettings.from_config({"derive": {"shadow_agent_max_age_days": -1}})
    with pytest.raises(DeriveConfigError):
        DeriveSettings.from_config({"derive": {"events_observed_max_agents": "lots"}})
    with pytest.raises(DeriveConfigError):
        DeriveSettings.from_config({"derive": []})
