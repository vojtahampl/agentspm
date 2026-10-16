"""Deterministic graph hash (FR-10, TC-16, AK-08): no clock, no randomness."""

from __future__ import annotations

from agentspm.canonical import canonical_json, content_hash, strip_timestamps
from agentspm.graph import CollectorBatch, GraphStore, derive, merge_batch

from .conftest import (
    AGENT_B,
    DS_PERSONAL,
    T1,
    T2,
    datastore,
    enforcement_doc,
    make_doc,
    model_doc,
    source,
)


def _docs(collected_at: str = T1):
    return [
        make_doc(
            source=source("gateway", collected_at, "attested"),
            edges={"reads": [DS_PERSONAL], "delegates_to": [AGENT_B]},
        ),
        make_doc(
            id=AGENT_B,
            source=source("gateway", collected_at, "attested", "inventory/agents/agent-b"),
        ),
        model_doc(),
        datastore(DS_PERSONAL, "personal"),
        enforcement_doc(),
    ]


def _pipeline(documents) -> str:
    store = GraphStore()
    merge_batch(store, CollectorBatch("gateway", documents))
    return derive(store).graph_hash


def test_two_runs_over_the_same_graph_yield_the_same_hash():
    assert _pipeline(_docs()) == _pipeline(_docs())


def test_input_permutation_does_not_change_the_hash():
    documents = _docs()
    assert _pipeline(documents) == _pipeline(list(reversed(documents)))


def test_timestamps_are_outside_the_hash():
    """Re-collecting an unchanged graph later must not churn the hash."""
    assert _pipeline(_docs(collected_at=T1)) == _pipeline(_docs(collected_at=T2))


def test_content_change_changes_the_hash():
    changed = _docs()
    changed[0] = make_doc(
        edges={"reads": [DS_PERSONAL], "delegates_to": [AGENT_B]},
        owner="team-new",
    )
    assert _pipeline(_docs()) != _pipeline(changed)


def test_canonical_json_is_key_order_independent():
    a = {"b": 1, "a": {"y": [1, 2], "x": None}}
    b = {"a": {"x": None, "y": [1, 2]}, "b": 1}
    assert canonical_json(a) == canonical_json(b)
    assert content_hash(a) == content_hash(b)


def test_strip_timestamps_is_recursive():
    doc = {
        "collected_at": T1,
        "nested": {"last_seen": T1, "kept": "value"},
        "list": [{"collected_at": T1, "id": "x"}],
    }
    stripped = strip_timestamps(doc)
    assert stripped == {"nested": {"kept": "value"}, "list": [{"id": "x"}]}
