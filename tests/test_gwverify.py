"""Unit tests for the gateway verification primitives (chain + JWS client)."""

from __future__ import annotations

import pytest

from agentspm.gwverify import (
    EVENT_CHAIN_GENESIS,
    AuditChain,
    EventChainError,
    compute_record_hash,
    detect_tail_truncation,
    parse_event_lines,
    verify_event_chain,
)
from agentspm.mockgw.fixtures import build_event_chain, event_bodies


def test_chain_builds_and_verifies_roundtrip():
    events = build_event_chain(event_bodies())
    assert events[0]["prev_hash"] == EVENT_CHAIN_GENESIS
    tail = verify_event_chain(events, expected_prev=EVENT_CHAIN_GENESIS)
    assert tail == events[-1]["record_hash"]
    for event in events:
        assert event["record_hash"] == compute_record_hash(event["prev_hash"], event)


@pytest.mark.parametrize("field", ["record_hash", "prev_hash"])
@pytest.mark.parametrize("bad_value", [None, ""])
def test_null_or_empty_hash_is_rejected(field, bad_value):
    events = build_event_chain(event_bodies())
    events[1][field] = bad_value
    with pytest.raises(EventChainError, match="non-null"):
        verify_event_chain(events, expected_prev=EVENT_CHAIN_GENESIS)


def test_missing_hash_field_is_rejected():
    events = build_event_chain(event_bodies())
    del events[0]["prev_hash"]
    with pytest.raises(EventChainError, match="non-null"):
        verify_event_chain(events)


def test_recomputed_mismatch_is_rejected():
    events = build_event_chain(event_bodies())
    events[2]["decision"] = "deny" if events[2]["decision"] == "allow" else "allow"
    with pytest.raises(EventChainError, match="does not recompute"):
        verify_event_chain(events, expected_prev=EVENT_CHAIN_GENESIS)


def test_wrong_anchor_is_rejected():
    events = build_event_chain(event_bodies())
    with pytest.raises(EventChainError, match="broken chain link"):
        verify_event_chain(events, expected_prev=events[0]["record_hash"])


def test_parse_event_lines_rejects_non_objects():
    with pytest.raises(EventChainError, match="JSON object"):
        parse_event_lines(['{"ok": true}', "[1, 2]"])
    assert parse_event_lines(["", '  {"a": 1}', ""]) == [{"a": 1}]


def test_truncation_detection_on_empty_stream():
    assert not detect_tail_truncation([], EVENT_CHAIN_GENESIS)
    assert detect_tail_truncation([], "0" * 64)


def test_audit_chain_appends_and_reloads(tmp_path):
    path = tmp_path / "chain.jsonl"
    chain = AuditChain(path)
    assert chain.tail_hash == AuditChain.GENESIS
    first = chain.append({"type": "verifier_fail_open", "reason": "a", "at": "t1"})
    second = chain.append({"type": "verifier_fail_open", "reason": "b", "at": "t2"})
    assert second["prev_hash"] == first["record_hash"]

    reloaded = AuditChain(path)
    assert reloaded.tail_hash == second["record_hash"]
    assert [event["reason"] for event in reloaded.events()] == ["a", "b"]


def test_audit_chain_detects_in_place_tampering(tmp_path):
    path = tmp_path / "chain.jsonl"
    chain = AuditChain(path)
    chain.append({"type": "verifier_fail_open", "reason": "a", "at": "t1"})
    tampered = path.read_text(encoding="utf-8").replace('"reason":"a"', '"reason":"z"')
    path.write_text(tampered, encoding="utf-8")
    with pytest.raises(EventChainError):
        AuditChain(path)
