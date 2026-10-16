"""TC-23/TC-24: /posture/events — hash chain validity, client-side rejection.

The non-null requirement is a CONTRACT requirement (record_hash/prev_hash are
required, pattern-bound strings); the tamper variants of the mock exist so
the client-side rejection paths are proven, not assumed.
"""

from __future__ import annotations

import jsonschema
import pytest

from agentspm.gwverify import (
    EVENT_CHAIN_GENESIS,
    EventChainError,
    detect_tail_truncation,
    parse_event_lines,
    verify_event_chain,
)
from agentspm.mockgw import MockGatewaySettings

from .conftest import FIXED_IAT, SINCE_ALL
from .openapi_adapter import assert_response_conformant


def _fetch_events(client, headers, since=SINCE_ALL):
    response = client.get("/posture/events", params={"since": since}, headers=headers)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/x-ndjson")
    return response, parse_event_lines(response.text.splitlines())


def test_chain_is_valid_end_to_end_and_hashes_non_null(
    client, openapi, reader_headers, contract_components
):
    response, events = _fetch_events(client, reader_headers)
    assert_response_conformant(openapi, response)
    assert events, "fixture stream must not be empty"

    # Every line validates against the PostureEvent component schema
    # (non-null 64-hex hashes are REQUIRED by the contract).
    event_schema = dict(contract_components["PostureEvent"])
    for event in events:
        jsonschema.validate(event, event_schema)

    tail = verify_event_chain(events, expected_prev=EVENT_CHAIN_GENESIS)
    assert tail == events[-1]["record_hash"]


def test_since_filter_continues_the_chain(client, reader_headers):
    _, all_events = _fetch_events(client, reader_headers)
    anchor = all_events[0]
    _, later = _fetch_events(client, reader_headers, since=str(anchor["time"]))
    assert len(later) == len(all_events) - 1
    # An incremental fetch verifies against the last accepted record hash.
    verify_event_chain(later, expected_prev=str(anchor["record_hash"]))


def test_null_hash_is_rejected_by_client(make_client, openapi, reader_headers):
    client = make_client(
        MockGatewaySettings(base_iat=FIXED_IAT, tamper_mode="null_hash")
    )
    _, events = _fetch_events(client, reader_headers)
    with pytest.raises(EventChainError, match="non-null"):
        verify_event_chain(events, expected_prev=EVENT_CHAIN_GENESIS)


def test_broken_link_is_rejected_by_client(make_client, reader_headers):
    client = make_client(
        MockGatewaySettings(base_iat=FIXED_IAT, tamper_mode="broken_link")
    )
    _, events = _fetch_events(client, reader_headers)
    with pytest.raises(EventChainError, match=r"broken chain link|does not recompute"):
        verify_event_chain(events, expected_prev=EVENT_CHAIN_GENESIS)


def test_tail_truncation_is_detectable(make_client, client, reader_headers):
    # First contact: accept the full chain and remember its tail hash.
    _, events = _fetch_events(client, reader_headers)
    accepted_tail = verify_event_chain(events, expected_prev=EVENT_CHAIN_GENESIS)
    assert not detect_tail_truncation(events, accepted_tail)

    # The server later serves a chain with the tail dropped: still internally
    # consistent, but the accepted tail hash is gone -> truncation detected.
    truncating = make_client(
        MockGatewaySettings(base_iat=FIXED_IAT, tamper_mode="truncated_tail")
    )
    _, truncated = _fetch_events(truncating, reader_headers)
    verify_event_chain(truncated, expected_prev=EVENT_CHAIN_GENESIS)
    assert detect_tail_truncation(truncated, accepted_tail)
