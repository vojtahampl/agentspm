"""TC-25..TC-28: /posture/agents — JWS verification, monotonic iat, fail-open.

The approved-agents list is necessary-NOT-sufficient: these asserts prove
signature/lifetime/shape validity of the feed, never compliance of the listed
agents. The fail-closed/fail-open policy tests implement RR-05: fail-closed
is the default; a fail-open decision requires explicit configuration and
ALWAYS produces an audit event in a hash chain — a missing event is a test
failure.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime

import pytest

from agentspm.gwverify import (
    MAX_LIST_LIFETIME_SECONDS,
    ApprovedListError,
    ApprovedListVerifier,
    AuditChain,
    detect_tail_truncation,
)
from agentspm.mockgw import fixtures

from .conftest import FIXED_IAT
from .openapi_adapter import assert_request_conformant, assert_response_conformant

NOW = datetime.fromtimestamp(FIXED_IAT + 600, tz=UTC)


def _payload(iat: int = FIXED_IAT, exp: int | None = None, **overrides):
    payload = {
        "iat": iat,
        "exp": exp if exp is not None else iat + 3600,
        "scan_id": fixtures.SYNTHETIC_SCAN_ID,
        "policy_pack_version": fixtures.POLICY_PACK_VERSION,
        "graph_snapshot_hash": fixtures.graph_snapshot_hash(),
        "agents": [fixtures.AGENT_URN],
    }
    payload.update(overrides)
    return payload


def _fetch_list(client, headers):
    response = client.get(
        "/posture/agents", params={"status": "approved"}, headers=headers
    )
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/jose")
    return response


def test_valid_list_is_accepted(client, openapi, keyset, reader_headers):
    response = _fetch_list(client, reader_headers)
    assert_request_conformant(openapi, response)
    assert_response_conformant(openapi, response)

    verifier = ApprovedListVerifier(keyset.jws_public_jwks())
    approved = verifier.verify_token(response.text, now=NOW)
    assert approved.iat == FIXED_IAT
    assert approved.exp - approved.iat <= MAX_LIST_LIFETIME_SECONDS
    assert approved.scan_id == fixtures.SYNTHETIC_SCAN_ID
    assert approved.policy_pack_version == fixtures.POLICY_PACK_VERSION
    assert approved.graph_snapshot_hash
    assert fixtures.AGENT_URN in approved.agents


def test_mock_issues_monotonic_iat(client, keyset, reader_headers):
    verifier = ApprovedListVerifier(keyset.jws_public_jwks())
    first = verifier.verify_token(_fetch_list(client, reader_headers).text, now=NOW)
    second = verifier.verify_token(_fetch_list(client, reader_headers).text, now=NOW)
    assert second.iat > first.iat


def test_unsupported_status_is_400(client, openapi, reader_headers):
    response = client.get(
        "/posture/agents", params={"status": "all"}, headers=reader_headers
    )
    assert response.status_code == 400
    assert response.json()["error"] == "bad_request"
    assert_response_conformant(openapi, response)


# ---- TC-26: defective lists are rejected -------------------------------------


def test_expired_list_is_rejected(keyset):
    verifier = ApprovedListVerifier(keyset.jws_public_jwks())
    token = keyset.sign_agents_list(_payload(iat=FIXED_IAT - 7200, exp=FIXED_IAT - 3600))
    with pytest.raises(ApprovedListError, match="expired"):
        verifier.verify_token(token, now=NOW)


def test_lifetime_above_26h_is_rejected(keyset):
    verifier = ApprovedListVerifier(keyset.jws_public_jwks())
    token = keyset.sign_agents_list(_payload(exp=FIXED_IAT + 27 * 3600))
    with pytest.raises(ApprovedListError, match="26 h"):
        verifier.verify_token(token, now=NOW)


def test_unknown_kid_is_rejected(keyset):
    verifier = ApprovedListVerifier(keyset.jws_public_jwks())
    token = keyset.sign_agents_list(_payload(), kid="rogue-key")
    with pytest.raises(ApprovedListError, match="kid"):
        verifier.verify_token(token, now=NOW)


def test_unsigned_alg_none_is_rejected(keyset):
    verifier = ApprovedListVerifier(keyset.jws_public_jwks())

    def b64(data: dict) -> str:
        raw = json.dumps(data, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    header = {"alg": "none", "kid": "mock-es256-signing"}
    unsigned = f"{b64(header)}.{b64(_payload())}."
    with pytest.raises(ApprovedListError, match="ES256"):
        verifier.verify_token(unsigned, now=NOW)


def test_tampered_payload_is_rejected(keyset):
    verifier = ApprovedListVerifier(keyset.jws_public_jwks())
    token = keyset.sign_agents_list(_payload())
    header_b64, payload_b64, signature_b64 = token.split(".")
    payload = json.loads(base64.urlsafe_b64decode(payload_b64 + "=="))
    payload["agents"] = [fixtures.SHADOW_AGENT_URN]
    forged_payload = (
        base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    )
    forged = f"{header_b64}.{forged_payload}.{signature_b64}"
    with pytest.raises(ApprovedListError, match="verification failed"):
        verifier.verify_token(forged, now=NOW)


def test_missing_payload_field_is_rejected(keyset):
    verifier = ApprovedListVerifier(keyset.jws_public_jwks())
    payload = _payload()
    del payload["graph_snapshot_hash"]
    with pytest.raises(ApprovedListError, match="verification failed"):
        verifier.verify_token(keyset.sign_agents_list(payload), now=NOW)


# ---- TC-27: monotonic iat on the verifier side --------------------------------


def test_iat_regression_is_rejected(keyset, tmp_path):
    state = tmp_path / "verifier-state.json"
    verifier = ApprovedListVerifier(keyset.jws_public_jwks(), state_path=state)
    verifier.verify_token(keyset.sign_agents_list(_payload(iat=FIXED_IAT)), now=NOW)

    regressed = keyset.sign_agents_list(_payload(iat=FIXED_IAT - 100))
    with pytest.raises(ApprovedListError, match="monotonic iat"):
        verifier.verify_token(regressed, now=NOW)

    # The regression guard survives a verifier restart (persisted state).
    reborn = ApprovedListVerifier(keyset.jws_public_jwks(), state_path=state)
    assert reborn.last_accepted_iat == FIXED_IAT
    with pytest.raises(ApprovedListError, match="monotonic iat"):
        reborn.verify_token(regressed, now=NOW)


# ---- TC-28: failure policy (RR-05) --------------------------------------------


def test_fail_closed_is_the_default(keyset, tmp_path):
    verifier = ApprovedListVerifier(keyset.jws_public_jwks())

    def unreachable() -> str:
        raise ConnectionError("gateway unreachable")

    decision = verifier.resolve(unreachable, now=NOW)
    assert decision.status == "rejected"
    assert decision.approved is None
    # Fail-closed produces no audit chain side effects (nothing to configure).
    assert list(tmp_path.iterdir()) == []


def test_fail_open_without_audit_chain_refuses_to_construct(keyset):
    with pytest.raises(ValueError, match="audit"):
        ApprovedListVerifier(keyset.jws_public_jwks(), fail_open=True)


def test_fail_open_decision_requires_audit_event_in_hash_chain(keyset, tmp_path):
    chain_path = tmp_path / "audit-chain.jsonl"
    chain = AuditChain(chain_path)
    verifier = ApprovedListVerifier(
        keyset.jws_public_jwks(), fail_open=True, audit_chain=chain
    )

    def unreachable() -> str:
        raise ConnectionError("gateway unreachable")

    decision = verifier.resolve(unreachable, now=NOW)
    assert decision.status == "fail_open"
    assert decision.approved is None

    # The MANDATORY audit event exists, in a verifiable hash chain with
    # non-null hashes; a missing event is a failure.
    events = chain.events()
    assert len(events) == 1
    assert events[0]["type"] == "verifier_fail_open"
    assert events[0]["reason"].startswith("ConnectionError")
    assert events[0]["record_hash"] and events[0]["prev_hash"]
    assert chain.verify() == events[0]["record_hash"]
    assert chain.tail_hash != AuditChain.GENESIS


def test_fail_open_on_invalid_signature_is_also_audited(keyset, tmp_path):
    chain = AuditChain(tmp_path / "audit-chain.jsonl")
    verifier = ApprovedListVerifier(
        keyset.jws_public_jwks(), fail_open=True, audit_chain=chain
    )
    expired = keyset.sign_agents_list(_payload(iat=FIXED_IAT - 7200, exp=FIXED_IAT - 3600))
    decision = verifier.resolve(lambda: expired, now=NOW)
    assert decision.status == "fail_open"
    assert len(chain.events()) == 1


def test_audit_chain_truncation_is_detectable(keyset, tmp_path):
    chain_path = tmp_path / "audit-chain.jsonl"
    chain = AuditChain(chain_path)
    chain.append({"type": "verifier_fail_open", "reason": "first", "at": NOW.isoformat()})
    chain.append({"type": "verifier_fail_open", "reason": "second", "at": NOW.isoformat()})
    tail = chain.tail_hash

    # Drop the last record: the prefix still verifies, but the accepted tail
    # hash is gone -> truncation detected, exactly like gateway events.
    lines = chain_path.read_text(encoding="utf-8").splitlines()
    chain_path.write_text(lines[0] + "\n", encoding="utf-8")
    reloaded = AuditChain(chain_path)
    assert detect_tail_truncation(reloaded.events(), tail)
