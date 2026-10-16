"""Client-side verification of gateway posture artifacts (SPM side of FR-11).

Covers the two gateway feeds the collectors consume:

* **Event hash chain** (``GET /posture/events``): every event must carry
  non-null ``record_hash``/``prev_hash``; the chain is recomputed end-to-end
  and a tail truncation is detectable against the last accepted record hash.
* **Approved-agents list** (``GET /posture/agents``): compact JWS, ES256
  only, ``kid`` required, ``exp - iat`` bounded by 26 h, and **monotonic
  iat** — a list whose ``iat`` regresses below the last accepted one is
  rejected (RR-05, replay/rollback protection).

Failure policy (RR-05):

* **fail-closed is the default**: any fetch or verification failure means
  "no approved list" — nothing is treated as approved.
* **fail-open must be configured explicitly** and REQUIRES an audit chain:
  every fail-open decision is logged via structlog *and* appended as an
  event to the hash-chained audit log in the evidence store. A verifier in
  fail-open mode without an audit chain refuses to construct.

The claim "an agent without an owner never gets a key" holds only in the
fail-closed mode (LANGUAGE caveat, RR-05).
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import jwt
import structlog

from agentspm.canonical import canonical_json, sha256_hex

log = structlog.get_logger(__name__)

#: prev_hash of the first event in a chain (hashes are never null — the
#: chain starts from this documented genesis constant instead).
EVENT_CHAIN_GENESIS = sha256_hex(b"agentspm:gateway:events:genesis")

#: Maximum allowed approved-list lifetime: exp - iat <= 26 hours.
MAX_LIST_LIFETIME_SECONDS = 26 * 3600

#: Tolerated clock skew when checking that iat is not in the future.
CLOCK_SKEW_SECONDS = 120

_HASH_FIELDS = ("record_hash", "prev_hash")
_REQUIRED_PAYLOAD_FIELDS = (
    "iat",
    "exp",
    "scan_id",
    "policy_pack_version",
    "graph_snapshot_hash",
    "agents",
)


class EventChainError(ValueError):
    """The event stream violates the hash-chain contract (reject the batch)."""


class ApprovedListError(ValueError):
    """The approved-agents list failed verification (reject the list)."""


def event_body(event: Mapping[str, Any]) -> dict[str, Any]:
    """The hashed portion of an event: everything except the hash fields."""
    return {key: value for key, value in event.items() if key not in _HASH_FIELDS}


def compute_record_hash(prev_hash: str, event: Mapping[str, Any]) -> str:
    """record_hash = SHA-256(prev_hash || canonical JSON of the event body)."""
    return sha256_hex(prev_hash + canonical_json(event_body(event)))


def verify_event_chain(
    events: Sequence[Mapping[str, Any]],
    *,
    expected_prev: str | None = None,
) -> str:
    """Verify a gateway event chain end-to-end; return the tail record hash.

    ``expected_prev`` is the record hash the chain must continue from: the
    genesis constant for a from-the-start fetch, or the last accepted record
    hash for an incremental ``?since=`` fetch. ``None`` skips the anchor
    check (first contact with an unknown stream position).

    Raises :class:`EventChainError` on a null/missing hash, a broken link,
    or a record hash that does not recompute. Rejecting is the client's
    duty — the collector must never ingest an unverifiable batch.
    """
    prev = expected_prev
    tail = expected_prev if expected_prev is not None else EVENT_CHAIN_GENESIS
    for index, event in enumerate(events):
        for field in _HASH_FIELDS:
            value = event.get(field)
            if not isinstance(value, str) or not value:
                raise EventChainError(
                    f"event[{index}]: {field} must be a non-null, non-empty string "
                    f"(got {value!r}) — null hashes are rejected by contract"
                )
        prev_hash = str(event["prev_hash"])
        record_hash = str(event["record_hash"])
        if prev is not None and prev_hash != prev:
            raise EventChainError(
                f"event[{index}]: broken chain link — prev_hash {prev_hash} "
                f"does not match expected {prev}"
            )
        recomputed = compute_record_hash(prev_hash, event)
        if recomputed != record_hash:
            raise EventChainError(
                f"event[{index}]: record_hash does not recompute "
                f"(claimed {record_hash}, computed {recomputed})"
            )
        prev = record_hash
        tail = record_hash
    return tail


def parse_event_lines(lines: Iterable[str]) -> list[dict[str, Any]]:
    """Parse a JSONL event stream; non-object lines are a contract violation."""
    events: list[dict[str, Any]] = []
    for index, line in enumerate(lines):
        stripped = line.strip()
        if not stripped:
            continue
        parsed = json.loads(stripped)
        if not isinstance(parsed, dict):
            raise EventChainError(f"line {index}: event must be a JSON object")
        events.append(parsed)
    return events


def detect_tail_truncation(
    events: Sequence[Mapping[str, Any]], last_accepted_hash: str
) -> bool:
    """True when a previously accepted record hash vanished from the stream.

    The client persists the tail record hash of the last accepted batch. On
    the next fetch the stored hash must either be extended (first event's
    ``prev_hash``) or still be present among the record hashes; otherwise the
    server dropped the tail of its chain (tampering indicator).
    """
    if not events:
        return last_accepted_hash != EVENT_CHAIN_GENESIS
    hashes = {str(event.get("record_hash")) for event in events}
    hashes.add(str(events[0].get("prev_hash")))
    return last_accepted_hash not in hashes


class AuditChain:
    """Append-only, hash-chained audit log (JSONL in the evidence store).

    Every record carries non-null ``prev_hash``/``record_hash`` computed the
    same way as gateway events, so the log is tamper-evident and a missing
    fail-open record is detectable (TC-28).
    """

    GENESIS = sha256_hex(b"agentspm:audit:genesis")

    def __init__(self, path: Path) -> None:
        self._path = path
        self._tail = self.GENESIS
        if path.exists():
            self._tail = self.verify()

    @property
    def path(self) -> Path:
        return self._path

    @property
    def tail_hash(self) -> str:
        return self._tail

    def events(self) -> list[dict[str, Any]]:
        if not self._path.exists():
            return []
        with self._path.open(encoding="utf-8") as handle:
            return parse_event_lines(handle)

    def append(self, event: Mapping[str, Any]) -> dict[str, Any]:
        """Append one audit event; hash fields are computed here, never passed in."""
        body = {key: value for key, value in event.items() if key not in _HASH_FIELDS}
        record: dict[str, Any] = dict(body)
        record["prev_hash"] = self._tail
        record["record_hash"] = compute_record_hash(self._tail, record)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._path.open("a", encoding="utf-8") as handle:
            handle.write(canonical_json(record) + "\n")
        self._tail = record["record_hash"]
        return record

    def verify(self) -> str:
        """Recompute the whole chain from genesis; return the tail hash."""
        return verify_event_chain(self.events(), expected_prev=self.GENESIS)


@dataclass(frozen=True)
class ApprovedAgents:
    """Verified content of one approved-agents list (necessary, NOT sufficient)."""

    iat: int
    exp: int
    kid: str
    scan_id: str
    policy_pack_version: str
    graph_snapshot_hash: str
    agents: tuple[str, ...]


@dataclass(frozen=True)
class VerifierDecision:
    status: Literal["verified", "rejected", "fail_open"]
    approved: ApprovedAgents | None
    reason: str | None


class ApprovedListVerifier:
    """Verifies the JWS approved-agents list (``GET /posture/agents``).

    Checks (all hard failures):

    * JOSE header: ``alg`` is exactly ES256, ``kid`` present and known,
    * signature against the configured JWKS (key custody is out of band —
      the gateway signing JWKS is deployment configuration, not fetched),
    * ``iat``/``exp`` present, ``exp`` in the future, ``exp - iat`` <= 26 h,
      ``iat`` not in the future beyond clock skew,
    * required payload fields incl. ``agents`` as a list of URN strings,
    * **monotonic iat**: ``iat`` below the last *accepted* list is rejected.
    """

    def __init__(
        self,
        jwks: Mapping[str, Any],
        *,
        fail_open: bool = False,
        audit_chain: AuditChain | None = None,
        state_path: Path | None = None,
    ) -> None:
        if fail_open and audit_chain is None:
            raise ValueError(
                "fail-open mode requires an audit chain: every fail-open decision "
                "must be recorded as an audit event (RR-05)"
            )
        self._keys: dict[str, jwt.PyJWK] = {}
        for jwk in jwks.get("keys", []):
            kid = jwk.get("kid")
            if isinstance(kid, str) and kid:
                self._keys[kid] = jwt.PyJWK(dict(jwk))
        self._fail_open = fail_open
        self._audit = audit_chain
        self._state_path = state_path
        self._last_accepted_iat: int | None = self._load_state()

    @property
    def last_accepted_iat(self) -> int | None:
        return self._last_accepted_iat

    def _load_state(self) -> int | None:
        if self._state_path is None or not self._state_path.exists():
            return None
        state = json.loads(self._state_path.read_text(encoding="utf-8"))
        value = state.get("last_accepted_iat")
        return int(value) if value is not None else None

    def _save_state(self) -> None:
        if self._state_path is None:
            return
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        self._state_path.write_text(
            canonical_json({"last_accepted_iat": self._last_accepted_iat}) + "\n",
            encoding="utf-8",
        )

    def verify_token(self, token: str, *, now: datetime | None = None) -> ApprovedAgents:
        """Verify one compact JWS; raise :class:`ApprovedListError` on any defect."""
        moment = now if now is not None else datetime.now(UTC)
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as exc:
            raise ApprovedListError(f"malformed JWS: {exc}") from exc
        if header.get("alg") != "ES256":
            raise ApprovedListError(
                f"alg must be ES256, got {header.get('alg')!r} (no alg agility)"
            )
        kid = header.get("kid")
        if not isinstance(kid, str) or kid not in self._keys:
            raise ApprovedListError(f"unknown or missing kid {kid!r}")
        try:
            payload = jwt.decode(
                token,
                self._keys[kid].key,
                algorithms=["ES256"],
                options={
                    "require": list(_REQUIRED_PAYLOAD_FIELDS),
                    # exp/iat are checked below against the caller-supplied
                    # clock so that verification stays deterministic in tests.
                    "verify_exp": False,
                    "verify_iat": False,
                },
            )
        except jwt.InvalidTokenError as exc:
            raise ApprovedListError(f"JWS verification failed: {exc}") from exc

        iat, exp = int(payload["iat"]), int(payload["exp"])
        now_ts = int(moment.timestamp())
        if exp <= now_ts:
            raise ApprovedListError(f"list expired (exp={exp}, now={now_ts})")
        if exp - iat > MAX_LIST_LIFETIME_SECONDS:
            raise ApprovedListError(
                f"lifetime {exp - iat}s exceeds the 26 h bound (exp - iat <= 26 h)"
            )
        if iat > now_ts + CLOCK_SKEW_SECONDS:
            raise ApprovedListError(f"iat={iat} is in the future (now={now_ts})")
        agents = payload["agents"]
        if not isinstance(agents, list) or not all(isinstance(a, str) for a in agents):
            raise ApprovedListError("agents must be a list of URN strings")
        if self._last_accepted_iat is not None and iat < self._last_accepted_iat:
            raise ApprovedListError(
                f"monotonic iat violated: iat={iat} regresses below the last "
                f"accepted list (iat={self._last_accepted_iat}) — possible replay"
            )

        approved = ApprovedAgents(
            iat=iat,
            exp=exp,
            kid=kid,
            scan_id=str(payload["scan_id"]),
            policy_pack_version=str(payload["policy_pack_version"]),
            graph_snapshot_hash=str(payload["graph_snapshot_hash"]),
            agents=tuple(agents),
        )
        self._last_accepted_iat = iat
        self._save_state()
        return approved

    def resolve(
        self,
        fetch: Callable[[], str],
        *,
        now: datetime | None = None,
    ) -> VerifierDecision:
        """Fetch and verify the list; apply the configured failure policy.

        fail-closed (default): any failure -> ``rejected`` — no approved list,
        nothing is treated as approved.
        fail-open (explicit config): failure -> ``fail_open`` decision WITH a
        mandatory audit event in the hash chain and a structlog record.
        """
        moment = now if now is not None else datetime.now(UTC)
        try:
            token = fetch()
            approved = self.verify_token(token, now=moment)
        except (ApprovedListError, OSError, ConnectionError) as exc:
            reason = f"{type(exc).__name__}: {exc}"
            if not self._fail_open:
                log.warning(
                    "approved_list_rejected", reason=reason, mode="fail-closed"
                )
                return VerifierDecision(status="rejected", approved=None, reason=reason)
            # fail-open: explicitly configured, audited, and visible.
            if self._audit is None:  # pragma: no cover - enforced in __init__
                raise RuntimeError("fail-open mode without audit chain") from exc
            audit_record = self._audit.append(
                {
                    "type": "verifier_fail_open",
                    "component": "agentspm.gwverify",
                    "reason": reason,
                    "at": moment.isoformat(),
                }
            )
            log.warning(
                "approved_list_fail_open",
                reason=reason,
                mode="fail-open",
                audit_record_hash=audit_record["record_hash"],
            )
            return VerifierDecision(status="fail_open", approved=None, reason=reason)
        return VerifierDecision(status="verified", approved=approved, reason=None)
