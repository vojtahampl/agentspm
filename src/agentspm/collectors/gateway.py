"""Gateway posture collector over ``contracts/gateway/v0.2/openapi.yaml``.

The only counterparty inside this repo is the FastAPI mock
(:mod:`agentspm.mockgw`) — contract conformance against the mock is NOT proof
of interoperability with a live gateway (ASSUM-05).

Behavior:

* **Inventory** (``GET /posture/inventory``): cursor pagination; the first
  page's strong ETag is persisted in the collector state and replayed via
  ``If-None-Match`` — a 304 means "snapshot unchanged", the runner then skips
  the merge and the previous snapshot simply stays current.
* **Events** (``GET /posture/events?since=``): JSONL whose every event MUST
  carry non-null ``record_hash``/``prev_hash`` — a batch with a null/missing
  hash or a non-recomputing chain is REJECTED with a warning (never
  ingested), via :mod:`agentspm.gwverify`. Tail truncation against the last
  accepted record hash is likewise rejected. Verified events are handed to
  the derive stage; a new Agent node NEVER arises from events (EGRESS-001).
* **Auth**: OIDC client credentials with the ``posture-reader`` scope; the
  client secret comes from the environment. A ``token_provider`` is
  injectable (tests mint mock tokens directly).
* **Trust**: inventory documents arrive with the gateway's own ``source``
  block (``trust_class: attested`` for gateway-attested state) and are passed
  through validation unmodified — the collector never upgrades trust. The
  ``downgrade_to_declared`` switch implements SEC-D2: until the live
  gateway's audit-chain gaps (O-02) are fixed, a deployment can force all
  gateway data to ``declared`` so INV-08 precedence does not overvalue it.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import structlog

from agentspm.collectors.base import (
    CollectorConfigError,
    CollectorError,
    CollectResult,
    HttpSettings,
    SharedHttpClient,
    dedupe_documents,
    is_insecure_base_url,
    register_collector,
    require_str,
    secret_env_name,
)
from agentspm.gwverify import (
    EVENT_CHAIN_GENESIS,
    EventChainError,
    detect_tail_truncation,
    parse_event_lines,
    verify_event_chain,
)
from agentspm.models import AssetDocument
from agentspm.validate import DocumentValidator

log = structlog.get_logger(__name__)

COLLECTOR_NAME = "gateway"
EPOCH_SINCE = "1970-01-01T00:00:00Z"

#: Hlavicky kontraktu 0.2.0.
HDR_CHAIN_EPOCH = "X-Posture-Chain-Epoch"
HDR_EVENTS_TRUNCATED = "X-Posture-Events-Truncated"

STATE_INVENTORY_ETAG = "inventory_etag"
STATE_EVENTS_SINCE = "events_since"
STATE_EVENTS_TAIL = "events_tail_hash"
STATE_CHAIN_EPOCH = "events_chain_epoch"

#: One second of overlap on incremental reads. Event times have second
#: granularity and the gateway filters strictly-after, so an event written in
#: the SAME second as the previous read would otherwise never be served again
#: and its disappearance would look like a truncated chain tail (contract 0.2.0
#: `since`). The overlap re-reads the last second instead; duplicates are
#: dropped by record_hash.
SINCE_OVERLAP_SECONDS = 1


@dataclass(frozen=True)
class GatewaySettings:
    base_url: str
    client_id: str | None = None
    token_url: str | None = None
    client_secret: str | None = None
    scope: str = "posture-reader"
    page_limit: int = 100
    downgrade_to_declared: bool = False  # SEC-D2 switch
    #: Static bearer token from an environment variable. **Lower trust class
    #: than OIDC** and a deliberate deviation: the attested path (client
    #: credentials) needs an application registered on the gateway side, and
    #: until one exists the feed could not be exercised at all. Used only when
    #: `token_url` is absent.
    static_token: str | None = None

    @classmethod
    def from_config(
        cls, config: Mapping[str, Any], env: Mapping[str, str]
    ) -> GatewaySettings:
        secret_env = secret_env_name(
            config, "client_secret_env", "AGENTSPM_GATEWAY_CLIENT_SECRET",
            collector=COLLECTOR_NAME,
        )
        # token_env is optional (static bearer fallback); when set it must name
        # an AGENTSPM_* variable (audit 2A1) so a config cannot steer the token
        # read at an arbitrary env secret and ship it to base_url.
        static_token = None
        if config.get("token_env"):
            token_env = secret_env_name(
                config, "token_env", "", collector=COLLECTOR_NAME
            )
            static_token = env.get(token_env) or None
        return cls(
            base_url=require_str(config, "base_url", collector=COLLECTOR_NAME).rstrip("/"),
            client_id=str(config["client_id"]) if config.get("client_id") else None,
            token_url=str(config["token_url"]) if config.get("token_url") else None,
            client_secret=env.get(secret_env) or None,
            scope=str(config.get("scope") or "posture-reader"),
            page_limit=int(config.get("page_limit", 100)),
            downgrade_to_declared=bool(config.get("downgrade_to_declared", False)),
            static_token=static_token,
        )


class ClientCredentialsTokenProvider:
    """OIDC client-credentials token fetch (posture-reader scope)."""

    def __init__(self, http: SharedHttpClient, settings: GatewaySettings) -> None:
        if not settings.token_url or not settings.client_id:
            raise CollectorConfigError(
                "gateway: token_url and client_id are required for the OIDC "
                "client-credentials flow (or inject a token_provider)"
            )
        if not settings.client_secret:
            raise CollectorConfigError(
                "gateway: client secret missing (set the configured "
                "client_secret_env variable)"
            )
        self._http = http
        self._settings = settings

    def __call__(self) -> str:
        settings = self._settings
        assert settings.token_url is not None and settings.client_id is not None
        assert settings.client_secret is not None
        response = self._http.post_form(
            settings.token_url,
            data={
                "grant_type": "client_credentials",
                "client_id": settings.client_id,
                "client_secret": settings.client_secret,
                "scope": settings.scope,
            },
        )
        if response.status_code != 200:
            raise CollectorError(
                f"gateway: token endpoint returned {response.status_code}"
            )
        token = response.json().get("access_token")
        if not isinstance(token, str) or not token:
            raise CollectorError("gateway: token response carries no access_token")
        return token


class GatewayCollector:
    """Attested posture feed: inventory snapshot + hash-chained events."""

    name = COLLECTOR_NAME

    def __init__(
        self,
        settings: GatewaySettings,
        *,
        http_settings: HttpSettings | None = None,
        transport: httpx.BaseTransport | None = None,
        validator: DocumentValidator | None = None,
        token_provider: Callable[[], str] | None = None,
        sleep: Callable[[float], None] | None = None,
        rng: Callable[[], float] | None = None,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self._settings = settings
        self._now = now if now is not None else lambda: datetime.now(UTC)
        self._http = SharedHttpClient(
            http_settings if http_settings is not None else HttpSettings.from_env(),
            base_url=settings.base_url,
            transport=transport,
            sleep=sleep,
            rng=rng,
        )
        self._validator = validator if validator is not None else DocumentValidator()
        #: True when base_url is http:// on a non-loopback host — the bearer
        #: token would then travel unencrypted. Loopback (demo, SSH tunnel) is OK.
        self._insecure_base_url = _is_insecure_base_url(settings.base_url)
        if self._insecure_base_url:
            log.warning(
                "gateway_insecure_transport",
                detail=(
                    "base_url is http:// on a non-loopback host — the bearer "
                    "token travels unencrypted; use https:// (audit 0.1.5)"
                ),
                base_url=settings.base_url,
            )
        #: True when the feed runs on a static token instead of OIDC. Propagated
        #: into CollectResult.warnings (not only the log) so the lower auth class
        #: is visible in the handed-off artefacts (freshness/report) too.
        self._static_token_in_use = False
        if token_provider is not None:
            self._token_provider: Callable[[], str] = token_provider
        elif settings.static_token and not settings.token_url:
            # Deliberate contract deviation, see `GatewaySettings.static_token`.
            self._static_token_in_use = True
            log.warning(
                "gateway_static_token_in_use",
                detail=(
                    "posture feed cten statickym tokenem, ne OIDC client "
                    "credentials — nizsi trida autentizace"
                ),
            )
            self._token_provider = lambda: str(settings.static_token)
        else:
            self._token_provider = ClientCredentialsTokenProvider(self._http, settings)

    # -- inventory ----------------------------------------------------------------

    def _fetch_inventory(
        self, headers: Mapping[str, str], etag: str | None
    ) -> tuple[list[dict[str, Any]] | None, str | None]:
        """Returns ``(documents, new_etag)``; documents ``None`` on 304."""
        first_headers = dict(headers)
        if etag:
            first_headers["If-None-Match"] = etag
        params: dict[str, Any] = {"limit": self._settings.page_limit}
        response = self._http.get(
            "/posture/inventory", headers=first_headers, params=params
        )
        if response.status_code == 304:
            return None, response.headers.get("ETag", etag)
        if response.status_code != 200:
            raise CollectorError(
                f"gateway: /posture/inventory returned {response.status_code}"
            )
        new_etag = response.headers.get("ETag")
        page = response.json()
        items: list[dict[str, Any]] = list(page.get("items", []))
        cursor = page.get("next_cursor")
        while cursor:
            response = self._http.get(
                "/posture/inventory",
                headers=headers,
                params={"limit": self._settings.page_limit, "cursor": cursor},
            )
            if response.status_code != 200:
                raise CollectorError(
                    f"gateway: inventory page returned {response.status_code}"
                )
            page = response.json()
            items.extend(page.get("items", []))
            cursor = page.get("next_cursor")
        return items, new_etag

    # -- events -------------------------------------------------------------------

    @dataclass(frozen=True)
    class _EventFetch:
        events: tuple[Mapping[str, Any], ...] = ()
        new_tail: str | None = None
        new_since: str | None = None
        warning: str | None = None
        epoch: str | None = None
        truncated: bool = False

    def _fetch_events(
        self,
        headers: Mapping[str, str],
        since: str,
        stored_tail: str | None,
        seen_hashes: frozenset[str],
    ) -> GatewayCollector._EventFetch:
        """Fetch one events batch and verify its hash chain.

        A batch that violates the hash-chain contract (null/missing hash,
        broken link, non-recomputing hash, tail truncation) is REJECTED as a
        whole: no event is ingested and the stored chain position does not
        advance (the warning records why). Events whose ``record_hash`` is in
        ``seen_hashes`` (the one-second ``since`` overlap replays them) are
        dropped AFTER chain verification, so dedup never weakens the check.
        """
        response = self._http.get(
            "/posture/events", headers=headers, params={"since": since}
        )
        epoch = response.headers.get(HDR_CHAIN_EPOCH)
        truncated = response.headers.get(HDR_EVENTS_TRUNCATED) == "true"
        if response.status_code != 200:
            return self._EventFetch(
                warning=f"/posture/events returned {response.status_code}; batch skipped",
                epoch=epoch,
                truncated=truncated,
            )
        try:
            events = parse_event_lines(response.text.splitlines())
        except (EventChainError, ValueError) as exc:
            warning = f"event stream unparseable, batch rejected: {exc}"
            log.warning("gateway_events_rejected", reason=warning)
            return self._EventFetch(warning=warning, epoch=epoch, truncated=truncated)
        if not events:
            # An empty batch while we hold a chain tail is tail truncation, not
            # "nothing new": the one-second `since` overlap always re-serves at
            # least the last accepted event, so an honest gateway at the same
            # epoch can never return empty here. A legitimate rebuild shows up
            # as an epoch change (handled by the caller's re-anchor), not as an
            # empty batch — so this fires only on a vanished tail (audit 0.1.5).
            if stored_tail:
                warning = (
                    "empty event batch while holding a chain tail: the last "
                    "accepted record no longer appears in the stream (tail "
                    "truncation); batch rejected"
                )
                log.warning("gateway_events_rejected", reason=warning)
                return self._EventFetch(
                    warning=warning, epoch=epoch, truncated=truncated
                )
            return self._EventFetch(epoch=epoch, truncated=truncated)
        if stored_tail and detect_tail_truncation(events, stored_tail):
            warning = (
                "tail truncation detected: the last accepted record hash vanished "
                "from the stream; batch rejected"
            )
            log.warning("gateway_events_rejected", reason=warning)
            return self._EventFetch(warning=warning, epoch=epoch, truncated=truncated)
        first_prev = events[0].get("prev_hash")
        expected_prev: str | None = None
        if stored_tail and first_prev == stored_tail:
            expected_prev = stored_tail
        elif first_prev == EVENT_CHAIN_GENESIS:
            expected_prev = EVENT_CHAIN_GENESIS
        try:
            tail = verify_event_chain(events, expected_prev=expected_prev)
        except EventChainError as exc:
            warning = f"event chain verification failed, batch rejected: {exc}"
            log.warning("gateway_events_rejected", reason=warning)
            return self._EventFetch(warning=warning, epoch=epoch, truncated=truncated)
        new_since = max(str(event.get("time", "")) for event in events) or None
        # Dedup only AFTER chain verification: the overlap re-reads the last
        # second, but hashes we already know are returned only once (contract
        # 0.2.0 `since`).
        fresh = tuple(
            e for e in events if str(e.get("record_hash")) not in seen_hashes
        )
        return self._EventFetch(
            events=fresh,
            new_tail=tail,
            new_since=new_since,
            epoch=epoch,
            truncated=truncated,
        )

    # -- collect ------------------------------------------------------------------

    def collect(self, state: Mapping[str, Any] | None = None) -> CollectResult:
        previous = dict(state) if state else {}
        warnings: list[str] = []
        try:
            token = self._token_provider()
        except (CollectorError, CollectorConfigError, httpx.HTTPError, OSError) as exc:
            reason = f"{type(exc).__name__}: {exc}"
            log.warning("gateway_collect_partial", reason=reason)
            return CollectResult(collector=self.name, complete=False, reason=reason)
        headers = {"Authorization": f"Bearer {token}"}

        try:
            items, new_etag = self._fetch_inventory(
                headers, previous.get(STATE_INVENTORY_ETAG)
            )
        except (CollectorError, httpx.HTTPError) as exc:
            reason = f"{type(exc).__name__}: {exc}"
            log.warning("gateway_collect_partial", reason=reason)
            return CollectResult(
                collector=self.name, complete=False, reason=reason, state=previous
            )

        if self._insecure_base_url:
            warnings.append(
                "posture feed read over http:// on a non-loopback host — the "
                "bearer token travels unencrypted; use https://"
            )
        if self._static_token_in_use:
            warnings.append(
                "posture feed read with a static token, not OIDC client "
                "credentials — lower authentication class (deliberate deviation)"
            )

        stored_since = str(previous.get(STATE_EVENTS_SINCE) or EPOCH_SINCE)
        stored_tail = previous.get(STATE_EVENTS_TAIL)
        stored_epoch = previous.get(STATE_CHAIN_EPOCH)
        since = _with_overlap(stored_since)
        seen = frozenset({str(stored_tail)}) if stored_tail else frozenset()

        fetch = self._fetch_events(headers, since, stored_tail, seen)

        # Chain epoch (contract 0.2.0): a change means the gateway legitimately
        # rebuilt the chain (retention, a new projection version, or a fresh/
        # restored DB instance). ALL stored hashes are then invalid; we re-anchor
        # from genesis instead of rejecting the batch forever as tampering.
        # A stored state WITHOUT an epoch (a pre-0.2.0 state) against a gateway
        # that now reports one cannot be verified — re-anchoring is also the safe
        # choice (only when we hold a stored chain position that can be invalidated).
        re_anchored = False
        if (
            stored_tail
            and fetch.epoch is not None
            and fetch.epoch != stored_epoch
        ):
            log.warning(
                "gateway_chain_epoch_changed",
                stored=stored_epoch,
                current=fetch.epoch,
            )
            warnings.append(
                f"posture chain epoch changed ({stored_epoch} -> {fetch.epoch}): "
                "the gateway rebuilt the event chain (retention purge or "
                "projection change); re-anchored from genesis"
            )
            stored_tail = None
            fetch = self._fetch_events(headers, EPOCH_SINCE, None, frozenset())
            re_anchored = True

        if fetch.truncated:
            warnings.append(
                "posture event feed is truncated: the gateway could not emit its "
                "complete history within its window; newer events are missing"
            )
        if fetch.warning:
            warnings.append(fetch.warning)
        events = fetch.events

        new_state: dict[str, Any] = dict(previous)
        if new_etag:
            new_state[STATE_INVENTORY_ETAG] = new_etag
        if re_anchored:
            # audit 2A6: the old tail/since belong to the OLD chain and must be
            # dropped UNCONDITIONALLY after a re-anchor — even if the re-anchored
            # feed is still empty — otherwise the stale tail under the new epoch
            # gets every later batch rejected as truncation forever.
            new_state[STATE_EVENTS_TAIL] = fetch.new_tail or None
            new_state[STATE_EVENTS_SINCE] = fetch.new_since or EPOCH_SINCE
            new_state[STATE_CHAIN_EPOCH] = fetch.epoch
        else:
            if fetch.new_tail:
                new_state[STATE_EVENTS_TAIL] = fetch.new_tail
            if fetch.new_since:
                new_state[STATE_EVENTS_SINCE] = fetch.new_since
            if fetch.epoch is not None:
                new_state[STATE_CHAIN_EPOCH] = fetch.epoch

        if items is None:  # 304 — previous snapshot is current; skip the merge
            log.info("gateway_inventory_unchanged", etag=new_etag)
            return CollectResult(
                collector=self.name,
                unchanged=True,
                events=events,
                state=new_state,
                warnings=tuple(warnings),
                # audit 2A3: the 304 re-attested the snapshot as current NOW —
                # the runner refreshes collected_at so freshness doesn't rot.
                verified_at=self._now()
                .isoformat(timespec="seconds")
                .replace("+00:00", "Z"),
            )

        validated: list[AssetDocument] = []
        for item in items:
            if self._settings.downgrade_to_declared and isinstance(
                item.get("source"), dict
            ):
                item = dict(item)
                item["source"] = {**item["source"], "trust_class": "declared"}
            raw_ref = str((item.get("source") or {}).get("raw_ref", "<inventory>"))
            model = self._validator.validate_asset(
                item, collector=self.name, raw_ref=raw_ref
            )
            if model is not None:
                validated.append(model)
        documents, dedupe_warnings = dedupe_documents(validated)
        return CollectResult(
            collector=self.name,
            documents=documents,
            complete=True,
            events=events,
            state=new_state,
            dropped=self._validator.dropped_by_collector.get(self.name, 0),
            warnings=tuple(warnings) + dedupe_warnings,
        )


# Shared with the other credential-bearing collectors since audit A9 (0.1.6);
# kept as a module alias so the existing call site and tests still import it.
_is_insecure_base_url = is_insecure_base_url


def _with_overlap(since: str) -> str:
    """Shift ``since`` back by one second (see ``SINCE_OVERLAP_SECONDS``).

    An unparseable input is returned unchanged — better no overlap than an
    invented time.
    """
    try:
        instant = datetime.strptime(since, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=UTC
        )
    except (TypeError, ValueError):
        return since
    shifted = instant - timedelta(seconds=SINCE_OVERLAP_SECONDS)
    return shifted.strftime("%Y-%m-%dT%H:%M:%SZ")


@register_collector(COLLECTOR_NAME)
def _gateway_factory(
    config: Mapping[str, Any], env: Mapping[str, str]
) -> GatewayCollector:
    return GatewayCollector(
        GatewaySettings.from_config(config, env),
        http_settings=HttpSettings.from_env(env),
    )
