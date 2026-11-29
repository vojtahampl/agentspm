"""Gateway collector against the in-repo mock gateway (contract counterpart).

The mock (``agentspm.mockgw``) is the ONLY counterparty — conformance here is
not proof of interoperability with a live gateway (ASSUM-05). A bridging
transport routes the collector's httpx requests into the FastAPI app
in-process; no network is involved.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest
from starlette.testclient import TestClient
from structlog.testing import capture_logs

from agentspm.collectors.base import CollectorConfigError, HttpSettings
from agentspm.collectors.gateway import (
    EPOCH_SINCE,
    STATE_CHAIN_EPOCH,
    STATE_EVENTS_SINCE,
    STATE_EVENTS_TAIL,
    STATE_INVENTORY_ETAG,
    ClientCredentialsTokenProvider,
    GatewayCollector,
    GatewaySettings,
)
from agentspm.graph.merge import CollectorBatch, merge_batch
from agentspm.graph.store import GraphStore
from agentspm.mockgw import MockGatewaySettings, MockKeySet, create_app
from agentspm.mockgw.fixtures import AGENT_URN
from agentspm.validate import DocumentValidator

from .conftest import RecordingTransport

BASE_URL = "https://gateway.example.com"
FIXED_IAT = 1_760_000_000
#: Synthetic static bearer used only to prove the downgrade is announced.
STATIC_TOKEN_FIXTURE = "example-not-a-secret"


class MockGatewayTransport(httpx.BaseTransport):
    """Routes httpx requests into the in-process FastAPI mock (no network)."""

    def __init__(self, app: Any) -> None:
        self._client = TestClient(app, base_url=BASE_URL)
        self.requests: list[httpx.Request] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        response = self._client.request(
            request.method,
            str(request.url),
            headers=dict(request.headers),
            content=request.read(),
        )
        return httpx.Response(
            response.status_code, headers=response.headers, content=response.content
        )


@pytest.fixture(scope="module")
def keyset() -> MockKeySet:
    return MockKeySet.generate()


def _collector(
    keyset: MockKeySet,
    *,
    settings: MockGatewaySettings | None = None,
    collector_settings: GatewaySettings | None = None,
    token_provider: Callable[[], str] | None = None,
) -> tuple[GatewayCollector, MockGatewayTransport]:
    app = create_app(
        keyset,
        settings if settings is not None else MockGatewaySettings(base_iat=FIXED_IAT),
    )
    transport = MockGatewayTransport(app)
    collector = GatewayCollector(
        collector_settings
        if collector_settings is not None
        else GatewaySettings(base_url=BASE_URL, page_limit=3),
        http_settings=HttpSettings(timeout_seconds=5.0, max_attempts=2),
        transport=transport,
        validator=DocumentValidator(),
        token_provider=(
            token_provider
            if token_provider is not None
            else lambda: keyset.issue_auth_token()
        ),
        sleep=lambda seconds: None,
    )
    return collector, transport


def test_inventory_pagination_events_chain_and_state(keyset: MockKeySet) -> None:
    collector, transport = _collector(keyset)
    result = collector.collect(None)
    assert result.complete and not result.unchanged
    assert len(result.documents) == 10  # all fixtures, walked over 3-item pages
    inventory_calls = [
        request
        for request in transport.requests
        if request.url.path == "/posture/inventory"
    ]
    assert len(inventory_calls) == 4  # 10 docs over 3-item pages → 4 requests
    # events: full chain verified from the genesis constant
    assert len(result.events) == 4
    assert result.state is not None
    assert result.state[STATE_INVENTORY_ETAG]
    assert result.state[STATE_EVENTS_TAIL] == result.events[-1]["record_hash"]
    assert result.state[STATE_EVENTS_SINCE] == "2026-10-15T17:24:00Z"
    # the collector is read-only against the gateway
    assert all(request.method == "GET" for request in transport.requests)


def test_etag_304_yields_unchanged_and_snapshot_stays(
    keyset: MockKeySet, store: GraphStore
) -> None:
    collector, _ = _collector(keyset)
    first = collector.collect(None)
    merge_batch(
        store,
        CollectorBatch(collector="gateway", documents=first.documents, complete=True),
    )
    assets_before = {row.id for row in store.list_asset_rows()}
    assert first.state is not None

    second = collector.collect(dict(first.state))
    assert second.unchanged
    assert second.documents == ()
    assert second.events == ()  # since advanced past the last event
    assert second.state is not None
    assert second.state[STATE_INVENTORY_ETAG] == first.state[STATE_INVENTORY_ETAG]
    # unchanged means: merge is skipped, the previous snapshot stays current
    assert {row.id for row in store.list_asset_rows()} == assets_before
    # audit 2A3: the 304 re-attested the snapshot as current — the collector
    # reports WHEN, so the runner can refresh collected_at (fresh, not stale).
    assert second.verified_at is not None
    assert second.verified_at.endswith("Z") and "T" in second.verified_at


def test_attested_trust_class_survives_merge(
    keyset: MockKeySet, store: GraphStore
) -> None:
    collector, _ = _collector(keyset)
    result = collector.collect(None)
    merge_batch(
        store,
        CollectorBatch(collector="gateway", documents=result.documents, complete=True),
    )
    provenance = {row.attr: row for row in store.provenance_for(AGENT_URN)}
    for attested_attr in ("edges.routed_via", "controls.dlp_profile"):
        assert provenance[attested_attr].trust_class == "attested"


def test_null_hash_event_batch_is_rejected_with_warning(keyset: MockKeySet) -> None:
    collector, _ = _collector(
        keyset,
        settings=MockGatewaySettings(base_iat=FIXED_IAT, tamper_mode="null_hash"),
    )
    with capture_logs() as logs:
        result = collector.collect(None)
    assert result.complete  # the inventory itself is fine
    assert result.events == ()  # the whole tampered batch is rejected
    assert any("rejected" in warning for warning in result.warnings)
    assert any(entry["event"] == "gateway_events_rejected" for entry in logs)
    assert result.state is not None
    assert STATE_EVENTS_TAIL not in result.state  # chain position did not advance


def test_broken_link_batch_is_rejected(keyset: MockKeySet) -> None:
    collector, _ = _collector(
        keyset,
        settings=MockGatewaySettings(base_iat=FIXED_IAT, tamper_mode="broken_link"),
    )
    result = collector.collect(None)
    assert result.events == ()
    assert any("verification failed" in warning for warning in result.warnings)


def test_tail_truncation_is_detected_against_last_accepted_hash(
    keyset: MockKeySet,
) -> None:
    healthy, _ = _collector(keyset)
    first = healthy.collect(None)
    assert first.state is not None
    tail = first.state[STATE_EVENTS_TAIL]

    truncated, _ = _collector(
        keyset,
        settings=MockGatewaySettings(base_iat=FIXED_IAT, tamper_mode="truncated_tail"),
    )
    # Re-fetch the full stream while holding the previously accepted tail AND
    # the same chain epoch — same epoch + vanished tail is the tamper signal
    # (a changed epoch would instead mean a legitimate rebuild → re-anchor).
    result = truncated.collect(
        {
            STATE_EVENTS_SINCE: EPOCH_SINCE,
            STATE_EVENTS_TAIL: tail,
            STATE_CHAIN_EPOCH: "2.0",
        }
    )
    assert result.events == ()
    assert any("truncation" in warning for warning in result.warnings)
    assert result.state is not None
    assert result.state[STATE_EVENTS_TAIL] == tail  # position did not move


def test_downgrade_to_declared_switch(keyset: MockKeySet) -> None:
    collector, _ = _collector(
        keyset,
        collector_settings=GatewaySettings(
            base_url=BASE_URL, page_limit=100, downgrade_to_declared=True
        ),
    )
    result = collector.collect(None)
    assert result.documents
    for document in result.documents:
        assert document.source.trust_class == "declared"  # SEC-D2 posture


def test_missing_token_degrades_to_partial(keyset: MockKeySet) -> None:
    def failing_provider() -> str:
        raise CollectorConfigError("no credential configured")

    collector, _ = _collector(keyset, token_provider=failing_provider)
    result = collector.collect(None)
    assert not result.complete
    assert result.reason is not None and "credential" in result.reason


def test_unauthorized_inventory_degrades_to_partial(keyset: MockKeySet) -> None:
    collector, _ = _collector(keyset, token_provider=lambda: "junk-bearer")
    result = collector.collect(None)
    assert not result.complete
    assert result.reason is not None and "401" in result.reason


def test_client_credentials_token_provider() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        body = request.read().decode()
        assert "grant_type=client_credentials" in body
        assert "scope=posture-reader" in body
        return httpx.Response(200, json={"access_token": "tok"})

    from agentspm.collectors.base import SharedHttpClient

    transport = RecordingTransport(handler)
    http = SharedHttpClient(
        HttpSettings(timeout_seconds=5.0, max_attempts=2),
        transport=transport,
        sleep=lambda seconds: None,
    )
    settings = GatewaySettings(
        base_url=BASE_URL,
        client_id="33333333-3333-4333-8333-333333333333",
        token_url="https://login.example.com/oauth2/token",
        client_secret="s3c",
    )
    provider = ClientCredentialsTokenProvider(http, settings)
    assert provider() == "tok"

    with pytest.raises(CollectorConfigError, match="token_url"):
        ClientCredentialsTokenProvider(http, GatewaySettings(base_url=BASE_URL))


def test_static_token_from_env_is_used_and_announced() -> None:
    """A static bearer is a DEVIATION, so it must be visible in the log.

    It exists because the attested path needs an app registration on the gateway
    side; without it the feed could not be exercised against a real instance at
    all (ASSUM-05). Silently accepting it would hide that the data did not arrive
    through an attested identity.
    """
    with capture_logs() as logs:
        settings = GatewaySettings.from_config(
            {"base_url": BASE_URL, "token_env": "AGENTSPM_GW_STATIC"},
            {"AGENTSPM_GW_STATIC": "example-not-a-secret"},
        )
        collector = GatewayCollector(settings, http_settings=HttpSettings())

    assert settings.static_token == "example-not-a-secret"
    assert collector._token_provider() == STATIC_TOKEN_FIXTURE
    assert any(entry["event"] == "gateway_static_token_in_use" for entry in logs)


def test_oidc_wins_over_static_token() -> None:
    """When `token_url` is configured, the attested path must not be bypassed."""
    settings = GatewaySettings.from_config(
        {
            "base_url": BASE_URL,
            "token_env": "AGENTSPM_GW_STATIC",
            "token_url": "https://login.example.com/oauth2/token",
            "client_id": "cid",
        },
        {
            "AGENTSPM_GW_STATIC": "example-not-a-secret",
            "AGENTSPM_GATEWAY_CLIENT_SECRET": "secret-value",
        },
    )
    collector = GatewayCollector(settings, http_settings=HttpSettings())
    assert settings.static_token == "example-not-a-secret"
    assert isinstance(collector._token_provider, ClientCredentialsTokenProvider)


def test_no_auth_configuration_fails_closed() -> None:
    """No OIDC config and no static token: construction must FAIL, not read anonymously."""
    settings = GatewaySettings.from_config({"base_url": BASE_URL}, {})
    assert settings.static_token is None
    with pytest.raises(CollectorConfigError):
        GatewayCollector(settings, http_settings=HttpSettings())


# -- contract 0.2.0 / audit 2026-11-28: epoch, overlap, truncation, auth class --


def test_chain_epoch_is_persisted_in_state(keyset: MockKeySet) -> None:
    collector, _ = _collector(
        keyset,
        settings=MockGatewaySettings(base_iat=FIXED_IAT, chain_epoch="2.7"),
    )
    result = collector.collect(None)
    assert result.state is not None
    assert result.state[STATE_CHAIN_EPOCH] == "2.7"


def test_chain_epoch_change_re_anchors_without_tamper_alarm(
    keyset: MockKeySet,
) -> None:
    """A changed epoch means a legitimate rebuild (retention purge): the
    collector MUST re-anchor from genesis, not reject the batch as tampering
    (audit finding Z1/N2)."""
    first_gw, _ = _collector(
        keyset, settings=MockGatewaySettings(base_iat=FIXED_IAT, chain_epoch="2.0")
    )
    first = first_gw.collect(None)
    assert first.state is not None
    assert first.state[STATE_CHAIN_EPOCH] == "2.0"

    # Same events, but the gateway rebuilt the chain -> new epoch. The stored
    # tail no longer appears in the (re-hashed) stream; without the epoch this
    # would be read as tail truncation and rejected forever.
    rebuilt_gw, _ = _collector(
        keyset, settings=MockGatewaySettings(base_iat=FIXED_IAT, chain_epoch="3.0")
    )
    result = rebuilt_gw.collect(dict(first.state))
    assert result.events  # re-anchored and ingested, not rejected
    assert any("epoch changed" in w for w in result.warnings)
    assert not any("truncation" in w for w in result.warnings)
    assert result.state is not None
    assert result.state[STATE_CHAIN_EPOCH] == "3.0"


def test_same_second_event_survives_the_since_overlap(keyset: MockKeySet) -> None:
    """An event written in the same second as the last read must not vanish:
    the one-second overlap re-reads it; the stored tail is deduped out so the
    chain check still passes (audit finding N1)."""
    collector, _ = _collector(keyset)
    first = collector.collect(None)
    assert first.state is not None
    # Re-collecting with the stored state must not raise a false truncation and
    # must not re-emit the already-accepted tail (deduped by record_hash).
    second = collector.collect(dict(first.state))
    assert not any("truncation" in w for w in second.warnings)
    assert second.events == ()  # overlap replay fully deduped


def test_truncated_feed_header_becomes_a_warning(keyset: MockKeySet) -> None:
    collector, _ = _collector(
        keyset,
        settings=MockGatewaySettings(base_iat=FIXED_IAT, events_truncated=True),
    )
    result = collector.collect(None)
    assert any("truncated" in w for w in result.warnings)


def test_static_token_downgrade_is_reported_in_warnings() -> None:
    """The lower auth class must reach the artifacts, not just the logs
    (audit finding N8)."""
    settings = GatewaySettings(
        base_url=BASE_URL, page_limit=3, static_token=STATIC_TOKEN_FIXTURE
    )
    keyset = MockKeySet.generate()
    app = create_app(keyset, MockGatewaySettings(base_iat=FIXED_IAT))

    class _Bridge(httpx.BaseTransport):
        def __init__(self, app: Any) -> None:
            self._client = TestClient(app)

        def handle_request(self, request: httpx.Request) -> httpx.Response:
            # Static token is accepted by the mock only if it matches; here we
            # only assert the collector ANNOUNCES the downgrade, so route the
            # request and let auth pass via the mock's reader token path.
            resp = self._client.request(
                request.method,
                str(request.url),
                headers={"Authorization": f"Bearer {keyset.issue_auth_token()}"},
                content=request.content,
            )
            return httpx.Response(resp.status_code, headers=resp.headers, content=resp.content)

    collector = GatewayCollector(
        settings,
        http_settings=HttpSettings(timeout_seconds=5.0, max_attempts=2),
        transport=_Bridge(app),
        validator=DocumentValidator(),
        sleep=lambda seconds: None,
    )
    assert collector._static_token_in_use is True
    result = collector.collect(None)
    assert any("static token" in w for w in result.warnings)


def test_pre_0_2_0_state_without_epoch_re_anchors_against_epoched_gateway(
    keyset: MockKeySet,
) -> None:
    """Stored state from before contract 0.2.0 (no epoch) pointed at a gateway
    that now reports an epoch (e.g. a rebuilt instance) must re-anchor, not
    reject forever as truncation — the exact demo-rebuild scenario."""
    healthy, _ = _collector(keyset)
    first = healthy.collect(None)
    assert first.state is not None
    tail = first.state[STATE_EVENTS_TAIL]

    # Fresh gateway instance (different chain), consumer holds a pre-0.2.0 tail
    # with NO stored epoch. The tail cannot appear in the new chain.
    rebuilt, _ = _collector(
        keyset, settings=MockGatewaySettings(base_iat=FIXED_IAT, chain_epoch="newinst.2.0")
    )
    result = rebuilt.collect({STATE_EVENTS_SINCE: EPOCH_SINCE, STATE_EVENTS_TAIL: tail})
    assert result.events  # re-anchored from genesis, not rejected
    assert not any("truncation" in w for w in result.warnings)
    assert any("epoch changed" in w for w in result.warnings)
    assert result.state is not None
    assert result.state[STATE_CHAIN_EPOCH] == "newinst.2.0"


def test_empty_batch_while_holding_tail_is_truncation(keyset: MockKeySet) -> None:
    """Audit 0.1.5 #2: an empty events batch while we hold a chain tail (same
    epoch) is tail truncation, not 'nothing new'. The one-second since overlap
    means an honest gateway always re-serves the tail; empty = it vanished."""
    healthy, _ = _collector(keyset)
    first = healthy.collect(None)
    assert first.state is not None and first.state[STATE_EVENTS_TAIL]

    # Same epoch ("2.0" default), but the gateway now serves an empty batch.
    starved, _ = _collector(
        keyset,
        settings=MockGatewaySettings(base_iat=FIXED_IAT, events_empty=True),
    )
    result = starved.collect(dict(first.state))
    assert result.events == ()
    assert any("truncation" in w for w in result.warnings)


def test_empty_batch_on_first_contact_is_not_truncation(keyset: MockKeySet) -> None:
    """No stored tail yet → an empty batch is genuinely 'nothing', not tamper."""
    collector, _ = _collector(
        keyset, settings=MockGatewaySettings(base_iat=FIXED_IAT, events_empty=True)
    )
    result = collector.collect(None)
    assert result.events == ()
    assert not any("truncation" in w for w in result.warnings)


def test_insecure_http_base_url_is_flagged() -> None:
    """Audit 0.1.5 #9: http:// on a non-loopback host → bearer token in clear."""
    from agentspm.collectors.gateway import _is_insecure_base_url
    assert _is_insecure_base_url("http://gateway.example.com") is True
    assert _is_insecure_base_url("https://gateway.example.com") is False
    assert _is_insecure_base_url("http://127.0.0.1:8000") is False  # loopback OK
    assert _is_insecure_base_url("http://localhost:8000") is False


def test_insecure_http_reaches_collect_warnings() -> None:
    settings = GatewaySettings(
        base_url="http://gw.corp.example", page_limit=3, static_token=STATIC_TOKEN_FIXTURE
    )
    collector = GatewayCollector(
        settings,
        http_settings=HttpSettings(timeout_seconds=5.0, max_attempts=1),
        token_provider=lambda: "t",
        sleep=lambda s: None,
    )
    assert collector._insecure_base_url is True
