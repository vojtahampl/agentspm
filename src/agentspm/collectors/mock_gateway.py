"""Quickstart collector: the gateway collector wired to the in-process mock.

``agentspm scan --collector mock-gateway`` is the AK-01 quickstart path: the
real :class:`~agentspm.collectors.gateway.GatewayCollector` runs against the
in-repo FastAPI mock through a bridging transport — zero network, zero
tenant, 100% synthetic fixtures. Every scan that includes this collector is
flagged as synthetic in ``meta`` and the report header states "generated over
synthetic fixtures" (claims rule, F4 delta addendum section 6).

The mock (and FastAPI/starlette) belongs to the dev dependency group; the
import happens lazily inside ``collect()`` so a runtime-only install still
imports the CLI and fails with a readable message only when this collector is
actually requested.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import httpx

from agentspm.collectors.base import (
    CollectorConfigError,
    CollectResult,
    HttpSettings,
    register_collector,
)

COLLECTOR_NAME = "mock-gateway"
_MOCK_BASE_URL = "https://gateway.example.com"
#: Fixed issue time for the mock's signed approved list (determinism; the
#: inventory/events endpoints used here do not depend on it).
_FIXED_IAT = 1_760_000_000


class MockGatewayCollector:
    """Delegates to GatewayCollector over an in-process ASGI bridge."""

    name = COLLECTOR_NAME

    def collect(self, state: Mapping[str, Any] | None = None) -> CollectResult:
        try:
            from starlette.testclient import TestClient

            from agentspm.mockgw import MockGatewaySettings, MockKeySet, create_app
        except ImportError as exc:
            raise CollectorConfigError(
                "the mock-gateway collector needs the dev dependency group "
                "(fastapi/starlette); install it or use a real collector"
            ) from exc
        from agentspm.collectors.gateway import GatewayCollector, GatewaySettings

        keyset = MockKeySet.generate()
        app = create_app(keyset, MockGatewaySettings(base_iat=_FIXED_IAT))
        client = TestClient(app, base_url=_MOCK_BASE_URL)

        class _BridgeTransport(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                response = client.request(
                    request.method,
                    str(request.url),
                    headers=dict(request.headers),
                    content=request.read(),
                )
                return httpx.Response(
                    response.status_code,
                    headers=response.headers,
                    content=response.content,
                )

        inner = GatewayCollector(
            GatewaySettings(base_url=_MOCK_BASE_URL, page_limit=3),
            http_settings=HttpSettings(timeout_seconds=10.0, max_attempts=2),
            transport=_BridgeTransport(),
            token_provider=keyset.issue_auth_token,
            sleep=lambda seconds: None,
        )
        # Fresh mock keys per run: the stored inventory ETag still matches
        # (fixtures are deterministic), but chain state is keyset-independent.
        return inner.collect(state)


@register_collector(COLLECTOR_NAME)
def _mock_gateway_factory(
    config: Mapping[str, Any], env: Mapping[str, str]
) -> MockGatewayCollector:
    return MockGatewayCollector()


__all__ = ["COLLECTOR_NAME", "MockGatewayCollector"]
