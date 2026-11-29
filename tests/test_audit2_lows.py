"""Audit 2A10 + 2A11 regression guards.

The 0.1.8 fixes landed in ``src/`` without pytest guards (the F0 pass measured
them with ad-hoc scripts only); these tests pin the acceptance criteria:

* 2A10 — a paginated ``nextLink``/page chain follows the SAME scheme+host only
  and terminates at a hard page cap (a tampered feed must neither redirect the
  bearer-token call off-origin nor loop forever),
* 2A11 — a missing evidence-store/database directory is ONE readable error
  line (exit 2), never a raw sqlite traceback.

Synthetic data only (example.* hosts).
"""

from __future__ import annotations

import httpx
import pytest
from typer.testing import CliRunner

from agentspm.cli import app
from agentspm.collectors import entra as entra_module
from agentspm.collectors import gcp_vertex as gcp_module
from agentspm.collectors.base import CollectorError, HttpSettings, SharedHttpClient
from agentspm.collectors.entra import GraphReadOnlyClient

GRAPH = "https://graph.example.com"
ACCESS_TOKEN_FIXTURE = "example-not-a-secret"

runner = CliRunner()


def _graph_client(handler) -> GraphReadOnlyClient:
    http = SharedHttpClient(
        HttpSettings(timeout_seconds=5.0, max_attempts=2),
        transport=httpx.MockTransport(handler),
        sleep=lambda seconds: None,
    )
    return GraphReadOnlyClient(http, token=ACCESS_TOKEN_FIXTURE)


def test_2a10_cross_origin_nextlink_is_refused() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "value": [{"id": "x1"}],
                "@odata.nextLink": "https://evil.example/v1.0/things?page=2",
            },
        )

    client = _graph_client(handler)
    with pytest.raises(CollectorError) as excinfo:
        list(client.paged(f"{GRAPH}/v1.0/things"))
    message = str(excinfo.value)
    assert "different origin" in message and "evil.example" in message


def test_2a10_graph_pagination_has_a_hard_page_cap(monkeypatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        # Same-origin, never-ending chain: only the cap can terminate it.
        return httpx.Response(
            200,
            json={
                "value": [{"id": "x"}],
                "@odata.nextLink": f"{GRAPH}/v1.0/things?page=next",
            },
        )

    monkeypatch.setattr(entra_module, "MAX_PAGINATION_PAGES", 3)
    client = _graph_client(handler)
    with pytest.raises(CollectorError) as excinfo:
        list(client.paged(f"{GRAPH}/v1.0/things"))
    assert "pagination exceeded 3 pages" in str(excinfo.value)


def test_2a10_gcp_vertex_pagination_has_a_hard_page_cap(monkeypatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        # pageToken-based (no URL to hijack) — the cap is the only brake.
        return httpx.Response(
            200,
            json={"reasoningEngines": [{"name": "engines/e1"}], "nextPageToken": "t"},
        )

    monkeypatch.setattr(gcp_module, "MAX_PAGINATION_PAGES", 3)
    collector = gcp_module.GcpVertexCollector(
        gcp_module.GcpVertexSettings(
            project="example-project",
            location="europe-west4",
            access_token=ACCESS_TOKEN_FIXTURE,
            base_url="https://aiplatform.example.com",
        ),
        http_settings=HttpSettings(timeout_seconds=5.0, max_attempts=2),
        transport=httpx.MockTransport(handler),
        sleep=lambda seconds: None,
    )
    result = collector.collect()
    assert not result.complete
    assert result.reason is not None and "pagination exceeded 3 pages" in result.reason


def test_2a11_missing_database_directory_is_one_readable_error_line() -> None:
    result = runner.invoke(
        app,
        ["purge", "--dry-run", "--db", "/no-such-dir-2a11/agentspm.sqlite"],
    )
    assert result.exit_code == 2
    output = result.output.strip()
    assert "Traceback" not in output
    assert output.startswith("error: database directory /no-such-dir-2a11 does not exist")
    assert len(output.splitlines()) == 1
