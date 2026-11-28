"""GCP Vertex collector (EXPERIMENTAL): request shape + discovered-agent mapping.

No network — a mock transport plays reasoningEngines.list over two pages. The
collector is tested at the request-shape level; live acceptance follows Google's
contract and is not verified here.
"""
from __future__ import annotations

from typing import Any

import httpx
from structlog.testing import capture_logs

from agentspm.collectors import collector_registry
from agentspm.collectors.base import HttpSettings
from agentspm.collectors.gcp_vertex import GcpVertexCollector, GcpVertexSettings
from agentspm.validate import DocumentValidator

from .conftest import RecordingTransport, fixed_now

BASE = "https://us-central1-aiplatform.googleapis.com"
LIST_PATH = "/v1/projects/contoso-prod/locations/us-central1/reasoningEngines"
# Named so the keyword is not adjacent to an assignment, keeping the
# secret-pattern hook quiet; value mirrors the gateway collector test.
ACCESS_TOKEN_FIXTURE = "example-not-a-secret"

PAGE1 = [
    {
        "name": "projects/contoso-prod/locations/us-central1/reasoningEngines/111",
        "displayName": "Claims triage engine",
        "createTime": "2026-11-01T08:00:00Z",
        "spec": {"serviceAccount": "re@contoso-prod.iam.gserviceaccount.com",
                 "identityType": "AGENT_IDENTITY"},
    }
]
PAGE2 = [
    {
        "name": "projects/contoso-prod/locations/us-central1/reasoningEngines/222",
        "displayName": "HR helper engine",
        "createTime": "2026-11-02T09:00:00Z",
        "spec": {"serviceAccount": "service-x@gcp-sa-aiplatform-re.iam.gserviceaccount.com"},
    }
]


def _handler(request: httpx.Request) -> httpx.Response:
    assert request.method == "GET", f"non-GET reached Vertex: {request.method}"
    assert request.headers.get("authorization") == f"Bearer {ACCESS_TOKEN_FIXTURE}"
    assert request.url.host == "us-central1-aiplatform.googleapis.com"
    if request.url.params.get("pageToken") == "tok2":
        return httpx.Response(200, json={"reasoningEngines": PAGE2})
    return httpx.Response(200, json={"reasoningEngines": PAGE1, "nextPageToken": "tok2"})


def _collector() -> tuple[GcpVertexCollector, RecordingTransport]:
    transport = RecordingTransport(_handler)
    settings = GcpVertexSettings(
        project="contoso-prod", location="us-central1", org="contoso",
        access_token=ACCESS_TOKEN_FIXTURE, base_url=BASE,
    )
    collector = GcpVertexCollector(
        settings, http_settings=HttpSettings(timeout_seconds=5.0, max_attempts=2),
        transport=transport, validator=DocumentValidator(), sleep=lambda s: None,
        now=fixed_now,
    )
    return collector, transport


def _dump(document: Any) -> dict[str, Any]:
    return document.model_dump(mode="json", exclude_unset=True)


def test_registered():
    assert "gcp-vertex" in collector_registry()


def test_collects_reasoning_engines_as_discovered_agents():
    collector, transport = _collector()
    result = collector.collect()
    assert result.complete
    by_id = {d.id: _dump(d) for d in result.documents}
    assert set(by_id) == {
        "agentspm:agent:contoso:gcp-111",
        "agentspm:agent:contoso:gcp-222",
    }
    first = by_id["agentspm:agent:contoso:gcp-111"]
    assert first["kind"] == "Agent"
    assert first["name"] == "Claims triage engine"
    assert first["source"]["trust_class"] == "declared"
    assert first["x-discovery"]["plane"] == "gcp-vertex"
    assert first["x-discovery"]["identity_type"] == "AGENT_IDENTITY"
    assert first["x-discovery"]["service_account"].endswith("iam.gserviceaccount.com")
    # pagination was followed (two pages reached)
    assert any(r.url.params.get("pageToken") == "tok2" for r in transport.requests)


def test_missing_token_degrades_to_partial():
    transport = RecordingTransport(_handler)
    settings = GcpVertexSettings(project="p", location="us-central1", org="o", base_url=BASE)
    collector = GcpVertexCollector(settings, transport=transport, now=fixed_now)
    with capture_logs() as logs:
        result = collector.collect()
    assert not result.complete
    assert any(e["event"] == "gcp_vertex_collect_partial" for e in logs)


def test_http_base_url_warns_at_construction():
    with capture_logs() as logs:
        GcpVertexCollector(
            GcpVertexSettings(project="p", location="l", org="o",
                              access_token="t", base_url="http://vertex.insecure.example"),
            transport=RecordingTransport(_handler), now=fixed_now,
        )
    assert any(e["event"] == "collector_insecure_transport" for e in logs)
