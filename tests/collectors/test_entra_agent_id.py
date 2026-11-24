"""Entra Agent ID discovery collector: minimization, read-only, pagination.

Mirrors the ``entra`` suite discipline: the fake Graph serves MORE fields
than the collector selects (canary attributes, the resource is an open
type) to prove nothing outside the whitelist is persisted even against a
server that ignores ``$select``. All identifiers are synthetic (NFR-D1).
"""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest

from agentspm.canonical import canonical_json
from agentspm.collectors.base import HttpSettings
from agentspm.collectors.entra import EntraSettings
from agentspm.collectors.entra_agent_id import (
    AGENT_IDENTITY_SELECT,
    PERSISTED_DOC_KEYS,
    X_DISCOVERY_KEYS,
    EntraAgentIdCollector,
)
from agentspm.graph.merge import CollectorBatch, merge_batch
from agentspm.graph.store import GraphStore
from agentspm.models import AssetDocument
from agentspm.validate import DocumentValidator

from .conftest import (
    SYNTHETIC_CLIENT_ID,
    SYNTHETIC_TENANT_ID,
    RecordingTransport,
    fixed_now,
)

GRAPH = "https://graph.example.com"
LOGIN = "https://login.example.com"
CAST_PATH = "/v1.0/servicePrincipals/microsoft.graph.agentIdentity"

CANARY = "CANARY-NEVER-PERSIST"


def _settings(**overrides: Any) -> EntraSettings:
    values: dict[str, Any] = {
        "tenant_id": SYNTHETIC_TENANT_ID,
        "client_id": SYNTHETIC_CLIENT_ID,
        "org": "contoso",
        "graph_base_url": GRAPH,
        "authority": LOGIN,
        "client_secret": "s3c",  # short synthetic value
    }
    values.update(overrides)
    return EntraSettings(**values)


class FakeAgentIdGraph:
    """Synthetic Graph counterpart serving the agentIdentity cast only."""

    def __init__(self) -> None:
        self.token_forms: list[dict[str, list[str]]] = []
        self.fail_listing = False
        self.page1 = [
            {
                "id": "obj-aid-0001",
                "appId": "app0001",
                "displayName": "Invoice summarizer",
                "createdDateTime": "2026-09-01T12:00:00Z",
                "createdByAppId": "platform-copilot-studio",
                "agentIdentityBlueprintId": "bp-0001",
                "accountEnabled": True,
                "servicePrincipalType": "ServiceIdentity",
                "tags": ["agentspm:agent"],
                # Open-type extras the collector must never persist:
                "alternativeNames": [CANARY],
                "notes": CANARY,
            }
        ]
        self.page2 = [
            {
                "id": "obj-aid-0002",
                "appId": "app0002",
                "displayName": "HR onboarding helper",
                "createdDateTime": "2026-10-05T09:30:00Z",
                "createdByAppId": "platform-copilot-studio",
                "agentIdentityBlueprintId": "bp-0001",
                "accountEnabled": False,
                "servicePrincipalType": "ServiceIdentity",
                "tags": [],
                "managerApplications": [CANARY],
            }
        ]

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        if request.method == "POST" and url.host == "login.example.com":
            self.token_forms.append(parse_qs(request.read().decode()))
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3599})
        assert url.host == "graph.example.com", f"unexpected host {url.host}"
        if url.path == CAST_PATH:
            if self.fail_listing:
                return httpx.Response(500, json={"error": "boom"})
            if url.params.get("page") == "2":
                return httpx.Response(200, json={"value": self.page2})
            return httpx.Response(
                200,
                json={
                    "value": self.page1,
                    "@odata.nextLink": f"{GRAPH}{CAST_PATH}?page=2",
                },
            )
        return httpx.Response(404, json={"error": f"no route for {url.path}"})


@pytest.fixture()
def fake_graph() -> FakeAgentIdGraph:
    return FakeAgentIdGraph()


def _collector(
    fake: FakeAgentIdGraph, settings: EntraSettings | None = None
) -> tuple[EntraAgentIdCollector, RecordingTransport]:
    transport = RecordingTransport(fake.handler)
    collector = EntraAgentIdCollector(
        settings if settings is not None else _settings(),
        http_settings=HttpSettings(timeout_seconds=5.0, max_attempts=3),
        transport=transport,
        validator=DocumentValidator(),
        sleep=lambda seconds: None,
        rng=lambda: 0.5,
        now=fixed_now,
    )
    return collector, transport


def _dump(document: AssetDocument) -> dict[str, Any]:
    return document.model_dump(mode="json", exclude_unset=True, by_alias=True)


def test_pagination_collects_both_pages(fake_graph: FakeAgentIdGraph) -> None:
    collector, _ = _collector(fake_graph)
    result = collector.collect()
    assert result.complete and not result.unchanged
    ids = {document.id for document in result.documents}
    assert ids == {
        "agentspm:agent:contoso:aid-obj-aid-0001",
        "agentspm:agent:contoso:aid-obj-aid-0002",  # from page 2
    }


def test_select_projection_is_the_whitelist(fake_graph: FakeAgentIdGraph) -> None:
    collector, transport = _collector(fake_graph)
    collector.collect()
    first_listing = next(
        request for request in transport.requests if request.url.path == CAST_PATH
    )
    assert first_listing.url.params["$select"] == ",".join(AGENT_IDENTITY_SELECT)
    # Documented default AND maximum page size is 100 (SPIKE-0001 B-3).
    assert int(first_listing.url.params["$top"]) <= 100


def test_persisted_attributes_are_subset_of_whitelist(
    fake_graph: FakeAgentIdGraph,
) -> None:
    collector, _ = _collector(fake_graph)
    result = collector.collect()
    assert result.documents
    for document in result.documents:
        doc = _dump(document)
        allowed = PERSISTED_DOC_KEYS[doc["kind"]]
        assert set(doc) <= allowed, f"{doc['id']}: {set(doc) - allowed}"
        assert set(doc["x-discovery"]) <= X_DISCOVERY_KEYS
        # Open-type canary values must never be persisted.
        assert CANARY not in canonical_json(doc)


def test_discovery_block_and_owner_absence(fake_graph: FakeAgentIdGraph) -> None:
    collector, _ = _collector(fake_graph)
    result = collector.collect()
    by_id = {document.id: _dump(document) for document in result.documents}
    doc = by_id["agentspm:agent:contoso:aid-obj-aid-0001"]
    discovery = doc["x-discovery"]
    assert discovery["membership"] == "discovered"
    assert discovery["app_id"] == "app0001"  # join key toward declared nodes
    assert discovery["agent_tagged"] is True
    assert discovery["created_by_app_id"] == "platform-copilot-studio"
    assert discovery["blueprint_app_id"] == "bp-0001"
    # SPIKE-0001 D-1 pending: owner is ABSENT (unknown), never "" (known-absent).
    assert "owner" not in doc
    assert doc["source"]["trust_class"] == "declared"  # ADR-0006: merge class only
    disabled = by_id["agentspm:agent:contoso:aid-obj-aid-0002"]
    assert disabled["x-discovery"]["account_enabled"] is False
    assert disabled["x-discovery"]["agent_tagged"] is False


def test_only_get_requests_reach_graph(fake_graph: FakeAgentIdGraph) -> None:
    collector, transport = _collector(fake_graph)
    collector.collect()
    graph_requests = [
        request
        for request in transport.requests
        if request.url.host == "graph.example.com"
    ]
    assert graph_requests
    assert all(request.method == "GET" for request in graph_requests)
    # The ONLY non-GET request is the OAuth token POST to the authority.
    non_get = [request for request in transport.requests if request.method != "GET"]
    assert [request.url.host for request in non_get] == ["login.example.com"]


def test_raw_ref_is_graph_resource_path_and_merge_succeeds(
    fake_graph: FakeAgentIdGraph, store: GraphStore
) -> None:
    collector, _ = _collector(fake_graph)
    result = collector.collect()
    merge = merge_batch(
        store,
        CollectorBatch(collector=collector.name, documents=result.documents),
    )
    assert merge.replaced and not merge.partial
    for asset_id in merge.merged_asset_ids:
        for contribution in store.contributions_for(asset_id):
            assert contribution.raw_ref.startswith("/v1.0/servicePrincipals/")
            assert CANARY not in contribution.doc  # payload is never persisted


def test_discovered_urn_never_collides_with_declared(
    fake_graph: FakeAgentIdGraph,
) -> None:
    # ADR-0006 §4: same underlying appId, structurally different URN —
    # URN-exact merge can never silently fold discovered into declared.
    collector, _ = _collector(fake_graph)
    result = collector.collect()
    declared_style = {"agentspm:agent:contoso:app0001", "agentspm:agent:contoso:app0002"}
    assert declared_style.isdisjoint({document.id for document in result.documents})


def test_listing_failure_degrades_to_partial(fake_graph: FakeAgentIdGraph) -> None:
    fake_graph.fail_listing = True
    collector, _ = _collector(fake_graph)
    result = collector.collect()
    assert not result.complete
    assert result.documents == ()
    assert result.reason is not None


def test_zero_agents_warns_but_completes(fake_graph: FakeAgentIdGraph) -> None:
    fake_graph.page1 = []
    fake_graph.page2 = []
    collector, _ = _collector(fake_graph)
    result = collector.collect()
    assert result.complete
    assert any("zero agentIdentity" in warning for warning in result.warnings)
