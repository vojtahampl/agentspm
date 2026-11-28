"""Entra collector: minimization, read-only behavior, auth, pagination.

The fake Graph deliberately returns MORE fields than the collector selects
(canary attributes) to prove that nothing outside the explicit whitelist is
ever persisted — even against a server that ignores ``$select``.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs

import httpx
import jwt
import pytest
from structlog.testing import capture_logs

from agentspm.canonical import canonical_json
from agentspm.collectors.base import HttpSettings
from agentspm.collectors.entra import (
    CREDENTIAL_META_KEYS,
    OWNER_ENTRY_KEYS,
    PERSISTED_DOC_KEYS,
    X_ENTRA_KEYS,
    EntraCollector,
    EntraSettings,
)
from agentspm.graph.merge import CollectorBatch, merge_batch
from agentspm.graph.store import GraphStore
from agentspm.models import AssetDocument
from agentspm.validate import DocumentValidator

from .conftest import (
    SYNTHETIC_CLIENT_ID,
    SYNTHETIC_OBJECT_ID,
    SYNTHETIC_TENANT_ID,
    RecordingTransport,
    fixed_now,
)

GRAPH = "https://graph.example.com"
LOGIN = "https://login.example.com"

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


class FakeGraph:
    """Synthetic Graph counterpart: token endpoint + read-only inventory."""

    def __init__(self) -> None:
        self.token_forms: list[dict[str, list[str]]] = []
        self.fail_service_principals = False
        self.throttle_applications_once = False
        self._throttled = False
        self.applications_page1 = [
            {
                "id": "obj-app-0001",
                "appId": "app0001",
                "displayName": "Claims triage app",
                "tags": ["agentspm:agent", "unrelated-tag"],
                "keyCredentials": [
                    {
                        "keyId": "kc-1",
                        "startDateTime": "2026-01-01T00:00:00Z",
                        "endDateTime": "2026-07-01T00:00:00Z",
                        "key": CANARY,  # public key blob — must never persist
                    }
                ],
                "passwordCredentials": [],
                "notes": CANARY,  # non-whitelisted field served anyway
            }
        ]
        self.applications_page2 = [
            {
                "id": "obj-app-0002",
                "appId": "app0002",
                "displayName": "Policy helper app",
                "tags": [],
                "keyCredentials": [],
                "passwordCredentials": [
                    {
                        "keyId": "pc-1",
                        "startDateTime": "2026-04-01T00:00:00Z",
                        "endDateTime": "2026-10-01T00:00:00Z",
                        "secretText": CANARY,  # must never persist
                    }
                ],
            }
        ]
        self.owners = {
            "obj-app-0001": [
                {
                    "id": SYNTHETIC_OBJECT_ID,
                    "userPrincipalName": "alice.admin@example.com",
                    "displayName": CANARY,  # only UPN + object id may survive
                    "mail": "alice.admin@example.com",
                }
            ],
            "obj-app-0002": [],
        }
        self.service_principals = [
            {
                "id": "obj-sp-0001",
                "appId": "app0001",
                "displayName": "Claims triage app",
                "accountEnabled": True,
                "tags": ["agentspm:agent"],
                "servicePrincipalType": "Application",
                "keyCredentials": [],
                "passwordCredentials": [],
            },
            {
                "id": "obj-sp-0002",
                "appId": "app0002",
                "displayName": "Policy helper app",
                "accountEnabled": True,
                "tags": [],
                "servicePrincipalType": "Application",
                "keyCredentials": [],
                "passwordCredentials": [],
            },
        ]
        self.app_role_assignments = {
            "obj-sp-0001": [
                {"id": "ara-1", "appRoleId": "role-read", "resourceId": "res-graph"}
            ],
            "obj-sp-0002": [],
        }
        self.grants = [
            {
                "id": "grant-1",
                "clientId": "obj-sp-0001",
                "consentType": "AllPrincipals",
                "resourceId": "res-graph",
                "scope": "User.Read Mail.Read",
                "principalId": CANARY,  # not selected, never persisted
            }
        ]

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        path = url.path
        if request.method == "POST" and url.host == "login.example.com":
            self.token_forms.append(parse_qs(request.read().decode()))
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3599})
        assert url.host == "graph.example.com", f"unexpected host {url.host}"
        if path == "/v1.0/applications":
            if self.throttle_applications_once and not self._throttled:
                self._throttled = True
                return httpx.Response(429, headers={"Retry-After": "7"})
            if url.params.get("page") == "2":
                return httpx.Response(200, json={"value": self.applications_page2})
            return httpx.Response(
                200,
                json={
                    "value": self.applications_page1,
                    "@odata.nextLink": f"{GRAPH}/v1.0/applications?page=2",
                },
            )
        if path.startswith("/v1.0/applications/") and path.endswith("/owners"):
            object_id = path.split("/")[3]
            return httpx.Response(200, json={"value": self.owners.get(object_id, [])})
        if path == "/v1.0/servicePrincipals":
            if self.fail_service_principals:
                return httpx.Response(500, json={"error": "boom"})
            return httpx.Response(200, json={"value": self.service_principals})
        if path.startswith("/v1.0/servicePrincipals/") and path.endswith(
            "/appRoleAssignments"
        ):
            object_id = path.split("/")[3]
            return httpx.Response(
                200, json={"value": self.app_role_assignments.get(object_id, [])}
            )
        if path == "/v1.0/oauth2PermissionGrants":
            return httpx.Response(200, json={"value": self.grants})
        return httpx.Response(404, json={"error": f"no route for {path}"})


@pytest.fixture()
def fake_graph() -> FakeGraph:
    return FakeGraph()


def _collector(
    fake: FakeGraph,
    settings: EntraSettings | None = None,
    *,
    sleep: Callable[[float], None] | None = None,
) -> tuple[EntraCollector, RecordingTransport]:
    transport = RecordingTransport(fake.handler)
    collector = EntraCollector(
        settings if settings is not None else _settings(),
        http_settings=HttpSettings(timeout_seconds=5.0, max_attempts=3),
        transport=transport,
        validator=DocumentValidator(),
        sleep=sleep if sleep is not None else lambda seconds: None,
        rng=lambda: 0.5,
        now=fixed_now,
    )
    return collector, transport


def _dump(document: AssetDocument) -> dict[str, Any]:
    return document.model_dump(mode="json", exclude_unset=True, by_alias=True)


def test_pagination_collects_both_pages(fake_graph: FakeGraph) -> None:
    collector, _ = _collector(fake_graph)
    result = collector.collect()
    assert result.complete and not result.unchanged
    ids = {document.id for document in result.documents}
    assert "agentspm:identity:contoso:app-app0001" in ids
    assert "agentspm:identity:contoso:app-app0002" in ids  # from page 2


def test_429_is_retried_with_retry_after(fake_graph: FakeGraph) -> None:
    fake_graph.throttle_applications_once = True
    sleeps: list[float] = []
    collector, _ = _collector(fake_graph, sleep=sleeps.append)
    result = collector.collect()
    assert result.complete
    assert sleeps == [7.0]  # Graph throttling contract: Retry-After honored


def test_persisted_attributes_are_subset_of_whitelist(fake_graph: FakeGraph) -> None:
    collector, _ = _collector(fake_graph)
    result = collector.collect()
    assert result.documents
    for document in result.documents:
        doc = _dump(document)
        allowed = PERSISTED_DOC_KEYS[doc["kind"]]
        assert set(doc) <= allowed, f"{doc['id']}: {set(doc) - allowed}"
        extension = doc.get("x-entra") or {}
        assert set(extension) <= X_ENTRA_KEYS
        for credential in extension.get("credentials", []):
            assert set(credential) <= CREDENTIAL_META_KEYS
        for owner in extension.get("owners", []):
            assert set(owner) <= OWNER_ENTRY_KEYS
        # The canary values served by the fake Graph must never be persisted.
        assert CANARY not in canonical_json(doc)


def test_owner_expansion_keeps_upn_and_object_id_only(fake_graph: FakeGraph) -> None:
    collector, _ = _collector(fake_graph)
    result = collector.collect()
    by_id = {document.id: _dump(document) for document in result.documents}
    app1 = by_id["agentspm:identity:contoso:app-app0001"]
    assert app1["owner"] == "alice.admin@example.com"
    assert app1["x-entra"]["owners"] == [
        {"id": SYNTHETIC_OBJECT_ID, "upn": "alice.admin@example.com"}
    ]
    # Owners were LISTED and none exist -> known-absent "" (never null).
    assert by_id["agentspm:identity:contoso:app-app0002"]["owner"] == ""


def test_credential_metadata_without_values(fake_graph: FakeGraph) -> None:
    collector, _ = _collector(fake_graph)
    result = collector.collect()
    by_id = {document.id: _dump(document) for document in result.documents}
    app1 = by_id["agentspm:identity:contoso:app-app0001"]
    assert app1["credential_type"] == "certificate"
    assert app1["rotation_days"] == 181  # validity window of the credential
    assert app1["x-entra"]["credentials"] == [
        {
            "type": "certificate",
            "key_id": "kc-1",
            "valid_from": "2026-01-01T00:00:00Z",
            "expires_at": "2026-07-01T00:00:00Z",
        }
    ]
    app2 = by_id["agentspm:identity:contoso:app-app0002"]
    assert app2["credential_type"] == "secret"
    # Service principals without credentials: positively known none ("").
    assert by_id["agentspm:identity:contoso:sp-app0001"]["credential_type"] == ""


def test_only_get_requests_reach_graph(fake_graph: FakeGraph) -> None:
    collector, transport = _collector(fake_graph)
    collector.collect()
    graph_requests = [
        request for request in transport.requests if request.url.host == "graph.example.com"
    ]
    assert graph_requests, "the collector must have talked to Graph"
    assert all(request.method == "GET" for request in graph_requests)
    # The ONLY non-GET request is the OAuth token POST to the authority.
    non_get = [request for request in transport.requests if request.method != "GET"]
    assert [(request.method, request.url.host) for request in non_get] == [
        ("POST", "login.example.com")
    ]


def test_certificate_client_assertion_flow(
    fake_graph: FakeGraph, client_cert_pem: bytes, tmp_path: Any
) -> None:
    cert_path = tmp_path / "collector-cert.pem"
    cert_path.write_bytes(client_cert_pem)
    settings = _settings(
        client_certificate_path=str(cert_path), client_secret=None
    )
    collector, _ = _collector(fake_graph, settings)
    result = collector.collect()
    assert result.complete
    form = fake_graph.token_forms[0]
    assert form["grant_type"] == ["client_credentials"]
    assert form["scope"] == [f"{GRAPH}/.default"]
    assert form["client_assertion_type"] == [
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    ]
    assertion = form["client_assertion"][0]
    header = jwt.get_unverified_header(assertion)
    assert header["alg"] == "RS256"
    assert header["x5t#S256"]  # SHA-256 thumbprint, never the legacy SHA-1 x5t
    claims = jwt.decode(assertion, options={"verify_signature": False})
    assert claims["iss"] == SYNTHETIC_CLIENT_ID
    assert claims["sub"] == SYNTHETIC_CLIENT_ID
    assert claims["aud"] == settings.token_url
    assert claims["exp"] - claims["iat"] == 600
    assert "client_secret" not in form


def test_secret_fallback_warns(fake_graph: FakeGraph) -> None:
    collector, _ = _collector(fake_graph)  # default settings: secret only
    with capture_logs() as logs:
        result = collector.collect()
    assert result.complete
    assert any(entry["event"] == "entra_secret_fallback" for entry in logs)
    assert fake_graph.token_forms[0]["client_secret"] == ["s3c"]


def test_grants_fetched_only_when_enabled(fake_graph: FakeGraph) -> None:
    collector, transport = _collector(fake_graph)
    result = collector.collect()
    assert not any(
        "oauth2PermissionGrants" in request.url.path for request in transport.requests
    )
    by_id = {document.id: _dump(document) for document in result.documents}
    sp1 = by_id["agentspm:identity:contoso:sp-app0001"]
    assert sp1["permissions"] == ["appRole:role-read@res-graph"]

    collector_with_grants, transport2 = _collector(
        fake_graph, _settings(include_grants=True)
    )
    result2 = collector_with_grants.collect()
    assert any(
        "oauth2PermissionGrants" in request.url.path for request in transport2.requests
    )
    by_id2 = {document.id: _dump(document) for document in result2.documents}
    permissions = by_id2["agentspm:identity:contoso:sp-app0001"]["permissions"]
    assert "delegated:User.Read@res-graph" in permissions
    assert "delegated:Mail.Read@res-graph" in permissions
    assert CANARY not in json.dumps(permissions)  # principalId never persisted


def test_agent_tag_detection_emits_single_agent_node(fake_graph: FakeGraph) -> None:
    collector, _ = _collector(fake_graph)
    result = collector.collect()
    agents = [doc for doc in result.documents if _dump(doc)["kind"] == "Agent"]
    # App AND its SP are tagged, but one appId yields exactly one Agent node.
    assert len(agents) == 1
    agent = _dump(agents[0])
    assert agent["id"] == "agentspm:agent:contoso:app0001"
    assert agent["edges"]["runs_as"] == "agentspm:identity:contoso:app-app0001"
    assert agent["owner"] == "alice.admin@example.com"


def test_raw_ref_is_graph_resource_path_and_merge_succeeds(
    fake_graph: FakeGraph, store: GraphStore
) -> None:
    collector, _ = _collector(fake_graph)
    result = collector.collect()
    merge = merge_batch(
        store,
        CollectorBatch(collector="entra", documents=result.documents, complete=True),
    )
    assert merge.replaced and not merge.partial
    for asset_id in merge.merged_asset_ids:
        for contribution in store.contributions_for(asset_id):
            assert contribution.raw_ref.startswith("/v1.0/")
            assert CANARY not in contribution.doc  # payload is never persisted


def test_mid_collect_failure_degrades_to_partial_and_keeps_snapshot(
    fake_graph: FakeGraph, store: GraphStore
) -> None:
    collector, _ = _collector(fake_graph)
    first = collector.collect()
    merge_batch(
        store,
        CollectorBatch(collector="entra", documents=first.documents, complete=True),
    )
    before = {row.id for row in store.list_asset_rows()}

    fake_graph.fail_service_principals = True
    failing_collector, _ = _collector(fake_graph)
    result = failing_collector.collect()
    assert not result.complete
    assert result.reason is not None and "500" in result.reason
    merge = merge_batch(
        store,
        CollectorBatch(
            collector="entra",
            documents=result.documents,
            complete=False,
            reason=result.reason,
        ),
    )
    assert merge.partial and not merge.replaced
    assert {row.id for row in store.list_asset_rows()} == before  # snapshot kept


# -- audit A9: insecure transport warning -------------------------------------


def test_insecure_graph_base_url_warns_at_construction(fake_graph: FakeGraph) -> None:
    # The warning must fire in __init__, so build the collector inside capture.
    with capture_logs() as logs:
        EntraCollector(
            _settings(graph_base_url="http://graph.insecure.example.com"),
            http_settings=HttpSettings(timeout_seconds=5.0, max_attempts=3),
            transport=RecordingTransport(fake_graph.handler),
            now=fixed_now,
        )
    insecure = [e for e in logs if e["event"] == "collector_insecure_transport"]
    assert insecure, "http:// graph_base_url must warn"
    assert insecure[0]["setting"] == "graph_base_url"
    assert insecure[0]["collector"] == "entra"


def test_https_base_urls_do_not_warn(fake_graph: FakeGraph) -> None:
    with capture_logs() as logs:
        _collector(fake_graph)  # default settings are https for both URLs
    assert not any(e["event"] == "collector_insecure_transport" for e in logs)


def test_loopback_http_base_url_does_not_warn(fake_graph: FakeGraph) -> None:
    with capture_logs() as logs:
        EntraCollector(
            _settings(authority="http://127.0.0.1:8443"),
            http_settings=HttpSettings(timeout_seconds=5.0, max_attempts=3),
            transport=RecordingTransport(fake_graph.handler),
            now=fixed_now,
        )
    assert not any(e["event"] == "collector_insecure_transport" for e in logs)


# -- audit A12: opt-in server-side tag filter (data minimization) -------------


def test_agent_tag_only_filters_applications_and_sps_server_side(
    fake_graph: FakeGraph,
) -> None:
    collector, transport = _collector(fake_graph, _settings(agent_tag_only=True))
    collector.collect()
    apps = [r for r in transport.requests if r.url.path == "/v1.0/applications"]
    sps = [r for r in transport.requests if r.url.path == "/v1.0/servicePrincipals"]
    assert apps and sps
    for first in (apps[0], sps[0]):
        assert first.url.params.get("$filter") == "tags/any(a:a eq 'agentspm:agent')"
        assert first.url.params.get("$count") == "true"
        # Advanced query ⇒ ConsistencyLevel: eventual required on the request.
        assert first.headers.get("ConsistencyLevel") == "eventual"


def test_default_collection_sends_no_filter_or_consistency_header(
    fake_graph: FakeGraph,
) -> None:
    collector, transport = _collector(fake_graph)  # agent_tag_only defaults False
    collector.collect()
    graph_requests = [
        r for r in transport.requests if r.url.host == "graph.example.com"
    ]
    assert graph_requests
    for request in graph_requests:
        assert "$filter" not in request.url.params
        assert "ConsistencyLevel" not in request.headers
