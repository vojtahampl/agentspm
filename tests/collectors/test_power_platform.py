"""Power Platform discovery collector: consent modes, minimization, read-only.

Mirrors the ``entra-agent-id`` suite discipline: the fake Dataverse serves
MORE fields than the collector selects — including the formatted-value
annotation that would carry a display name — to prove nothing outside the
whitelist is persisted even against a server that ignores ``$select``.
All identifiers are synthetic non-GUID strings (NFR-D1).
"""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest

from agentspm.canonical import canonical_json
from agentspm.collectors.base import CollectorConfigError, HttpSettings
from agentspm.collectors.power_platform import (
    BOT_SELECT,
    ENVIRONMENT_SELECT,
    PERSISTED_DOC_KEYS,
    X_DISCOVERY_KEYS,
    EnvironmentRef,
    PowerPlatformCollector,
    PowerPlatformSettings,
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

PP_API = "https://api.pp.example.com"
LOGIN = "https://login.example.com"
ENV1 = "https://env1.example.com"
ENV2 = "https://env2.example.com"
BOTS_PATH = "/api/data/v9.2/bots"

CANARY = "CANARY-NEVER-PERSIST"

#: The annotation Dataverse adds ONLY under Prefer: odata.include-annotations
#: — the collector never asks for it; persisting it would leak a name.
#: Concatenated so the identifier scan's e-mail heuristic does not read
#: ``@OData...`` as a mail domain (same pattern as the language-lint suite).
ANNOTATION_KEY = "_createdby_value@" + "OData.Community.Display.V1.FormattedValue"


def _settings(**overrides: Any) -> PowerPlatformSettings:
    values: dict[str, Any] = {
        "tenant_id": SYNTHETIC_TENANT_ID,
        "client_id": SYNTHETIC_CLIENT_ID,
        "org": "contoso",
        "api_base_url": PP_API,
        "authority": LOGIN,
        "client_secret": "s3c",  # short synthetic value
        "environments": (
            EnvironmentRef(environment_id="env-0001", url=ENV1),
            EnvironmentRef(environment_id="env-0002", url=ENV2),
        ),
    }
    values.update(overrides)
    return PowerPlatformSettings(**values)


class FakePowerPlatform:
    """Synthetic counterpart: token endpoint, environment list, Dataverse."""

    def __init__(self) -> None:
        self.token_forms: list[dict[str, list[str]]] = []
        self.fail_env2 = False
        self.env1_page1 = [
            {
                "botid": "bot-0001",
                "name": "Invoice summarizer",
                "createdon": "2026-09-01T12:00:00Z",
                "modifiedon": "2026-09-02T08:00:00Z",
                "publishedon": "2026-09-03T10:00:00Z",
                "ismanaged": False,
                "authenticationmode": 2,
                "_createdby_value": "user-0001",
                # Served but never selected/persisted:
                ANNOTATION_KEY: CANARY,
                "configuration": CANARY,
            }
        ]
        self.env1_page2 = [
            {
                "botid": "bot-0002",
                "name": "HR onboarding helper",
                "createdon": "2026-10-05T09:30:00Z",
                "modifiedon": "2026-10-05T09:30:00Z",
                "publishedon": None,
                "ismanaged": True,
                "authenticationmode": 1,
                "_createdby_value": "user-0002",
                "synchronizationstatus": CANARY,
            }
        ]
        self.env2_bots = [
            {
                "botid": "bot-0003",
                "name": "Field service dispatcher",
                "createdon": "2026-11-01T07:00:00Z",
                "modifiedon": "2026-11-01T07:00:00Z",
                "publishedon": None,
                "ismanaged": False,
                "authenticationmode": 1,
                "_createdby_value": "user-0001",
            }
        ]
        # Enumeration-mode listing: page 1 -> lowercase nextlink -> page 2.
        self.environments_page1 = [
            {
                "id": "env-0001",
                "displayName": "Prod",
                "state": "Ready",
                "type": "Production",
                "url": ENV1,
            },
            {
                # No Dataverse instance -> silently skipped.
                "id": "env-nodataverse",
                "displayName": "Teams-only",
                "state": "Ready",
                "type": "Teams",
            },
        ]
        self.environments_page2 = [
            {
                "id": "env-0002",
                "displayName": "Dev",
                "state": "Ready",
                "type": "Sandbox",
                "url": ENV2,
            },
            {
                "id": "env-suspended",
                "displayName": "Old",
                "state": "Suspended",
                "type": "Sandbox",
                "url": "https://env3.example.com",
            },
        ]

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        if request.method == "POST" and url.host == "login.example.com":
            self.token_forms.append(parse_qs(request.read().decode()))
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3599})
        if url.host == "api.pp.example.com":
            assert url.path == "/environmentmanagement/environments"
            if url.params.get("page") == "2":
                return httpx.Response(200, json={"value": self.environments_page2})
            return httpx.Response(
                200,
                json={
                    "value": self.environments_page1,
                    # The environment list documents the LOWERCASE spelling.
                    "@odata.nextlink": (
                        f"{PP_API}/environmentmanagement/environments?page=2"
                    ),
                },
            )
        if url.host == "env1.example.com":
            assert url.path == BOTS_PATH
            if url.params.get("page") == "2":
                return httpx.Response(200, json={"value": self.env1_page2})
            return httpx.Response(
                200,
                json={
                    "value": self.env1_page1,
                    "@odata.nextLink": f"{ENV1}{BOTS_PATH}?page=2",
                },
            )
        if url.host == "env2.example.com":
            if self.fail_env2:
                return httpx.Response(403, json={"error": "no application user"})
            assert url.path == BOTS_PATH
            return httpx.Response(200, json={"value": self.env2_bots})
        return httpx.Response(404, json={"error": f"no route for {url.host}{url.path}"})


@pytest.fixture()
def fake_pp() -> FakePowerPlatform:
    return FakePowerPlatform()


def _collector(
    fake: FakePowerPlatform, settings: PowerPlatformSettings | None = None
) -> tuple[PowerPlatformCollector, RecordingTransport]:
    transport = RecordingTransport(fake.handler)
    collector = PowerPlatformCollector(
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


def test_explicit_mode_collects_all_environments_and_pages(
    fake_pp: FakePowerPlatform,
) -> None:
    collector, _ = _collector(fake_pp)
    result = collector.collect()
    assert result.complete and not result.unchanged
    ids = {document.id for document in result.documents}
    assert ids == {
        "agentspm:agent:contoso:pp-env-0001-bot-0001",
        "agentspm:agent:contoso:pp-env-0001-bot-0002",  # from page 2
        "agentspm:agent:contoso:pp-env-0002-bot-0003",
    }


def test_explicit_mode_never_touches_the_admin_surface(
    fake_pp: FakePowerPlatform,
) -> None:
    collector, transport = _collector(fake_pp)
    result = collector.collect()
    assert result.complete
    hosts = {request.url.host for request in transport.requests}
    assert "api.pp.example.com" not in hosts
    assert not any("admin management" in warning for warning in result.warnings)


def test_select_projection_is_the_whitelist_and_no_annotations(
    fake_pp: FakePowerPlatform,
) -> None:
    collector, transport = _collector(fake_pp)
    collector.collect()
    bot_requests = [
        request for request in transport.requests if request.url.path == BOTS_PATH
    ]
    assert bot_requests
    first = bot_requests[0]
    assert first.url.params["$select"] == ",".join(BOT_SELECT)
    # Dataverse $top caps the TOTAL result set — it must never be sent.
    assert "$top" not in first.url.params
    for request in bot_requests:
        # Formatted-value annotations arrive only on request — never ask.
        assert "prefer" not in {name.lower() for name in request.headers}


def test_persisted_attributes_are_subset_of_whitelist(
    fake_pp: FakePowerPlatform,
) -> None:
    collector, _ = _collector(fake_pp)
    result = collector.collect()
    assert result.documents
    for document in result.documents:
        doc = _dump(document)
        allowed = PERSISTED_DOC_KEYS[doc["kind"]]
        assert set(doc) <= allowed, f"{doc['id']}: {set(doc) - allowed}"
        assert set(doc["x-discovery"]) <= X_DISCOVERY_KEYS
        # Canary values (annotation display name, configuration JSON, ...)
        # must never be persisted.
        assert CANARY not in canonical_json(doc)


def test_discovery_block_and_owner_absence(fake_pp: FakePowerPlatform) -> None:
    collector, _ = _collector(fake_pp)
    result = collector.collect()
    by_id = {document.id: _dump(document) for document in result.documents}
    doc = by_id["agentspm:agent:contoso:pp-env-0001-bot-0001"]
    discovery = doc["x-discovery"]
    assert discovery["membership"] == "discovered"
    assert discovery["plane"] == "power-platform"
    assert discovery["environment_id"] == "env-0001"
    assert discovery["created_by_id"] == "user-0001"  # GUID-shaped ref only
    assert discovery["authentication_mode"] == 2
    assert discovery["is_managed"] is False
    assert discovery["published_at"] == "2026-09-03T10:00:00Z"
    # SPIKE-0002 D-1 pending: owner is ABSENT (unknown), never "" (known-absent).
    assert "owner" not in doc
    assert doc["source"]["trust_class"] == "declared"  # ADR-0006: merge class only
    unpublished = by_id["agentspm:agent:contoso:pp-env-0001-bot-0002"]
    assert unpublished["x-discovery"]["published_at"] is None
    assert unpublished["x-discovery"]["is_managed"] is True


def test_only_get_requests_leave_except_token_posts(
    fake_pp: FakePowerPlatform,
) -> None:
    collector, transport = _collector(fake_pp)
    collector.collect()
    non_get = [request for request in transport.requests if request.method != "GET"]
    assert non_get
    # The ONLY non-GET requests are OAuth token POSTs to the authority.
    assert {request.url.host for request in non_get} == {"login.example.com"}


def test_one_token_per_audience(fake_pp: FakePowerPlatform) -> None:
    collector, _ = _collector(fake_pp)
    collector.collect()
    scopes = [form["scope"][0] for form in fake_pp.token_forms]
    assert scopes == [f"{ENV1}/.default", f"{ENV2}/.default"]


def test_raw_ref_is_resource_path_and_merge_succeeds(
    fake_pp: FakePowerPlatform, store: GraphStore
) -> None:
    collector, _ = _collector(fake_pp)
    result = collector.collect()
    merge = merge_batch(
        store,
        CollectorBatch(collector=collector.name, documents=result.documents),
    )
    assert merge.replaced and not merge.partial
    for asset_id in merge.merged_asset_ids:
        for contribution in store.contributions_for(asset_id):
            assert contribution.raw_ref.startswith("/environments/env-000")
            assert CANARY not in contribution.doc  # payload is never persisted


def test_discovered_urn_never_collides_with_declared(
    fake_pp: FakePowerPlatform,
) -> None:
    # ADR-0006 §4 via ADR-0007 §5: the pp- namespace keeps URN-exact merge
    # from ever folding a discovered node into a declared agent.
    collector, _ = _collector(fake_pp)
    result = collector.collect()
    declared_style = {f"agentspm:agent:contoso:bot-000{n}" for n in (1, 2, 3)}
    assert declared_style.isdisjoint({document.id for document in result.documents})


def test_unreadable_environment_degrades_whole_collect_to_partial(
    fake_pp: FakePowerPlatform,
) -> None:
    fake_pp.fail_env2 = True
    collector, _ = _collector(fake_pp)
    result = collector.collect()
    assert not result.complete
    assert result.documents == ()
    assert result.reason is not None
    assert "env-0002" in result.reason  # the reason names the environment


def test_zero_agents_warns_but_completes(fake_pp: FakePowerPlatform) -> None:
    fake_pp.env2_bots = []
    collector, _ = _collector(fake_pp)
    result = collector.collect()
    assert result.complete
    assert any(
        "zero Copilot Studio agents in environment env-0002" in warning
        for warning in result.warnings
    )


def test_enumeration_mode_lists_filters_and_warns(
    fake_pp: FakePowerPlatform,
) -> None:
    settings = _settings(environments=(), enumerate_environments=True)
    collector, transport = _collector(fake_pp, settings)
    result = collector.collect()
    assert result.complete
    # Both pages of the environment list followed (lowercase nextlink),
    # Dataverse-less and non-Ready environments excluded.
    ids = {document.id for document in result.documents}
    assert ids == {
        "agentspm:agent:contoso:pp-env-0001-bot-0001",
        "agentspm:agent:contoso:pp-env-0001-bot-0002",
        "agentspm:agent:contoso:pp-env-0002-bot-0003",
    }
    listing = next(
        request
        for request in transport.requests
        if request.url.host == "api.pp.example.com"
    )
    assert listing.url.params["api-version"] == "2024-10-01"
    assert listing.url.params["$select"] == ",".join(ENVIRONMENT_SELECT)
    # The un-scopeable credential is reported on EVERY run (ADR-0007 §3).
    assert any("admin management application" in warning for warning in result.warnings)
    assert any(
        "env-suspended state=Suspended" in warning for warning in result.warnings
    )


def test_from_config_requires_exactly_one_consent_mode() -> None:
    base: dict[str, Any] = {
        "tenant_id": SYNTHETIC_TENANT_ID,
        "client_id": SYNTHETIC_CLIENT_ID,
    }
    with pytest.raises(CollectorConfigError, match="configure environments"):
        PowerPlatformSettings.from_config(base, {})
    both = dict(
        base,
        environments=[{"environment_id": "env-0001", "url": ENV1}],
        enumerate_environments=True,
    )
    with pytest.raises(CollectorConfigError, match="ONE consent mode"):
        PowerPlatformSettings.from_config(both, {})
    incomplete = dict(base, environments=[{"environment_id": "env-0001"}])
    with pytest.raises(CollectorConfigError, match="environment_id and url"):
        PowerPlatformSettings.from_config(incomplete, {})


def test_from_config_explicit_mode_parses_environments() -> None:
    config: dict[str, Any] = {
        "tenant_id": SYNTHETIC_TENANT_ID,
        "client_id": SYNTHETIC_CLIENT_ID,
        "org": "contoso",
        "environments": [{"environment_id": "env-0001", "url": f"{ENV1}/"}],
    }
    settings = PowerPlatformSettings.from_config(
        config, {"AGENTSPM_POWERPLATFORM_CLIENT_SECRET": "s3c"}
    )
    assert settings.environments == (
        EnvironmentRef(environment_id="env-0001", url=ENV1),  # trailing / stripped
    )
    assert settings.client_secret == "s3c"
    assert not settings.enumerate_environments
