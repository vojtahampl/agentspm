"""Entra Agent ID discovery collector — EXPERIMENTAL until SPIKE-0001 passes.

Asks Graph a different question than the ``entra`` collector: not "which
objects did someone tag ``agentspm:agent``" (declared inventory) but "which
``agentIdentity`` objects exist in this tenant" (discovery, ADR-0005/0006).
The endpoint is the Graph v1.0 OData cast
``GET /servicePrincipals/microsoft.graph.agentIdentity`` — it returns agent
identities only, never other service principal kinds (SPIKE-0001).

Scope discipline (SPM-INV-12): the app registration carries ONLY the
dedicated **``AgentIdentity.Read.All``** application permission — no
``Directory.Read.All``, no ``Application.Read.All`` requirement for this
collector. Owner/sponsor expansion is deliberately NOT performed: whether
the dedicated scope covers ``/owners`` is SPIKE-0001 item D-1, and widening
consent is a decision, not a default. Documents therefore omit ``owner``
entirely (unknown, never a guess — INV-02).

Known coverage boundary (ADR-0005, SPIKE-0001 risk 1): agents created
before the Agent ID model exist as plain service principals and are NOT
returned by this enumeration. Any claim built on this collector is
per-plane ("Agent-ID-emitting planes"), never "all agents in the tenant".

Membership semantics (ADR-0006): emitted documents are valid v0.1 assets
with ``source.trust_class: declared`` (merge precedence only); the
*discovered* membership travels in the ``x-discovery`` extension block and
lifts into the core ``membership`` field in schema v0.2. URNs use the
``aid-<objectId>`` name segment so a discovered node can never collide —
and thus never silently merge — with a declared agent's URN.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import structlog

from agentspm.collectors.base import (
    CollectorStats,
    HttpSettings,
    register_collector,
)
from agentspm.collectors.entra import (
    GRAPH_API_VERSION,
    EntraCollector,
    EntraSettings,
    GraphReadOnlyClient,
    _is_agent_tagged,
)

log = structlog.get_logger(__name__)

COLLECTOR_NAME = "entra-agent-id"

#: The Graph v1.0 OData cast that returns agent identities only.
AGENT_IDENTITY_RESOURCE = "/servicePrincipals/microsoft.graph.agentIdentity"

#: Graph fields requested via ``$select`` — the wire-level minimization
#: layer (SPIKE-0001 B-2). The resource is an open type; anything not listed
#: here is never transferred, let alone persisted.
AGENT_IDENTITY_SELECT: tuple[str, ...] = (
    "id",
    "appId",
    "displayName",
    "createdDateTime",
    "createdByAppId",
    "agentIdentityBlueprintId",
    "accountEnabled",
    "servicePrincipalType",
    "tags",
)

#: Keys allowed in the persisted documents this collector emits.
PERSISTED_DOC_KEYS: dict[str, frozenset[str]] = {
    "Agent": frozenset(
        {"id", "kind", "schema_version", "name", "source", "x-discovery"}
    ),
}

#: Keys allowed inside the ``x-discovery`` extension block (ADR-0006 §3).
X_DISCOVERY_KEYS = frozenset(
    {
        "membership",
        "plane",
        "object_id",
        "app_id",
        "agent_tagged",
        "created_at",
        "created_by_app_id",
        "blueprint_app_id",
        "account_enabled",
    }
)


class EntraAgentIdCollector(EntraCollector):
    """Enumerate ``agentIdentity`` objects; emit discovered Agent nodes.

    Subclasses :class:`EntraCollector` for the auth + collect skeleton (same
    consent plane, same certificate client-credentials flow, same read-only
    Graph facade); only the question asked of Graph differs.
    """

    name = COLLECTOR_NAME

    def _map_agent_identity(
        self, obj: Mapping[str, Any], collected_at: str
    ) -> dict[str, Any]:
        org = self._settings.org  # identifier-scan note: keep attribute access
        object_id = str(obj.get("id") or "")
        raw_ref = f"/{GRAPH_API_VERSION}/servicePrincipals/{object_id}"
        discovery: dict[str, Any] = {
            "membership": "discovered",
            "plane": COLLECTOR_NAME,
            "object_id": object_id,
            # app_id is the deterministic join key toward a declared agent
            # with the same underlying registration (ADR-0006 §4).
            "app_id": str(obj.get("appId") or ""),
            "agent_tagged": _is_agent_tagged(obj),
            "created_at": obj.get("createdDateTime"),
            "created_by_app_id": str(obj.get("createdByAppId") or ""),
            "blueprint_app_id": str(obj.get("agentIdentityBlueprintId") or ""),
            "account_enabled": obj.get("accountEnabled"),
        }
        return {
            "id": f"agentspm:agent:{org}:aid-{object_id}",
            "kind": "Agent",
            "schema_version": "0.1",
            "name": obj.get("displayName"),
            # No ``owner`` key on purpose: owner/sponsor expansion awaits
            # SPIKE-0001 D-1 (absent = unknown, never "" = known-absent).
            "x-discovery": discovery,
            "source": {
                "collector": COLLECTOR_NAME,
                "collected_at": collected_at,
                "raw_ref": raw_ref,  # Graph resource path — NEVER a payload
                "trust_class": "declared",  # merge precedence only (ADR-0006)
            },
        }

    def _collect_documents(
        self,
        graph: GraphReadOnlyClient,
        collected_at: str,
        stats: CollectorStats,
    ) -> list[dict[str, Any]]:
        documents = [
            self._map_agent_identity(obj, collected_at)
            for obj in graph.paged(
                self._graph_url(AGENT_IDENTITY_RESOURCE),
                params={
                    "$select": ",".join(AGENT_IDENTITY_SELECT),
                    # Documented default AND maximum page size is 100.
                    "$top": min(self._settings.page_size, 100),
                },
            )
        ]
        if not documents:
            # Zero can be true (no Agent-ID-emitting plane in use yet) — a
            # warning, not an error; the report's coverage stays honest.
            stats.warn(
                "entra-agent-id: zero agentIdentity objects returned "
                "(pre-Agent-ID agents are structurally not visible here)",
                collector=self.name,
            )
        return documents


@register_collector(COLLECTOR_NAME)
def _entra_agent_id_factory(
    config: Mapping[str, Any], env: Mapping[str, str]
) -> EntraAgentIdCollector:
    return EntraAgentIdCollector(
        EntraSettings.from_config(config, env),
        http_settings=HttpSettings.from_env(env),
    )
