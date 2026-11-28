"""Synthetic fixtures served by the mock gateway — TEST ONLY data (NFR-D1).

Everything is synthetic: the ``contoso`` org, ``example.com`` infrastructure,
and the documented synthetic GUID constants from ``scripts/identifier_scan.py``.
The inventory covers all 8 node kinds so contract tests can validate every
discriminated-union branch against the authoritative asset schema.
"""

from __future__ import annotations

from typing import Any

from agentspm.canonical import content_hash
from agentspm.gwverify import EVENT_CHAIN_GENESIS, compute_record_hash

SYNTHETIC_SCAN_ID = "44444444-4444-4444-8444-444444444444"
POLICY_PACK_VERSION = "0.1.0"
COLLECTED_AT = "2026-10-15T17:20:00Z"

AGENT_URN = "agentspm:agent:contoso:claims-triage"
AGENT2_URN = "agentspm:agent:contoso:policy-summarizer"
# A prod agent shipped WITHOUT an owner — the quickstart's one real fail
# (INV-001), so the demo shows the tool catching something, not just passing.
AGENT3_URN = "agentspm:agent:contoso:invoice-drafter"
SHADOW_AGENT_URN = "agentspm:agent:contoso:shadow-notetaker"
MODEL_URN = "agentspm:model:contoso:azure-gpt5-sweden"
TOOL_URN = "agentspm:tool:contoso:servicenow-mcp"
SKILL_URN = "agentspm:skill:contoso:claims-playbook@3f1a"
DATASTORE_URN = "agentspm:datastore:contoso:claims-core"
IDENTITY_URN = "agentspm:identity:contoso:claims-triage-sp"
CONSUMER_URN = "agentspm:consumer:contoso:group-claims-handlers"
ENFORCEMENT_URN = "agentspm:enforcement:contoso:llm-gateway"


def _source(raw_ref: str, *, trust_class: str = "attested") -> dict[str, Any]:
    return {
        "collector": "gateway",
        "collected_at": COLLECTED_AT,
        "raw_ref": raw_ref,
        "trust_class": trust_class,
    }


def inventory_documents() -> list[dict[str, Any]]:
    """All 8 node kinds (plus a second agent and a third, owner-less prod agent
    that fails INV-001) as served by /posture/inventory."""
    return [
        {
            "kind": "Agent",
            "id": AGENT_URN,
            "schema_version": "0.1",
            "name": "Claims triage",
            "owner": "team-claims",
            "team": "team-claims",
            "lifecycle": "prod",
            "controls": {
                "human_in_loop": "write-actions",
                "audit_sink": "siem",
                "dlp_profile": "default",
            },
            "edges": {
                "runs_as": IDENTITY_URN,
                "uses_model": [MODEL_URN],
                "invokes": [{"tool": TOOL_URN, "scopes": ["incident.read"]}],
                "reads": [DATASTORE_URN],
                "consumed_by": [CONSUMER_URN],
                "routed_via": ENFORCEMENT_URN,
                "delegates_to": [AGENT2_URN],
            },
            "source": _source("inventory/agents/claims-triage"),
        },
        {
            "kind": "Agent",
            "id": AGENT2_URN,
            "schema_version": "0.1",
            "name": "Policy summarizer",
            "owner": "team-claims",
            "lifecycle": "prod",
            "edges": {
                "uses_model": [MODEL_URN],
                "routed_via": ENFORCEMENT_URN,
            },
            "source": _source("inventory/agents/policy-summarizer"),
        },
        {
            # Deployed to prod with no owner → INV-001 fail. This is the demo's
            # one real failing case: proof the scanner catches governance gaps,
            # not just green-lights an estate (audit 0.1.5 #14).
            "kind": "Agent",
            "id": AGENT3_URN,
            "schema_version": "0.1",
            "name": "Invoice drafter",
            "owner": "",
            "lifecycle": "prod",
            "edges": {
                "uses_model": [MODEL_URN],
                "routed_via": ENFORCEMENT_URN,
            },
            "source": _source("inventory/agents/invoice-drafter"),
        },
        {
            "kind": "Model",
            "id": MODEL_URN,
            "schema_version": "0.1",
            "name": "azure-gpt5-sweden",
            "provider": "azure-openai",
            "deployment": "gpt-5",
            "region": "swedencentral",
            "hosting": "saas",
            "data_residency": "EU",
            "source": _source("inventory/models/azure-gpt5-sweden"),
        },
        {
            "kind": "Tool",
            "id": TOOL_URN,
            "schema_version": "0.1",
            "name": "servicenow-mcp",
            "type": "mcp",
            "endpoint": "https://mcp.example.com/servicenow",
            "scopes": ["incident.read", "incident.write"],
            "source": _source("inventory/tools/servicenow-mcp"),
        },
        {
            "kind": "Skill",
            "id": SKILL_URN,
            "schema_version": "0.1",
            "name": "claims-playbook",
            "repo_path": "skills/claims-playbook/SKILL.md",
            "hash": "3f1a",
            "version": "3.1.0",
            "source": _source("inventory/skills/claims-playbook"),
        },
        {
            "kind": "DataStore",
            "id": DATASTORE_URN,
            "schema_version": "0.1",
            "name": "claims-core",
            "classification": "personal",
            "residency": "EU",
            "source": _source("inventory/datastores/claims-core"),
        },
        {
            "kind": "Identity",
            "id": IDENTITY_URN,
            "schema_version": "0.1",
            "name": "claims-triage service principal",
            "type": "service-principal",
            "auth_method": "oidc-client-credentials",
            "credential_type": "certificate",
            "rotation_days": 90,
            "owner": "alice.admin@example.com",
            "source": _source("inventory/identities/claims-triage-sp"),
        },
        {
            "kind": "Consumer",
            "id": CONSUMER_URN,
            "schema_version": "0.1",
            "name": "Claims handlers",
            "type": "user-group",
            "source": _source("inventory/consumers/group-claims-handlers"),
        },
        {
            "kind": "EnforcementPoint",
            "id": ENFORCEMENT_URN,
            "schema_version": "0.1",
            "name": "LLM gateway",
            "type": "llm-gateway",
            "version": "1.8.0",
            "status": "active",
            "policies_in_force": ["default-dlp", "audit-all"],
            "source": _source("inventory/enforcement/llm-gateway"),
        },
    ]


def event_bodies() -> list[dict[str, Any]]:
    """OCSF-style event bodies (hashes are added by :func:`build_event_chain`).

    Includes one event from an agent that is NOT in the inventory
    (``shadow-notetaker``): the consumer must never create an Agent node from
    it — it is shadow-agent input for EGRESS-001 (TC-11).
    """
    return [
        {
            "time": "2026-10-15T17:21:00Z",
            "class_uid": 6003,
            "category_uid": 6,
            "activity_name": "model_invocation",
            "agent_id": AGENT_URN,
            "model_id": MODEL_URN,
            "tool_id": None,
            "enforcement_id": ENFORCEMENT_URN,
            "decision": "allow",
            "attested": True,
        },
        {
            "time": "2026-10-15T17:22:00Z",
            "class_uid": 6003,
            "category_uid": 6,
            "activity_name": "tool_invocation",
            "agent_id": AGENT_URN,
            "model_id": None,
            "tool_id": TOOL_URN,
            "enforcement_id": ENFORCEMENT_URN,
            "decision": "allow",
            "attested": True,
        },
        {
            "time": "2026-10-15T17:23:00Z",
            "class_uid": 6003,
            "category_uid": 6,
            "activity_name": "model_invocation",
            "agent_id": SHADOW_AGENT_URN,
            "model_id": MODEL_URN,
            "tool_id": None,
            "enforcement_id": ENFORCEMENT_URN,
            "decision": "deny",
            "attested": False,
        },
        {
            "time": "2026-10-15T17:24:00Z",
            "class_uid": 6003,
            "category_uid": 6,
            "activity_name": "route",
            "agent_id": AGENT2_URN,
            "model_id": MODEL_URN,
            "tool_id": None,
            "enforcement_id": ENFORCEMENT_URN,
            "decision": "allow",
            "attested": True,
        },
    ]


def build_event_chain(
    bodies: list[dict[str, Any]], *, genesis: str = EVENT_CHAIN_GENESIS
) -> list[dict[str, Any]]:
    """Chain event bodies: non-null prev_hash/record_hash from genesis on."""
    chained: list[dict[str, Any]] = []
    prev = genesis
    for body in bodies:
        event = dict(body)
        event["prev_hash"] = prev
        event["record_hash"] = compute_record_hash(prev, event)
        chained.append(event)
        prev = event["record_hash"]
    return chained


def graph_snapshot_hash(documents: list[dict[str, Any]] | None = None) -> str:
    """Deterministic hash of the served inventory (goes into the JWS payload)."""
    docs = documents if documents is not None else inventory_documents()
    return content_hash(sorted(docs, key=lambda doc: str(doc["id"])))
