"""Shared helpers for the graph suite (synthetic data only, NFR-D1)."""

from __future__ import annotations

from typing import Any

import pytest

from agentspm.graph import GraphStore
from agentspm.models import ASSET_ADAPTER, AssetDocument

T0 = "2026-10-15T10:00:00Z"
T1 = "2026-10-15T12:00:00Z"
T2 = "2026-10-15T14:00:00Z"

AGENT_A = "agentspm:agent:contoso:agent-a"
AGENT_B = "agentspm:agent:contoso:agent-b"
AGENT_C = "agentspm:agent:contoso:agent-c"
MODEL_M = "agentspm:model:contoso:model-m"
DS_PERSONAL = "agentspm:datastore:contoso:ds-personal"
DS_INTERNAL = "agentspm:datastore:contoso:ds-internal"
ENFORCEMENT = "agentspm:enforcement:contoso:llm-gateway"


def make_doc(**overrides: Any) -> AssetDocument:
    """Validated Agent document; source/kind defaults are overridable."""
    base: dict[str, Any] = {
        "kind": "Agent",
        "id": AGENT_A,
        "schema_version": "0.1",
        "name": "Agent A",
        "source": {
            "collector": "gateway",
            "collected_at": T1,
            "raw_ref": "inventory/agents/agent-a",
            "trust_class": "attested",
        },
    }
    base.update(overrides)
    return ASSET_ADAPTER.validate_python(base)


def source(collector: str, collected_at: str, trust_class: str, raw_ref: str | None = None):
    return {
        "collector": collector,
        "collected_at": collected_at,
        "raw_ref": raw_ref or f"{collector}/ref",
        "trust_class": trust_class,
    }


def datastore(urn: str, classification: str) -> AssetDocument:
    return ASSET_ADAPTER.validate_python(
        {
            "kind": "DataStore",
            "id": urn,
            "schema_version": "0.1",
            "classification": classification,
            "source": source("gateway", T1, "attested"),
        }
    )


def model_doc() -> AssetDocument:
    return ASSET_ADAPTER.validate_python(
        {
            "kind": "Model",
            "id": MODEL_M,
            "schema_version": "0.1",
            "region": "swedencentral",
            "hosting": "saas",
            "source": source("gateway", T1, "attested"),
        }
    )


def enforcement_doc() -> AssetDocument:
    return ASSET_ADAPTER.validate_python(
        {
            "kind": "EnforcementPoint",
            "id": ENFORCEMENT,
            "schema_version": "0.1",
            "type": "llm-gateway",
            "status": "active",
            "source": source("gateway", T1, "attested"),
        }
    )


@pytest.fixture()
def store() -> GraphStore:
    return GraphStore()
