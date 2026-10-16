"""Tests for the hand-written Pydantic models (ASSUM-06 fallback)."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from agentspm.models import (
    ASSET_ADAPTER,
    FINDING_ADAPTER,
    AgentAsset,
    AiActBlock,
    ModelAsset,
)
from agentspm.validate import load_document

from .conftest import EXAMPLES_DIR


def test_agent_example_parses_to_agent_model(agent_doc: dict[str, Any]) -> None:
    asset = ASSET_ADAPTER.validate_python(agent_doc)
    assert isinstance(asset, AgentAsset)
    assert asset.kind == "Agent"
    assert asset.id == "agentspm:agent:contoso:claims-triage"
    assert asset.lifecycle == "prod"
    assert asset.source.trust_class == "attested"
    assert asset.edges is not None
    assert asset.edges.routed_via == "agentspm:enforcement:contoso:llm-gateway"
    assert asset.edges.invokes is not None
    assert asset.edges.invokes[0].scopes == ["incident.read", "incident.write"]


def test_model_example_parses_to_model_asset() -> None:
    document = load_document(EXAMPLES_DIR / "model.yaml")
    asset = ASSET_ADAPTER.validate_python(document)
    assert isinstance(asset, ModelAsset)
    assert asset.region == "swedencentral"
    assert asset.hosting == "saas"
    assert asset.aibom_ref is None  # null stays null — unknown, never a guess


def test_unknown_kind_is_rejected(agent_doc: dict[str, Any]) -> None:
    document = dict(agent_doc)
    document["kind"] = "Robot"
    with pytest.raises(ValidationError):
        ASSET_ADAPTER.validate_python(document)


def test_model_requires_region_and_hosting_keys() -> None:
    document = load_document(EXAMPLES_DIR / "model.yaml")
    del document["region"]
    del document["hosting"]
    with pytest.raises(ValidationError):
        ASSET_ADAPTER.validate_python(document)


def test_model_accepts_null_region_as_unknown() -> None:
    document = load_document(EXAMPLES_DIR / "model.yaml")
    document["region"] = None  # present but unknown -> controls emit 'unknown'
    asset = ASSET_ADAPTER.validate_python(document)
    assert isinstance(asset, ModelAsset)
    assert asset.region is None


def test_null_owner_stays_none() -> None:
    document = load_document(EXAMPLES_DIR / "agent-ai-act.yaml")
    asset = ASSET_ADAPTER.validate_python(document)
    assert isinstance(asset, AgentAsset)
    assert asset.owner is None
    assert asset.last_seen is None


def test_ai_act_defaults_to_unclassified() -> None:
    block = AiActBlock()
    assert block.risk_category == "unclassified"
    assert block.role is None
    block_role_only = AiActBlock.model_validate({"role": "deployer"})
    assert block_role_only.risk_category == "unclassified"


def test_bad_urn_namespace_is_rejected(agent_doc: dict[str, Any]) -> None:
    document = dict(agent_doc)
    # Any non-'agentspm' URN namespace must fail the pattern (AK-15 rename guard).
    document["id"] = "wrongns:agent:contoso:claims-triage"
    with pytest.raises(ValidationError):
        ASSET_ADAPTER.validate_python(document)


def test_finding_roundtrip(finding_doc: dict[str, Any]) -> None:
    finding = FINDING_ADAPTER.validate_python(finding_doc)
    assert finding.control_id == "EGRESS-001"
    assert finding.result == "fail"
    assert finding.severity == "high"
    assert finding.source.collector == "gateway"
    dumped = finding.model_dump()
    assert dumped["subject_id"] == "agentspm:agent:contoso:claims-triage"


def test_finding_rejects_invalid_result(finding_doc: dict[str, Any]) -> None:
    document = dict(finding_doc)
    document["result"] = "error"  # tri-state only: pass/fail/unknown
    with pytest.raises(ValidationError):
        FINDING_ADAPTER.validate_python(document)
