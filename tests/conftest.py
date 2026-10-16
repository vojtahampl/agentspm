"""Shared fixtures for the agentspm test suite (synthetic data only, NFR-D1)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agentspm.validate import DocumentValidator, load_document

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLES_DIR = REPO_ROOT / "schema" / "examples"


@pytest.fixture()
def validator() -> DocumentValidator:
    return DocumentValidator()


@pytest.fixture()
def agent_doc() -> dict[str, Any]:
    document = load_document(EXAMPLES_DIR / "agent.yaml")
    assert isinstance(document, dict)
    return document


@pytest.fixture()
def finding_doc() -> dict[str, Any]:
    """A valid synthetic finding (scan_id is the documented synthetic constant)."""
    return {
        "id": "finding-0001",
        "control_id": "EGRESS-001",
        "subject_id": "agentspm:agent:contoso:claims-triage",
        "result": "fail",
        "severity": "high",
        "evidence": {"lifecycle": "prod", "routed_via": None},
        "source": {
            "collector": "gateway",
            "collected_at": "2026-10-15T17:20:00Z",
            "raw_ref": "inventory/agents/claims-triage",
        },
        "scan_id": "44444444-4444-4444-8444-444444444444",
        "policy_pack_version": "0.1.0",
    }
