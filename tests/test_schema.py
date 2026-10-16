"""Schema contract tests: examples validate; invalid documents are dropped and logged."""

from __future__ import annotations

from typing import Any

import pytest
from structlog.testing import capture_logs

from agentspm.validate import DocumentValidator, load_document

from .conftest import EXAMPLES_DIR

EXAMPLES = sorted(EXAMPLES_DIR.glob("*.yaml"))


def test_examples_present() -> None:
    # At least 3 plain examples + 1 with the ai_act block.
    assert len(EXAMPLES) >= 4
    assert any(example.name == "agent-ai-act.yaml" for example in EXAMPLES)


@pytest.mark.parametrize("example", EXAMPLES, ids=lambda p: p.name)
def test_example_validates(validator: DocumentValidator, example: Any) -> None:
    document = load_document(example)
    result = validator.validate_asset(document, collector="test", raw_ref=example.name)
    assert result is not None, f"{example.name} must validate against the v0.1 schema"
    assert validator.dropped_total == 0


def test_ai_act_example_carries_block(validator: DocumentValidator) -> None:
    document = load_document(EXAMPLES_DIR / "agent-ai-act.yaml")
    result = validator.validate_asset(document, collector="test", raw_ref="agent-ai-act.yaml")
    assert result is not None
    assert result.ai_act is not None
    assert result.ai_act.risk_category == "high"
    assert result.ai_act.role == "deployer"


def test_missing_provenance_is_dropped_and_logged(
    validator: DocumentValidator, agent_doc: dict[str, Any]
) -> None:
    document = {key: value for key, value in agent_doc.items() if key != "source"}
    with capture_logs() as logs:
        result = validator.validate_asset(document, collector="unit-test", raw_ref="unit/agent-1")
    assert result is None
    assert validator.dropped_total == 1
    assert validator.dropped_by_collector["unit-test"] == 1
    events = [entry for entry in logs if entry["event"] == "invalid_document_dropped"]
    assert len(events) == 1
    assert events[0]["collector"] == "unit-test"
    assert events[0]["raw_ref"] == "unit/agent-1"
    assert any("source" in error for error in events[0]["errors"])


def test_invalid_value_is_never_silently_repaired(
    validator: DocumentValidator, agent_doc: dict[str, Any]
) -> None:
    document = dict(agent_doc)
    document["lifecycle"] = "production"  # not in the enum — must drop, not coerce
    with capture_logs():
        result = validator.validate_asset(document, collector="unit-test", raw_ref="unit/agent-2")
    assert result is None
    assert validator.dropped_total == 1


def test_non_x_extension_key_is_rejected(
    validator: DocumentValidator, agent_doc: dict[str, Any]
) -> None:
    document = dict(agent_doc)
    document["custom_field"] = "anything"  # extensions must use the x-<org> prefix
    with capture_logs():
        result = validator.validate_asset(document, collector="unit-test", raw_ref="unit/agent-3")
    assert result is None


def test_x_extension_key_is_accepted(
    validator: DocumentValidator, agent_doc: dict[str, Any]
) -> None:
    document = dict(agent_doc)
    document["x-contoso"] = {"anything": True}
    result = validator.validate_asset(document, collector="unit-test", raw_ref="unit/agent-4")
    assert result is not None


def test_invalid_ai_act_risk_category_is_dropped(
    validator: DocumentValidator, agent_doc: dict[str, Any]
) -> None:
    document = dict(agent_doc)
    document["ai_act"] = {"risk_category": "catastrophic"}
    with capture_logs():
        result = validator.validate_asset(document, collector="unit-test", raw_ref="unit/agent-5")
    assert result is None


def test_model_without_region_is_dropped(validator: DocumentValidator) -> None:
    document = load_document(EXAMPLES_DIR / "model.yaml")
    del document["region"]
    with capture_logs():
        result = validator.validate_asset(document, collector="unit-test", raw_ref="unit/model-1")
    assert result is None


def test_valid_finding_passes(validator: DocumentValidator, finding_doc: dict[str, Any]) -> None:
    finding = validator.validate_finding(finding_doc)
    assert finding is not None
    assert finding.result == "fail"
    assert validator.dropped_total == 0


def test_finding_missing_required_field_is_dropped(
    validator: DocumentValidator, finding_doc: dict[str, Any]
) -> None:
    document = {key: value for key, value in finding_doc.items() if key != "scan_id"}
    with capture_logs() as logs:
        finding = validator.validate_finding(document)
    assert finding is None
    assert validator.dropped_total == 1
    events = [entry for entry in logs if entry["event"] == "invalid_document_dropped"]
    assert events and events[0]["contract"] == "finding"


def test_coverage_stats_counts_per_collector(
    validator: DocumentValidator, agent_doc: dict[str, Any]
) -> None:
    broken = {key: value for key, value in agent_doc.items() if key != "source"}
    with capture_logs():
        validator.validate_asset(broken, collector="entra", raw_ref="a")
        validator.validate_asset(broken, collector="entra", raw_ref="b")
        validator.validate_asset(broken, collector="gitrepo", raw_ref="c")
    stats = validator.coverage_stats()
    assert stats["dropped_total"] == 3
    assert stats["dropped_by_collector"] == {"entra": 2, "gitrepo": 1}
