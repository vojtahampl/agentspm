"""external_ref (SEC-09): the URN-to-CMDB pointer has a schema home.

An address, not an attribute: validation accepts it on every asset kind,
and nothing in the policy pack reads it (checked by grep-test below).
"""

from pathlib import Path

from agentspm.models import ASSET_ADAPTER
from agentspm.validate import DocumentValidator


def _agent(**extra):
    return {
        "kind": "Agent",
        "id": "agentspm:agent:contoso:cmdb-agent",
        "schema_version": "0.1",
        "source": {
            "collector": "gateway",
            "collected_at": "2026-10-15T12:00:00Z",
            "raw_ref": "inventory/agents/cmdb-agent",
            "trust_class": "attested",
        },
        **extra,
    }


def test_external_ref_accepted_on_agent():
    doc = _agent(external_ref={
        "system": "servicenow",
        "id": "sys_1234567890abcdef",
        "url": "https://cmdb.example.com/nav_to.do?uri=cmdb_ci.do?sys_id=sys_1234",
    })
    asset = ASSET_ADAPTER.validate_python(doc)
    assert asset.external_ref.system == "servicenow"


def test_external_ref_optional():
    asset = ASSET_ADAPTER.validate_python(_agent())
    assert asset.external_ref is None


def test_external_ref_requires_system_and_id():
    import pytest
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        ASSET_ADAPTER.validate_python(_agent(external_ref={"system": "servicenow"}))


def test_json_schema_accepts_external_ref():
    validator = DocumentValidator()
    asset = validator.validate_asset(
        _agent(external_ref={"system": "insight", "id": "CI-42"}),
        collector="test", raw_ref="test/ref",
    )
    assert asset is not None, validator.drops
    assert asset.external_ref.id == "CI-42"


def test_policy_pack_never_reads_external_ref():
    """The pointer is an address, not a posture attribute (SEC-09 contract)."""
    rego = "".join(
        p.read_text(encoding="utf-8") for p in Path("policies").rglob("*.rego")
    )
    assert "external_ref" not in rego
