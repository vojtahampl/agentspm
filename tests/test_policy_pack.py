"""Consistency tests for the policy pack metadata (B3+B4).

Covers: 13 controls in controls.yaml (AK-03), maps_to completeness and the
confirmed_by/confirmed_at/legal_version superset (GAP-NIS-04), AI-Act
role/applicability metadata, controls <-> rego <-> fixtures consistency,
fixture assets validating against the asset schema, docs/CONTROLS.md
regeneration (diff = 0, TC-42) and the OPA capabilities allowlist
(no network or nondeterministic builtins, TC-36 precondition).
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

from agentspm.validate import DocumentValidator

from .conftest import REPO_ROOT

POLICY_DIR = REPO_ROOT / "policies" / "v0.1"
CONTROLS_FILE = POLICY_DIR / "controls.yaml"
FIXTURES_DIR = POLICY_DIR / "fixtures"
CAPABILITIES_FILE = POLICY_DIR / "capabilities.json"

EXPECTED_IDS = [
    "INV-001",
    "INV-002",
    "INV-003",
    "ID-001",
    "ID-002",
    "ID-003",
    "ID-004",
    "DATA-001",
    "DATA-002",
    "DATA-003",
    "EGRESS-001",
    "EGRESS-002",
    "SC-001",
]

SCENARIOS = ("pass_case", "fail_case", "unknown_case")


def _load_script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def load_controls() -> list[dict[str, Any]]:
    document = yaml.safe_load(CONTROLS_FILE.read_text(encoding="utf-8"))
    assert isinstance(document, dict), "controls.yaml must be a mapping (OPA data loading)"
    controls = document["controls"]
    assert isinstance(controls, list)
    return controls


CONTROLS = load_controls()
BY_ID = {control["id"]: control for control in CONTROLS}


def test_exactly_13_controls_with_expected_ids() -> None:
    ids = [control["id"] for control in CONTROLS]
    assert ids == EXPECTED_IDS
    assert len(set(ids)) == 13


@pytest.mark.parametrize("control", CONTROLS, ids=lambda c: str(c["id"]))
def test_control_metadata_complete(control: dict[str, Any]) -> None:
    assert control["severity"] in {"high", "medium", "low"}
    for field in ("title", "description", "remediation", "domain"):
        assert isinstance(control[field], str) and control[field].strip(), field
    unknown_if = control["unknown_if"]
    assert isinstance(unknown_if, list) and unknown_if
    assert all(isinstance(reason, str) and reason.strip() for reason in unknown_if)
    assert isinstance(control["inputs"], list) and control["inputs"]


@pytest.mark.parametrize("control", CONTROLS, ids=lambda c: str(c["id"]))
def test_maps_to_complete_and_verify(control: dict[str, Any]) -> None:
    maps_to = control["maps_to"]
    assert isinstance(maps_to, list) and maps_to, "every control needs at least one mapping"
    for entry in maps_to:
        assert entry["framework"].strip()
        assert entry["ref"].strip(), f"{control['id']}: empty maps_to.ref"
        assert entry["status"] == "verify", "v0.1 ships verify-only mappings"
        # Confirmation superset present and empty (= verify), GAP-NIS-04.
        for field in ("confirmed_by", "confirmed_at", "legal_version"):
            assert field in entry and entry[field] is None
        if entry["framework"] == "AI-Act":
            assert entry["applicability_date"] == "2027-12-02"
            assert entry["role"] in {"provider", "deployer"}
        if entry["framework"] == "ZoKB":
            assert entry["ref"] == "zákon č. 264/2025 Sb. (rámcově)"


def test_forbidden_and_required_anchors() -> None:
    """The anchor lint must pass over the real controls.yaml (TC-41)."""
    anchor_lint = _load_script("anchor_lint")
    violations = anchor_lint.run()
    assert violations == []


@pytest.mark.parametrize("control", CONTROLS, ids=lambda c: str(c["id"]))
def test_control_files_exist_and_are_consistent(control: dict[str, Any]) -> None:
    rego_path = POLICY_DIR / control["rego"]
    tests_path = POLICY_DIR / control["tests"]
    fixtures_path = POLICY_DIR / control["fixtures"]
    assert rego_path.is_file() and tests_path.is_file() and fixtures_path.is_file()

    rego_source = rego_path.read_text(encoding="utf-8")
    assert f'control_id := "{control["id"]}"' in rego_source
    assert f'severity := "{control["severity"]}"' in rego_source
    assert 'default result := "pass"' not in rego_source
    # Every declared unknown_if reason is a literal the rego can emit.
    for reason in control["unknown_if"]:
        assert reason in rego_source, f"{control['id']}: unknown_if not in rego: {reason!r}"


@pytest.mark.parametrize("control", CONTROLS, ids=lambda c: str(c["id"]))
def test_fixtures_carry_all_three_scenarios(control: dict[str, Any]) -> None:
    fixture = yaml.safe_load((POLICY_DIR / control["fixtures"]).read_text(encoding="utf-8"))
    key = Path(control["rego"]).stem
    scenarios = fixture[key]
    assert set(SCENARIOS) <= set(scenarios), f"{control['id']}: missing tri-state scenario"
    for scenario in SCENARIOS:
        assets = scenarios[scenario]["assets"]
        assert isinstance(assets, dict) and assets


def test_fixture_assets_validate_against_asset_schema() -> None:
    """Fixture documents are schema-valid asset documents (synthetic only)."""
    validator = DocumentValidator()
    checked = 0
    for fixture_file in sorted(FIXTURES_DIR.glob("*.yaml")):
        if fixture_file.name == "shared.yaml":
            continue
        fixture = yaml.safe_load(fixture_file.read_text(encoding="utf-8"))
        for _, scenarios in fixture.items():
            for scenario, payload in scenarios.items():
                for urn, document in payload["assets"].items():
                    assert document["id"] == urn
                    result = validator.validate_asset(
                        document, collector="fixture", raw_ref=f"{fixture_file.name}:{scenario}"
                    )
                    assert result is not None, f"invalid fixture asset {urn} in {fixture_file.name}"
                    checked += 1
    assert checked >= 39  # at least one asset per control per scenario


def test_controls_md_is_current() -> None:
    """Regenerating docs/CONTROLS.md must be a no-op (TC-42 / AK-03)."""
    generator = _load_script("generate_controls_md")
    rendered = generator.render()
    current = (REPO_ROOT / "docs" / "CONTROLS.md").read_text(encoding="utf-8")
    assert rendered == current, "docs/CONTROLS.md is out of date — regenerate it"


def test_capabilities_exclude_network_and_nondeterministic_builtins() -> None:
    capabilities = json.loads(CAPABILITIES_FILE.read_text(encoding="utf-8"))
    names = {builtin["name"] for builtin in capabilities["builtins"]}
    assert "http.send" not in names
    assert not any(name.startswith("net.") for name in names)
    for nondeterministic in ("opa.runtime", "time.now_ns", "rand.intn", "uuid.rfc4122"):
        assert nondeterministic not in names
    assert capabilities["allow_net"] == []
    # The builtins the pack actually needs stay available.
    assert {"time.parse_rfc3339_ns", "sprintf", "object.union"} <= names
