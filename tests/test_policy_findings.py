"""Contract tests: rego output validates against findings.schema.json.

For every control and every tri-state fixture scenario, this suite runs the
pinned OPA binary (``opa eval`` with the pack's capabilities file) over the
shared synthetic fixtures and asserts that

* each emitted finding is valid against findings.schema.json AND the Pydantic
  Finding model (via DocumentValidator — the policy -> reporter contract),
* the scenario yields exactly the expected tri-state result (pass_case ->
  pass, fail_case -> fail, unknown_case -> unknown; INV-02: an unknown fixture
  must NEVER yield fail),
* every unknown finding carries its unknown_if justification, drawn verbatim
  from the control's declared unknown_if list,
* severity and control_id match controls.yaml.

OPA discovery: $OPA_BIN, then PATH, then ~/.local/bin/opa. CI provides the
pinned binary via OPA_BIN; locally the suite skips with a clear reason when no
binary is available.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import pytest
import yaml

from agentspm.validate import DocumentValidator

from .conftest import REPO_ROOT

POLICY_DIR = REPO_ROOT / "policies" / "v0.1"
REGO_DIR = POLICY_DIR / "rego"
CAPABILITIES = POLICY_DIR / "capabilities.json"
FIXTURES_DIR = POLICY_DIR / "fixtures"

SCENARIOS = {"pass_case": "pass", "fail_case": "fail", "unknown_case": "unknown"}


def _find_opa() -> str | None:
    candidate = os.environ.get("OPA_BIN")
    if candidate and Path(candidate).is_file():
        return candidate
    on_path = shutil.which("opa")
    if on_path:
        return on_path
    local = Path.home() / ".local" / "bin" / "opa"
    if local.is_file():
        return str(local)
    return None


OPA = _find_opa()
pytestmark = pytest.mark.skipif(
    OPA is None, reason="opa binary not found (set OPA_BIN; CI pins and provides it)"
)


def _load_yaml(path: Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


SHARED = _load_yaml(FIXTURES_DIR / "shared.yaml")
CONTROLS = {c["id"]: c for c in _load_yaml(POLICY_DIR / "controls.yaml")["controls"]}
PACKAGES = {control_id: Path(c["rego"]).stem for control_id, c in CONTROLS.items()}

CASES = [
    (control_id, scenario)
    for control_id in CONTROLS
    for scenario in SCENARIOS
]


def _eval_findings(query: str, assets: dict[str, Any]) -> list[dict[str, Any]]:
    data_doc = {"assets": assets, "scan": SHARED["scan"], "config": SHARED["config"]}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        json.dump(data_doc, handle)
        data_file = handle.name
    try:
        completed = subprocess.run(  # fixed argv, pinned binary — no shell
            [
                str(OPA),
                "eval",
                "--format",
                "json",
                "--capabilities",
                str(CAPABILITIES),
                "-d",
                str(REGO_DIR),
                "-d",
                data_file,
                query,
            ],
            check=True,
            capture_output=True,
            text=True,
        )
    finally:
        os.unlink(data_file)
    payload = json.loads(completed.stdout)
    value = payload["result"][0]["expressions"][0]["value"]
    assert isinstance(value, list)
    return value


@pytest.mark.parametrize(("control_id", "scenario"), CASES, ids=lambda v: str(v))
def test_finding_contract_per_scenario(control_id: str, scenario: str) -> None:
    package = PACKAGES[control_id]
    fixture = _load_yaml(FIXTURES_DIR / f"{package}.yaml")[package][scenario]
    findings = _eval_findings(
        f"data.agentspm.controls.{package}.findings", fixture["assets"]
    )
    assert len(findings) == 1, f"{control_id}/{scenario}: expected exactly one finding"
    finding = findings[0]

    validator = DocumentValidator()
    assert validator.validate_finding(finding) is not None, (
        f"{control_id}/{scenario}: finding violates findings.schema.json: {finding}"
    )

    expected = SCENARIOS[scenario]
    assert finding["result"] == expected
    assert finding["control_id"] == control_id
    assert finding["severity"] == CONTROLS[control_id]["severity"]
    assert finding["scan_id"] == SHARED["scan"]["scan_id"]
    assert finding["policy_pack_version"] == SHARED["scan"]["policy_pack_version"]

    if expected == "unknown":
        assert finding["evidence"]["unknown_if"], "an unknown finding must justify itself (INV-02)"
    if "unknown_if" in finding["evidence"]:
        # fail findings may document remaining data gaps (provable violation
        # wins over unknown — e.g. DATA-003 with one attribute still null);
        # every emitted reason must be declared in controls.yaml.
        declared = set(CONTROLS[control_id]["unknown_if"])
        assert set(finding["evidence"]["unknown_if"]) <= declared, (
            f"{control_id}: rego emitted an unknown_if reason missing from controls.yaml"
        )
    if expected == "pass":
        assert "unknown_if" not in finding["evidence"]


def test_main_aggregation_emits_schema_valid_findings_only() -> None:
    assets: dict[str, Any] = {}
    for package in PACKAGES.values():
        fixture = _load_yaml(FIXTURES_DIR / f"{package}.yaml")[package]
        for scenario in SCENARIOS:
            assets.update(fixture[scenario]["assets"])
    findings = _eval_findings("data.agentspm.main.findings", assets)
    assert len(findings) >= 39
    validator = DocumentValidator()
    for finding in findings:
        assert validator.validate_finding(finding) is not None
    emitted_controls = {finding["control_id"] for finding in findings}
    assert emitted_controls == set(CONTROLS)
