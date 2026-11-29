"""Structural checks for docs/LAB-VERIFICATION.md (the F2 runbook).

The runbook is an operator document; these tests pin the properties the
lab kit depends on: explicit --config on every pipeline command, all four
test agents present with EMPTY measured rows (rule: measured values are
never pre-filled), both spike D-1 items named, and the helper scripts
referenced.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from types import ModuleType

from .conftest import REPO_ROOT

DOC = REPO_ROOT / "docs" / "LAB-VERIFICATION.md"


def _load_identifier_scan() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "identifier_scan_doc_check", REPO_ROOT / "scripts" / "identifier_scan.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_doc_exists() -> None:
    assert DOC.is_file()


def test_every_pipeline_command_names_the_config() -> None:
    # Audit 2A1: no implicit config discovery — the runbook must model that.
    text = DOC.read_text(encoding="utf-8")
    for line in text.splitlines():
        if re.search(r"\bagentspm (doctor|scan|evaluate|report|export|purge)\b", line):
            assert "--config" in line, f"pipeline command without --config: {line!r}"


def test_matrix_has_all_agents_and_empty_measured_rows() -> None:
    text = DOC.read_text(encoding="utf-8")
    for agent in ("A", "B", "C", "D"):
        assert f"| **{agent}** expected |" in text, f"missing expected row for {agent}"
        measured = re.search(
            rf"^\| \*\*{agent}\*\* measured \|(?P<cells>.*)$", text, re.MULTILINE
        )
        assert measured is not None, f"missing measured row for {agent}"
        cells = measured.group("cells").split("|")
        assert all(
            cell.strip() == "" for cell in cells
        ), f"measured row for {agent} must stay empty until the lab run"


def test_spike_d1_items_are_called_out() -> None:
    text = DOC.read_text(encoding="utf-8")
    assert "SPIKE-0001 D-1" in text
    assert "SPIKE-0002 D-1" in text


def test_helper_scripts_are_referenced() -> None:
    text = DOC.read_text(encoding="utf-8")
    assert "scripts/lab_matrix.py" in text
    assert "scripts/check_redaction.py" in text


def test_doc_is_clean_under_identifier_scan() -> None:
    scan = _load_identifier_scan()
    text = DOC.read_text(encoding="utf-8")
    assert scan.scan_text(text, "docs/LAB-VERIFICATION.md") == []
