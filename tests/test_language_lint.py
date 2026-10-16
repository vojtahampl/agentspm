"""Tests for scripts/language_lint.py (AK-10).

Forbidden phrases are built by concatenation so this file stays clean under
the lint itself.
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from types import ModuleType

from .conftest import REPO_ROOT

SCRIPT = REPO_ROOT / "scripts" / "language_lint.py"


def _load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("language_lint", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses needs the module registered
    spec.loader.exec_module(module)
    return module


LINT = _load_module()


def test_en_overclaim_is_blocked() -> None:
    text = "The tool " + "ensures" + " compliance with NIS2.\n"
    violations = LINT.scan_text(text, "README.md")
    assert violations
    assert any("EN overclaim" in violation.message for violation in violations)


def test_tamper_phrase_is_blocked() -> None:
    text = "The audit chain is " + "tamper" + "-" + "proof" + ".\n"
    violations = LINT.scan_text(text, "docs/x.md")
    assert violations


def test_cs_overclaim_is_blocked() -> None:
    text = "Nástroj " + "zajišťuje" + " soulad s DORA.\n"
    violations = LINT.scan_text(text, "docs/x.md")
    assert violations
    assert any("CS overclaim" in violation.message for violation in violations)


def test_decision_records_are_excluded() -> None:
    text = "Historic record: " + "ensures" + " compliance wording kept verbatim.\n"
    assert LINT.is_excluded("docs/decisions/2026-01-01-example.md")
    assert LINT.scan_text(text, "docs/decisions/2026-01-01-example.md") == []


def test_compliant_language_passes() -> None:
    text = (
        "agentspm finds, documents, and maps findings to EU frameworks.\n"
        "The audit chain is tamper-evident.\n"
        "Mappings carry status verify until confirmed by a compliance role.\n"
    )
    assert LINT.scan_text(text, "README.md") == []


def test_repo_is_clean() -> None:
    result = subprocess.run(
        [sys.executable, str(SCRIPT)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
