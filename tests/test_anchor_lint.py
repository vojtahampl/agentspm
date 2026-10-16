"""Self-tests for scripts/anchor_lint.py (TC-41: seeded forbidden anchors turn
the lint red; the real controls.yaml stays green — covered in
test_policy_pack).

Forbidden text samples are built by concatenation so this file itself stays
clean under the text scan.
"""

from __future__ import annotations

import importlib.util
import sys
from types import ModuleType

from .conftest import REPO_ROOT

SCRIPT = REPO_ROOT / "scripts" / "anchor_lint.py"


def _load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("anchor_lint", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


LINT = _load_module()


def _verify_entry(framework: str, ref: str, **extra: object) -> dict[str, object]:
    return {
        "framework": framework,
        "ref": ref,
        "status": "verify",
        "confirmed_by": None,
        "confirmed_at": None,
        "legal_version": None,
        **extra,
    }


def test_bare_dora_article_12_is_blocked() -> None:
    violations = LINT.check_entry("EGRESS-002", _verify_entry("DORA", "Art. 12"))
    assert any("GAP-DORA-01" in violation for violation in violations)


def test_czech_form_of_bare_dora_article_12_is_blocked() -> None:
    violations = LINT.check_entry("EGRESS-002", _verify_entry("DORA", "čl. 12"))
    assert any("GAP-DORA-01" in violation for violation in violations)


def test_rts_2024_1774_article_12_is_allowed() -> None:
    entry = _verify_entry("DORA", "RTS (EU) 2024/1774, Art. 12")
    assert LINT.check_entry("EGRESS-002", entry) == []


def test_empty_ref_is_blocked() -> None:
    violations = LINT.check_entry("EGRESS-002", _verify_entry("ZoKB", ""))
    assert any("empty ref" in violation for violation in violations)


def test_paragraph_level_zokb_is_blocked() -> None:
    violations = LINT.check_entry("DATA-002", _verify_entry("ZoKB", "zákon č. 264/2025 Sb., § 5"))
    assert violations  # not the framework-level ref, and carries a paragraph


def test_zokb_must_use_framework_level_ref() -> None:
    entry = _verify_entry("ZoKB", "zákon č. 264/2025 Sb. (rámcově)")
    assert LINT.check_entry("DATA-002", entry) == []


def test_superseded_decree_reference_is_blocked_in_text_scan() -> None:
    needle = "82/" + "2018"
    line = f"maps_to decree {needle}"
    hits = [
        label
        for pattern, label in LINT.FORBIDDEN_TEXT_PATTERNS
        if pattern in line
    ]
    assert hits, "text scan must flag the superseded decree"


def test_unconfirmed_status_requires_metadata() -> None:
    entry = _verify_entry("NIS2", "Art. 21(2)(i)")
    entry["status"] = "confirmed"  # but confirmation fields stay empty
    violations = LINT.check_entry("INV-001", entry)
    assert any("confirmed_by" in violation for violation in violations)


def test_ai_act_entry_requires_role_and_date() -> None:
    violations = LINT.check_entry("ID-002", _verify_entry("AI-Act", "Art. 14"))
    assert any("applicability_date" in violation for violation in violations)
    assert any("role" in violation for violation in violations)


def test_egress_002_requires_corrected_anchor_pair() -> None:
    control = {
        "id": "EGRESS-002",
        "maps_to": [_verify_entry("DORA", "Art. 10")],
    }
    violations = LINT.check_egress_002(control)
    assert any("RTS (EU) 2024/1774" in violation for violation in violations)
