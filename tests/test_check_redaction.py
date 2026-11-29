"""Tests for scripts/check_redaction.py (the lab-output redaction gate).

Violating samples are built by string concatenation so that this test file
itself stays clean under scripts/identifier_scan.py.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

from .conftest import REPO_ROOT

SCRIPT = REPO_ROOT / "scripts" / "check_redaction.py"


def _load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_redaction", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses needs the module registered
    spec.loader.exec_module(module)
    return module


GATE = _load_module()

# Concatenated building blocks for deliberately "unredacted" samples.
REAL_GUID = "deadbeef-dead-4eef-8ead-" + "beefbeefbeef"
TENANT_HOST = "sometenant123" + "." + "onmicrosoft" + "." + "com"
DATAVERSE_HOST = "sometenant123" + ".crm4." + "dynamics" + "." + "com"
REAL_UPN = "maker" + "@" + "realcorp" + "." + "cz"


def test_clean_redacted_output_passes() -> None:
    text = (
        "agent A: agentspm:agent:contoso-lab:aid-33333333-3333-4333-8333-333333333333\n"
        "owner: user-a1b2@example.com\n"
        "environment: lab-default (url redacted to env.example.com)\n"
    )
    assert (
        GATE.scan_text(
            text, "report.md", allowed_domains=("example.com", "contoso.com")
        )
        == []
    )


def test_reserved_tlds_are_synthetic() -> None:
    text = "tenant: lab.test\nhost: dataverse.invalid\n"
    assert GATE.scan_text(text, "report.md") == []


def test_unredacted_guid_fails() -> None:
    violations = GATE.scan_text(f"object_id: {REAL_GUID}\n", "report.json")
    assert violations
    assert any("unredacted GUID" in violation.message for violation in violations)


def test_tenant_default_domain_fails() -> None:
    violations = GATE.scan_text(f"upn domain: {TENANT_HOST}\n", "report.md")
    assert violations
    assert any("tenant domain" in violation.message for violation in violations)


def test_extra_tenant_domain_parameter_fails_subdomains() -> None:
    violations = GATE.scan_text(
        f"environment url: https://{DATAVERSE_HOST}/api\n",
        "report.md",
        tenant_domains=("dynamics" + "." + "com",),
    )
    assert violations
    assert any("tenant domain" in violation.message for violation in violations)


def test_unlisted_domain_and_email_fail() -> None:
    violations = GATE.scan_text(f"maker: {REAL_UPN}\n", "report.md")
    messages = "\n".join(violation.message for violation in violations)
    assert "unredacted e-mail/UPN" in messages


def test_allow_domain_parameter_is_honored() -> None:
    host = "wiki" + "." + "somecorp" + "." + "com"
    assert GATE.scan_text(
        f"see {host}\n",
        "notes.md",
        allowed_domains=(*GATE.DEFAULT_ALLOWED_DOMAINS, "somecorp" + "." + "com"),
    ) == []


def test_main_exit_codes(tmp_path: Path) -> None:
    clean = tmp_path / "clean.md"
    clean.write_text("agent B: no identity yet (expected)\n", encoding="utf-8")
    dirty = tmp_path / "dirty.md"
    dirty.write_text(f"tenant: {REAL_GUID}\n", encoding="utf-8")

    assert GATE.main([str(clean)]) == 0
    assert GATE.main([str(dirty)]) == 1
    assert GATE.main([str(dirty), "--allow-guid", REAL_GUID]) == 0
    assert GATE.main([str(tmp_path / "missing.md")]) == 2


def test_binary_file_is_refused(tmp_path: Path) -> None:
    blob = tmp_path / "report.bin"
    blob.write_bytes(b"\x00\x01\x02")
    assert GATE.main([str(blob)]) == 1
