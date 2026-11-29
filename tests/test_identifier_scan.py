"""Tests for scripts/identifier_scan.py (NFR-D1).

Violating samples are built by string concatenation so that this test file
itself stays clean under the scan.
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from types import ModuleType

from .conftest import REPO_ROOT

SCRIPT = REPO_ROOT / "scripts" / "identifier_scan.py"


def _load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("identifier_scan", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses needs the module registered
    spec.loader.exec_module(module)
    return module


SCAN = _load_module()


def test_clean_synthetic_text_passes() -> None:
    text = (
        "owner: alice.admin@example.com\n"
        "tenant: 11111111-1111-4111-8111-111111111111\n"
        "endpoint: https://mcp.contoso.com/api\n"
    )
    assert SCAN.scan_text(text, "clean.yaml") == []


def test_foreign_upn_is_blocked() -> None:
    text = "owner: " + "bob" + "@" + "realbank" + "." + "cz" + "\n"
    violations = SCAN.scan_text(text, "bad.yaml")
    assert violations
    assert any("e-mail/UPN" in violation.message for violation in violations)


def test_non_synthetic_guid_is_blocked() -> None:
    guid = "deadbeef-dead-4eef-8ead-" + "beefbeefbeef"
    violations = SCAN.scan_text(f"object_id: {guid}\n", "bad.yaml")
    assert violations
    assert any("synthetic constant" in violation.message for violation in violations)


def test_unlisted_domain_is_blocked() -> None:
    text = "url: https://" + "intranet" + "." + "somecorp" + "." + "com" + "/x\n"
    violations = SCAN.scan_text(text, "bad.yaml")
    assert violations
    assert any("allowlist" in violation.message for violation in violations)


def test_subdomains_of_allowed_domains_pass() -> None:
    text = "repo: gitlab.example.com/ai/x\nregistry: registry.example.com/mcp\n"
    assert SCAN.scan_text(text, "ok.yaml") == []


def test_exact_allowed_suffix_reference_passes() -> None:
    # The bare tenant-domain suffix is a detection *pattern* (referenced by
    # docs/LAB-VERIFICATION.md and scripts/check_redaction.py), not a tenant
    # identifier — exact match is allowed.
    text = "the redaction gate flags *.onmicrosoft.com hosts\n"
    assert SCAN.scan_text(text, "docs/LAB-VERIFICATION.md") == []


def test_tenant_subdomain_of_exact_allowed_suffix_is_blocked() -> None:
    # A concrete tenant default domain must keep failing the scan even though
    # the bare suffix is exact-allowed (built by concatenation so this test
    # file itself stays clean).
    host = "sometenant123" + "." + "onmicrosoft" + "." + "com"
    violations = SCAN.scan_text(f"upn domain: {host}\n", "bad.md")
    assert violations
    assert any("allowlist" in violation.message for violation in violations)


def test_synthetic_constants_are_documented() -> None:
    # 'documented synthetic constants' is a hard requirement: every allowed GUID
    # must appear in the module docstring.
    assert SCAN.__doc__ is not None
    for guid in SCAN.SYNTHETIC_GUIDS:
        assert guid in SCAN.__doc__


def test_repo_worktree_is_clean() -> None:
    result = subprocess.run(
        [sys.executable, str(SCRIPT)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
