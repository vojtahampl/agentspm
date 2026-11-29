#!/usr/bin/env python3
"""Real-identifier scan (NFR-D1, INV-10) — stdlib only, BLOCK on any finding.

Nothing that identifies a real tenant, person, or organization may ever enter
this repository or its git history. The scan BLOCKS on:

* e-mail/UPN addresses outside the allowed synthetic domains,
* GUIDs that are not one of the documented synthetic constants below,
* any domain name not on the reviewed allowlist (DEFAULT-DENY: a new
  legitimate infrastructure domain must be added to ALLOWED_DOMAINS via a
  reviewed commit).

Documented synthetic constants — the ONLY GUIDs allowed in this repository:

===========  ========================================
tenant id    11111111-1111-4111-8111-111111111111
client id    22222222-2222-4222-8222-222222222222
object id    33333333-3333-4333-8333-333333333333
scan id      44444444-4444-4444-8444-444444444444
nil UUID     00000000-0000-0000-0000-000000000000
===========  ========================================

Allowed e-mail/UPN domains: example.com / example.org / example.net,
contoso.com, and gserviceaccount.com (GCP service-account infrastructure),
including subdomains.

Modes:
  (default)   scan the git worktree (tracked files; falls back to a directory
              walk when git is unavailable)
  --staged    scan staged content (used by .githooks/pre-commit)
  --history   scan every blob reachable from any ref (used by CI)
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

SYNTHETIC_GUIDS = frozenset(
    {
        "11111111-1111-4111-8111-111111111111",
        "22222222-2222-4222-8222-222222222222",
        "33333333-3333-4333-8333-333333333333",
        "44444444-4444-4444-8444-444444444444",
        "00000000-0000-0000-0000-000000000000",
    }
)

ALLOWED_EMAIL_DOMAINS: tuple[str, ...] = (
    "example.com",
    "example.org",
    "example.net",
    "contoso.com",
    # Google Cloud service-account e-mail domain
    # (<name>@<project>.iam.gserviceaccount.com) referenced by the gcp-vertex
    # collector (ADR-0005). Tenant-agnostic service infrastructure, the GCP
    # analog of the dynamics.com Dataverse shape below: the project segment is
    # the tenant identifier and never a concrete customer project in-repo —
    # fixtures use the canonical synthetic `contoso` org and Google's own
    # managed `gcp-sa-*` service-agent names.
    "gserviceaccount.com",
)

# DEFAULT-DENY domain policy. Non-synthetic entries below are infrastructure
# referenced by CI and the dependency lockfile; extend only via reviewed commit.
ALLOWED_DOMAINS: tuple[str, ...] = (
    *ALLOWED_EMAIL_DOMAINS,
    "pypi.org",
    "files.pythonhosted.org",
    "openpolicyagent.org",
    "json-schema.org",
    # W3C SVG/XML namespace URI (xmlns="http://www.w3.org/2000/svg") in the
    # README architecture diagrams (docs/img/*.svg) — a standards namespace
    # host, not an organization identifier.
    "w3.org",
    "github.com",
    "githubusercontent.com",
    # Microsoft Graph / Entra token endpoints: tenant-agnostic service
    # infrastructure used by the entra collector (B7), never a tenant
    # identifier. Tenant/client IDs themselves stay GUID-gated above.
    "microsoft.com",
    "microsoftonline.com",
    # SARIF 2.1.0 $schema URI in the reporter (B8) — the OASIS standards
    # body host, not an organization identifier.
    "oasis-open.org",
    # Canonical Apache-2.0 license text (LICENSE, B9) references the ASF
    # license URL — a standards/license host, not an organization identifier.
    "apache.org",
    # UBI9 base image registry host in the Containerfile (B10) — product
    # infrastructure, not an organization identifier.
    "redhat.com",
    # Kubernetes recommended-label namespace (app.kubernetes.io/...) in the
    # CronJob reference manifest (B10) — a label prefix, not a domain of any
    # organization.
    "kubernetes.io",
    # CHANGELOG.md format/versioning references (publication wave,
    # 2026-11-11) — documentation-standard hosts, not organization
    # identifiers.
    "keepachangelog.com",
    "peps.python.org",
    # Sigstore keyless signing (P4): Fulcio/Rekor service hosts and the
    # GitHub OIDC issuer referenced by release.yml and the verification
    # docs — service infrastructure, never a tenant identifier.
    "sigstore.dev",
    "creativecommons.org",
    # Go module path of the vulnerable dependency documented in .trivyignore
    # (CVE pointer, not an organization identifier).
    "golang.org",
    # Power Platform API host used by the power-platform collector
    # (ADR-0007) and SPIKE-0002 — tenant-agnostic service infrastructure,
    # never a tenant identifier (tenant-specific Dataverse URLs come only
    # from configuration).
    "powerplatform.com",
    # Dataverse instance URL *shape* (`<org>.crm<N>.dynamics.com`)
    # documented in SPIKE-0002 and the example config comment — the shape
    # is Microsoft service infrastructure; concrete org hosts never appear
    # in the repository.
    "dynamics.com",
    # Google Cloud Vertex AI API host (`<region>-aiplatform.googleapis.com`)
    # used by the gcp-vertex collector (ADR-0005) — regional service
    # infrastructure, never a tenant identifier; the GCP analog of
    # microsoft.com / powerplatform.com above.
    "googleapis.com",
)

# EXACT matches only — subdomains stay BLOCKED. `onmicrosoft.com` is the
# Microsoft-owned suffix of every tenant's default domain: the bare suffix is
# referenced as a *detection pattern* by docs/LAB-VERIFICATION.md and
# scripts/check_redaction.py, while any concrete `<tenant>.onmicrosoft.com`
# host IS a tenant identifier and must keep failing this scan. That is why
# this entry must never move into ALLOWED_DOMAINS (which allows subdomains).
ALLOWED_EXACT_DOMAINS: frozenset[str] = frozenset({"onmicrosoft.com"})

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
GUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
# TLD set is curated: broad enough to catch real organizational domains,
# pruned of TLDs that collide with code identifiers ('dev' -> package.dev-...,
# 'info' -> log.info, 'co' -> x.copy residues).
DOMAIN_RE = re.compile(
    r"\b((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+"
    r"(?:com|org|net|io|cz|sk|eu|ai|app|cloud|online|biz))\b",
    re.IGNORECASE,
)

SKIP_DIR_PARTS = {
    ".git",
    ".venv",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    "evidence-store",
    "node_modules",
}
SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".woff", ".woff2", ".zip"}


@dataclass(frozen=True)
class Violation:
    path: str
    line: int
    message: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.message}"


def _domain_allowed(domain: str, allowlist: tuple[str, ...]) -> bool:
    domain = domain.lower().rstrip(".")
    return any(domain == entry or domain.endswith("." + entry) for entry in allowlist)


def scan_text(text: str, path: str) -> list[Violation]:
    """Scan one text for real identifiers; return the violations found."""
    violations: list[Violation] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for match in EMAIL_RE.finditer(line):
            if not _domain_allowed(match.group(1), ALLOWED_EMAIL_DOMAINS):
                message = f"e-mail/UPN outside synthetic domains: {match.group(0)}"
                violations.append(Violation(path, lineno, message))
        for match in GUID_RE.finditer(line):
            if match.group(0).lower() not in SYNTHETIC_GUIDS:
                message = f"GUID is not a documented synthetic constant: {match.group(0)}"
                violations.append(Violation(path, lineno, message))
        for match in DOMAIN_RE.finditer(line):
            domain = match.group(1).lower().rstrip(".")
            if domain in ALLOWED_EXACT_DOMAINS:
                continue  # the bare suffix only; subdomains fall through below
            if not _domain_allowed(match.group(1), ALLOWED_DOMAINS):
                message = f"domain not on the reviewed allowlist: {match.group(1)}"
                violations.append(Violation(path, lineno, message))
    return violations


def _run_git(args: list[str]) -> str:
    return subprocess.run(
        ["git", *args], check=True, capture_output=True, text=True
    ).stdout


def _run_git_bytes(args: list[str]) -> bytes:
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def _is_scannable(path: Path) -> bool:
    if path.suffix.lower() in SKIP_SUFFIXES:
        return False
    return not any(part in SKIP_DIR_PARTS for part in path.parts)


def _decode(data: bytes) -> str | None:
    if b"\0" in data[:8192]:
        return None  # binary
    return data.decode("utf-8", errors="replace")


def _worktree_files() -> list[Path]:
    try:
        output = _run_git(["ls-files", "-z"])
        files = [Path(p) for p in output.split("\0") if p]
    except (subprocess.CalledProcessError, FileNotFoundError):
        files = [p.relative_to(Path.cwd()) for p in Path.cwd().rglob("*") if p.is_file()]
    return [p for p in files if _is_scannable(p)]


def scan_worktree() -> list[Violation]:
    violations: list[Violation] = []
    for path in _worktree_files():
        if not path.is_file():
            continue
        text = _decode(path.read_bytes())
        if text is not None:
            violations.extend(scan_text(text, str(path)))
    return violations


def scan_staged() -> list[Violation]:
    violations: list[Violation] = []
    output = _run_git(["diff", "--cached", "--name-only", "--diff-filter=ACM", "-z"])
    for name in output.split("\0"):
        if not name or not _is_scannable(Path(name)):
            continue
        try:
            data = _run_git_bytes(["show", f":{name}"])
        except subprocess.CalledProcessError:
            continue
        text = _decode(data)
        if text is not None:
            violations.extend(scan_text(text, name))
    return violations


def scan_history() -> list[Violation]:
    """Scan every blob reachable from any ref (full-history guarantee)."""
    violations: list[Violation] = []
    seen: set[str] = set()
    try:
        listing = _run_git(["rev-list", "--objects", "--all"])
    except subprocess.CalledProcessError:
        return violations  # no commits yet
    for entry in listing.splitlines():
        sha, _, path = entry.partition(" ")
        if not path or sha in seen or not _is_scannable(Path(path)):
            continue
        seen.add(sha)
        if _run_git(["cat-file", "-t", sha]).strip() != "blob":
            continue
        text = _decode(_run_git_bytes(["cat-file", "blob", sha]))
        if text is not None:
            violations.extend(scan_text(text, f"{path}@{sha[:12]}"))
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--staged", action="store_true", help="scan staged content (pre-commit)")
    mode.add_argument("--history", action="store_true", help="scan all blobs in git history")
    args = parser.parse_args(argv)

    if args.staged:
        violations, label = scan_staged(), "staged content"
    elif args.history:
        violations, label = scan_history(), "git history (all refs)"
    else:
        violations, label = scan_worktree(), "worktree"

    if violations:
        print(f"identifier-scan: {len(violations)} finding(s) in {label}:", file=sys.stderr)
        for violation in violations:
            print(f"  {violation}", file=sys.stderr)
        return 1
    print(f"identifier-scan: OK ({label})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
