#!/usr/bin/env python3
"""Redaction gate for lab outputs (docs/LAB-VERIFICATION.md) — stdlib only.

Checks that a file prepared for sharing OUTSIDE the lab tenant (reports,
matrices, checklist notes) no longer carries tenant-identifying material.
Exit 1 on any finding, so the gate can sit in a pipeline.

Flagged:

* **GUIDs** — any GUID that is not one of the documented synthetic
  constants of ``scripts/identifier_scan.py`` (real object/tenant/app ids
  must be mapped to those constants or to agent labels before sharing);
  ``--allow-guid`` whitelists additional values deliberately.
* **e-mail / UPN addresses** whose domain is not an allowed synthetic
  domain (``example.com/.org/.net``, ``*.test``, ``*.invalid``).
* **Tenant domains** — any ``*.onmicrosoft.com`` host is always flagged
  (that suffix exists only as a tenant default domain), and further known
  tenant domains (vanity domains, Dataverse hosts) can be named with
  ``--tenant-domain``.
* **Any other domain** not on the allowlist (default-deny, like
  ``identifier_scan.py``): extend deliberately with ``--allow-domain``.

This is a one-way gate on OUTPUT files. It does not redact anything itself
and never modifies its input.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

#: Documented synthetic constants (scripts/identifier_scan.py) — the only
#: GUIDs a correctly redacted output may still contain.
SYNTHETIC_GUIDS: frozenset[str] = frozenset(
    {
        "11111111-1111-4111-8111-111111111111",
        "22222222-2222-4222-8222-222222222222",
        "33333333-3333-4333-8333-333333333333",
        "44444444-4444-4444-8444-444444444444",
        "00000000-0000-0000-0000-000000000000",
    }
)

#: Default allowlist for domains in redacted output: synthetic only.
DEFAULT_ALLOWED_DOMAINS: tuple[str, ...] = (
    "example.com",
    "example.org",
    "example.net",
)

#: Allowed reserved TLDs (RFC 2606/6761): anything under them is synthetic.
ALLOWED_TLDS: tuple[str, ...] = ("test", "invalid")

#: The suffix every Entra tenant default domain hangs under. Flagged always.
TENANT_DOMAIN_SUFFIXES: tuple[str, ...] = ("onmicrosoft.com",)

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
GUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
# Same curated TLD set as identifier_scan.py (broad enough for real
# organizational domains, pruned of code-identifier collisions), extended
# with the reserved synthetic TLDs so allowlisted .test/.invalid names are
# recognized as domains at all.
DOMAIN_RE = re.compile(
    r"\b((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+"
    r"(?:com|org|net|io|cz|sk|eu|ai|app|cloud|online|biz|test|invalid))\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Violation:
    path: str
    line: int
    message: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.message}"


def _normalize(domain: str) -> str:
    return domain.lower().rstrip(".")


def _matches(domain: str, entries: tuple[str, ...]) -> bool:
    domain = _normalize(domain)
    return any(
        domain == entry or domain.endswith("." + entry) for entry in entries
    )


def _domain_allowed(domain: str, allowed_domains: tuple[str, ...]) -> bool:
    domain = _normalize(domain)
    if domain.rsplit(".", 1)[-1] in ALLOWED_TLDS:
        return True
    return _matches(domain, allowed_domains)


def scan_text(
    text: str,
    path: str,
    *,
    allowed_domains: tuple[str, ...] = DEFAULT_ALLOWED_DOMAINS,
    allowed_guids: frozenset[str] = SYNTHETIC_GUIDS,
    tenant_domains: tuple[str, ...] = (),
) -> list[Violation]:
    """Scan one text for unredacted identifiers; return the violations."""
    tenant_suffixes = TENANT_DOMAIN_SUFFIXES + tenant_domains
    violations: list[Violation] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for match in GUID_RE.finditer(line):
            if match.group(0).lower() not in allowed_guids:
                violations.append(
                    Violation(
                        path,
                        lineno,
                        f"unredacted GUID: {match.group(0)} (map it to a "
                        "documented synthetic constant or an agent label)",
                    )
                )
        for match in EMAIL_RE.finditer(line):
            if not _domain_allowed(match.group(1), allowed_domains):
                violations.append(
                    Violation(
                        path,
                        lineno,
                        f"unredacted e-mail/UPN: {match.group(0)}",
                    )
                )
        for match in DOMAIN_RE.finditer(line):
            domain = match.group(1)
            if _matches(domain, tenant_suffixes):
                violations.append(
                    Violation(
                        path,
                        lineno,
                        f"tenant domain: {domain} (replace with example.com)",
                    )
                )
            elif not _domain_allowed(domain, allowed_domains):
                violations.append(
                    Violation(
                        path,
                        lineno,
                        f"domain outside the redaction allowlist: {domain}",
                    )
                )
    return violations


def scan_file(
    path: Path,
    *,
    allowed_domains: tuple[str, ...],
    allowed_guids: frozenset[str],
    tenant_domains: tuple[str, ...],
) -> list[Violation]:
    data = path.read_bytes()
    if b"\0" in data[:8192]:
        return [Violation(str(path), 0, "binary file — cannot verify redaction")]
    return scan_text(
        data.decode("utf-8", errors="replace"),
        str(path),
        allowed_domains=allowed_domains,
        allowed_guids=allowed_guids,
        tenant_domains=tenant_domains,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", type=Path, help="files to verify")
    parser.add_argument(
        "--allow-domain",
        action="append",
        default=[],
        metavar="DOMAIN",
        help="additionally allowed domain (incl. subdomains); repeatable",
    )
    parser.add_argument(
        "--allow-guid",
        action="append",
        default=[],
        metavar="GUID",
        help="additionally allowed GUID value; repeatable",
    )
    parser.add_argument(
        "--tenant-domain",
        action="append",
        default=[],
        metavar="DOMAIN",
        help="known tenant domain that must NOT appear (incl. subdomains); "
        "repeatable",
    )
    args = parser.parse_args(argv)

    allowed_domains = DEFAULT_ALLOWED_DOMAINS + tuple(
        _normalize(d) for d in args.allow_domain
    )
    allowed_guids = SYNTHETIC_GUIDS | {g.lower() for g in args.allow_guid}
    tenant_domains = tuple(_normalize(d) for d in args.tenant_domain)

    violations: list[Violation] = []
    for path in args.files:
        if not path.is_file():
            print(f"check-redaction: no such file: {path}", file=sys.stderr)
            return 2
        violations.extend(
            scan_file(
                path,
                allowed_domains=allowed_domains,
                allowed_guids=allowed_guids,
                tenant_domains=tenant_domains,
            )
        )

    if violations:
        print(
            f"check-redaction: {len(violations)} finding(s):", file=sys.stderr
        )
        for violation in violations:
            print(f"  {violation}", file=sys.stderr)
        return 1
    print(f"check-redaction: OK ({len(args.files)} file(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
