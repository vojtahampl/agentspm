#!/usr/bin/env python3
"""Default-pass lint for Rego policies — stdlib only.

A control must never default to "pass": an unmatched input has to end up as
"unknown" (fail-safe), never as a silent pass. This lint BLOCKS any
``default <var> := "pass"`` (or ``= "pass"``) in ``policies/**/*.rego``.

Exits 0 when policies/ does not exist yet (the policy pack arrives in B4).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

POLICIES_DIR = Path("policies")
DEFAULT_PASS_RE = re.compile(r"^\s*default\s+\w+\s*:?=\s*\"pass\"", re.MULTILINE)


def main() -> int:
    if not POLICIES_DIR.is_dir():
        print("default-pass-lint: policies/ not present yet (arrives in B4) — nothing to lint.")
        return 0
    violations: list[str] = []
    for rego in sorted(POLICIES_DIR.rglob("*.rego")):
        text = rego.read_text(encoding="utf-8", errors="replace")
        for match in DEFAULT_PASS_RE.finditer(text):
            lineno = text.count("\n", 0, match.start()) + 1
            violations.append(f"{rego}:{lineno}: default-to-pass is forbidden (use unknown)")
    if violations:
        print(f"default-pass-lint: {len(violations)} finding(s):", file=sys.stderr)
        for violation in violations:
            print(f"  {violation}", file=sys.stderr)
        return 1
    print("default-pass-lint: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
