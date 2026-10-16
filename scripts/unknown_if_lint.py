#!/usr/bin/env python3
"""unknown_if lint for the controls metadata.

Every control in ``policies/v0.1/controls.yaml`` must declare a non-empty
``unknown_if`` list: the conditions under which the control reports "unknown"
instead of "fail" (INV-02 — unknown never scores as fail). A control without
``unknown_if`` cannot distinguish "we do not know" from "it is wrong".

Exits 0 when the controls file does not exist yet (the policy pack arrives in
B4). Requires PyYAML, so run it via ``uv run`` (CI does).
"""

from __future__ import annotations

import sys
from pathlib import Path

CONTROLS_FILE = Path("policies/v0.1/controls.yaml")


def main() -> int:
    if not CONTROLS_FILE.is_file():
        print("unknown-if-lint: controls.yaml not present yet (arrives in B4) — nothing to lint.")
        return 0
    try:
        import yaml
    except ImportError:
        print("unknown-if-lint: PyYAML is required (run via `uv run`).", file=sys.stderr)
        return 1
    document = yaml.safe_load(CONTROLS_FILE.read_text(encoding="utf-8"))
    # controls.yaml is a top-level mapping with a 'controls' list (OPA rejects
    # top-level arrays when loading policies/v0.1/ as a data directory).
    controls = document.get("controls") if isinstance(document, dict) else document
    if not isinstance(controls, list):
        print(
            f"unknown-if-lint: {CONTROLS_FILE} must carry a list of controls "
            "(top-level mapping with a 'controls' key).",
            file=sys.stderr,
        )
        return 1
    violations: list[str] = []
    for index, control in enumerate(controls):
        if not isinstance(control, dict):
            violations.append(f"entry #{index}: not a mapping")
            continue
        control_id = control.get("id", f"entry #{index}")
        unknown_if = control.get("unknown_if")
        if not isinstance(unknown_if, list) or not unknown_if:
            violations.append(f"{control_id}: missing or empty unknown_if")
    if violations:
        print(f"unknown-if-lint: {len(violations)} finding(s):", file=sys.stderr)
        for violation in violations:
            print(f"  {violation}", file=sys.stderr)
        return 1
    print(f"unknown-if-lint: OK ({len(controls)} controls)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
