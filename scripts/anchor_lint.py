#!/usr/bin/env python3
"""Regulatory anchor lint for the policy pack (GAP-DORA-01 / GAP-NIS-01).

The maps_to anchors in ``policies/v0.1/controls.yaml`` are owned by the
compliance assessment (run document 05c) and must never drift. This lint
BLOCKS, per the release gate:

* any DORA mapping citing bare Article 12 (backup/restore — the wrong anchor
  for audit logging; the correct anchors are DORA Art. 10 plus
  RTS (EU) 2024/1774 Art. 12),
* EGRESS-002 missing its corrected anchors (DORA Art. 10 + the RTS),
* any reference to the superseded Czech decree regime (the 82-slash-2018
  decree or its abbreviation) anywhere under policies/ or in docs/CONTROLS.md,
* ZoKB references that are not the framework-level
  "zákon č. 264/2025 Sb. (rámcově)" (no paragraph-level ZoKB references in
  v0.1),
* empty framework/ref, a status other than verify without complete
  confirmation metadata (confirmed_by/confirmed_at/legal_version), and AI-Act
  entries without role + applicability_date 2027-12-02.

Exits 0 when controls.yaml does not exist yet. Requires PyYAML, so run it via
``uv run`` (CI does).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

CONTROLS_FILE = Path("policies/v0.1/controls.yaml")
TEXT_SCAN_TARGETS = (Path("policies"), Path("docs/CONTROLS.md"))

# Written in self-non-matching form so this script passes its own text scan.
FORBIDDEN_TEXT_PATTERNS: tuple[tuple[str, str], ...] = (
    ("82/" + "2018", "superseded Czech decree (GAP-NIS-01)"),
    ("Vo" + "KB", "superseded Czech decree abbreviation (GAP-NIS-01)"),
)

# Bare article 12 of DORA itself ("cl."/"Art."/"Article" forms).
DORA_ART_12_RE = re.compile(r"(?:\bčl\.|\bArt(?:icle)?\.?)\s*12\b", re.IGNORECASE)
DORA_ART_10_RE = re.compile(r"(?:\bčl\.|\bArt(?:icle)?\.?)\s*10\b", re.IGNORECASE)
RTS_2024_1774 = "2024/1774"

ZOKB_REQUIRED_REF = "zákon č. 264/2025 Sb. (rámcově)"
AI_ACT_APPLICABILITY_DATE = "2027-12-02"
AI_ACT_ROLES = {"provider", "deployer"}


def load_controls() -> list[dict[str, Any]]:
    import yaml

    document = yaml.safe_load(CONTROLS_FILE.read_text(encoding="utf-8"))
    controls = document.get("controls") if isinstance(document, dict) else document
    if not isinstance(controls, list):
        raise ValueError("controls.yaml must carry a list under the 'controls' key")
    return controls


def check_entry(control_id: str, entry: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    where = f"{control_id} maps_to"
    framework = entry.get("framework")
    ref = entry.get("ref")
    if not isinstance(framework, str) or not framework.strip():
        violations.append(f"{where}: empty framework")
        return violations
    if not isinstance(ref, str) or not ref.strip():
        violations.append(f"{where} ({framework}): empty ref (GAP-NIS-01: no empty anchors)")
        return violations

    status = entry.get("status")
    if status != "verify":
        confirmation = tuple(
            entry.get(field) for field in ("confirmed_by", "confirmed_at", "legal_version")
        )
        if status != "confirmed" or not all(isinstance(v, str) and v.strip() for v in confirmation):
            violations.append(
                f"{where} ({framework} {ref}): status must be 'verify', or 'confirmed' "
                "with confirmed_by/confirmed_at/legal_version filled"
            )

    if framework == "DORA" and DORA_ART_12_RE.search(ref) and RTS_2024_1774 not in ref:
        violations.append(
            f"{where}: bare DORA Article 12 is forbidden (backup/restore, not logging; "
            "GAP-DORA-01 — use DORA Art. 10 + RTS (EU) 2024/1774 Art. 12)"
        )

    if framework == "ZoKB":
        if ref != ZOKB_REQUIRED_REF:
            violations.append(
                f"{where}: ZoKB ref must be exactly {ZOKB_REQUIRED_REF!r} "
                "(framework-level only in v0.1, GAP-NIS-01)"
            )
        if "§" in ref:
            violations.append(f"{where}: paragraph-level ZoKB reference is forbidden in v0.1")

    if framework == "AI-Act":
        if entry.get("applicability_date") != AI_ACT_APPLICABILITY_DATE:
            violations.append(
                f"{where} ({ref}): AI-Act entry must carry applicability_date "
                f"{AI_ACT_APPLICABILITY_DATE} (Annex III high-risk obligations)"
            )
        if entry.get("role") not in AI_ACT_ROLES:
            violations.append(f"{where} ({ref}): AI-Act entry must carry role provider|deployer")
    return violations


def check_egress_002(control: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    dora_refs = [
        str(entry.get("ref", ""))
        for entry in control.get("maps_to", [])
        if entry.get("framework") == "DORA"
    ]
    if not any(DORA_ART_10_RE.search(ref) and RTS_2024_1774 not in ref for ref in dora_refs):
        violations.append("EGRESS-002: missing the corrected DORA Art. 10 anchor (GAP-DORA-01)")
    if not any(RTS_2024_1774 in ref and DORA_ART_12_RE.search(ref) for ref in dora_refs):
        violations.append(
            "EGRESS-002: missing the RTS (EU) 2024/1774 Art. 12 logging anchor (GAP-DORA-01)"
        )
    return violations


def scan_texts() -> list[str]:
    violations: list[str] = []
    files: list[Path] = []
    for target in TEXT_SCAN_TARGETS:
        if target.is_file():
            files.append(target)
        elif target.is_dir():
            files.extend(sorted(p for p in target.rglob("*") if p.is_file()))
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            for needle, label in FORBIDDEN_TEXT_PATTERNS:
                if needle in line:
                    violations.append(f"{path}:{lineno}: forbidden reference {needle!r} ({label})")
    return violations


def run() -> list[str]:
    violations: list[str] = []
    controls = load_controls()
    for control in controls:
        control_id = str(control.get("id", "<missing id>"))
        maps_to = control.get("maps_to")
        if not isinstance(maps_to, list) or not maps_to:
            violations.append(f"{control_id}: missing or empty maps_to")
            continue
        for entry in maps_to:
            if not isinstance(entry, dict):
                violations.append(f"{control_id} maps_to: entry is not a mapping")
                continue
            violations.extend(check_entry(control_id, entry))
        if control_id == "EGRESS-002":
            violations.extend(check_egress_002(control))
    violations.extend(scan_texts())
    return violations


def main() -> int:
    if not CONTROLS_FILE.is_file():
        print("anchor-lint: controls.yaml not present yet — nothing to lint.")
        return 0
    violations = run()
    if violations:
        print(f"anchor-lint: {len(violations)} finding(s):", file=sys.stderr)
        for violation in violations:
            print(f"  {violation}", file=sys.stderr)
        return 1
    print("anchor-lint: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
