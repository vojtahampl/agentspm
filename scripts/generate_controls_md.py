#!/usr/bin/env python3
"""Generate docs/CONTROLS.md from policies/v0.1/controls.yaml.

docs/CONTROLS.md is a GENERATED file: edit controls.yaml and regenerate.
CI (and the pre-push hook) run ``--check`` to verify the committed file is
current (regenerate + diff, TC-42/AK-03).

Run via ``uv run python scripts/generate_controls_md.py`` (needs PyYAML).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTROLS_FILE = REPO_ROOT / "policies" / "v0.1" / "controls.yaml"
OUTPUT_FILE = REPO_ROOT / "docs" / "CONTROLS.md"

PREAMBLE = """\
# agentspm policy pack v0.1 — controls

> GENERATED FILE — do not edit by hand. Source of truth:
> `policies/v0.1/controls.yaml`; regenerate with
> `uv run python scripts/generate_controls_md.py`. CI fails when this file is
> out of date.

## How to read the framework mappings

- **Not a legal opinion.** The `maps_to` anchors are working references for
  the deploying organization's own assessment. Every mapping carries
  `status: verify` until a person with a compliance role confirms it and
  records `confirmed_by`, `confirmed_at` and `legal_version` (the consolidated
  legal text the confirmation was made against). Reports show the verify
  status with every finding.
- **Lex specialis (DORA vs NIS2).** For financial entities in scope of DORA,
  DORA takes precedence over NIS2 (NIS2 Art. 4; Directive (EU) 2022/2556):
  financial entities read the DORA anchors; the NIS2 anchors apply to other
  essential and important entities.
- **AI Act mappings are forward-looking.** Entries carry `role`
  (provider/deployer) and `applicability_date` 2027-12-02 (Annex III
  high-risk obligations). Their relevance is conditional on the
  human-declared `ai_act` classification of the subject — an `unclassified`
  subject implies no obligation.
- **ZoKB** (Czech transposition of NIS2) is referenced framework-level only:
  "zákon č. 264/2025 Sb. (rámcově)". Paragraph-level references are added
  only after confirmation by a compliance role.
- **Tri-state results.** Every control reports pass / fail / unknown per
  subject; `unknown` (see the per-control *unknown when* list) is never
  scored as fail and is reported separately as coverage.
"""


def esc(value: Any) -> str:
    """Escape a value for a Markdown table cell."""
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def load_controls() -> tuple[str, list[dict[str, Any]]]:
    import yaml

    document = yaml.safe_load(CONTROLS_FILE.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or not isinstance(document.get("controls"), list):
        raise ValueError("controls.yaml must be a mapping with a 'controls' list")
    return str(document.get("policy_pack_version", "")), document["controls"]


def anchors_cell(control: dict[str, Any], frameworks: tuple[str, ...]) -> str:
    refs = [
        esc(entry.get("ref"))
        for entry in control.get("maps_to", [])
        if entry.get("framework") in frameworks
    ]
    return "; ".join(refs) if refs else "—"


def render() -> str:
    version, controls = load_controls()
    lines: list[str] = [PREAMBLE]
    lines.append(f"Policy pack version: `{version}` — {len(controls)} controls.\n")

    lines.append("## Summary\n")
    lines.append(
        "| ID | Title | Domain | Severity | Enforced by | NIS2 | DORA | ZoKB | AI Act | Other |"
    )
    lines.append("|---|---|---|---|---|---|---|---|---|---|")
    for control in controls:
        enforced = ", ".join(control.get("enforced_by") or []) or "—"
        other = anchors_cell(control, ("GDPR", "ISO-42001", "ISO-27001"))
        lines.append(
            f"| {esc(control['id'])} | {esc(control['title'])} | {esc(control['domain'])} "
            f"| {esc(control['severity'])} | {esc(enforced)} "
            f"| {anchors_cell(control, ('NIS2',))} | {anchors_cell(control, ('DORA',))} "
            f"| {anchors_cell(control, ('ZoKB',))} | {anchors_cell(control, ('AI-Act',))} "
            f"| {other} |"
        )
    lines.append("")

    for control in controls:
        lines.append(f"## {esc(control['id'])} — {esc(control['title'])}\n")
        lines.append(f"- **Domain:** {esc(control['domain'])}")
        lines.append(f"- **Severity:** {esc(control['severity'])}")
        lines.append(f"- **Detect:** {esc(control.get('detect', 'posture'))}")
        enforced = ", ".join(control.get("enforced_by") or []) or "— (posture only)"
        lines.append(f"- **Enforced by:** {esc(enforced)}")
        lines.append(f"- **Inputs:** {esc(', '.join(control.get('inputs', [])))}")
        lines.append(f"- **Policy:** `{esc(control.get('rego'))}` "
                     f"(tests: `{esc(control.get('tests'))}`, "
                     f"fixtures: `{esc(control.get('fixtures'))}`)\n")
        lines.append(str(control.get("description", "")).strip() + "\n")

        lines.append("**Unknown when (never scored as fail):**\n")
        lines.extend(f"- {reason}" for reason in control.get("unknown_if", []))
        lines.append("")

        lines.append("**Framework mappings (status: verify — see disclaimer above):**\n")
        lines.append("| Framework | Reference | Role | Applies from | Status | Note |")
        lines.append("|---|---|---|---|---|---|")
        for entry in control.get("maps_to", []):
            lines.append(
                f"| {esc(entry.get('framework'))} | {esc(entry.get('ref'))} "
                f"| {esc(entry.get('role') or '—')} "
                f"| {esc(entry.get('applicability_date') or '—')} "
                f"| {esc(entry.get('status'))} | {esc(entry.get('note') or '—')} |"
            )
        lines.append("")
        lines.append(f"**Remediation:** {str(control.get('remediation', '')).strip()}\n")

    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify docs/CONTROLS.md is current (no write); exit 1 on drift",
    )
    args = parser.parse_args(argv)

    rendered = render()
    if args.check:
        current = OUTPUT_FILE.read_text(encoding="utf-8") if OUTPUT_FILE.is_file() else ""
        if current != rendered:
            print(
                "generate-controls-md: docs/CONTROLS.md is out of date — regenerate with "
                "`uv run python scripts/generate_controls_md.py`.",
                file=sys.stderr,
            )
            return 1
        print("generate-controls-md: docs/CONTROLS.md is current.")
        return 0

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_FILE.write_text(rendered, encoding="utf-8")
    print(f"generate-controls-md: wrote {OUTPUT_FILE.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
