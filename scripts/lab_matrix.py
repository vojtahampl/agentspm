#!/usr/bin/env python3
"""Lab matrix builder (docs/LAB-VERIFICATION.md) — stdlib only.

Turns an ``agentspm report --format json`` file into the "who sees what"
matrix of the lab verification runbook, as Markdown (stdout or ``--out-md``)
and optionally CSV (``--out-csv``).

One row per finding subject: which discovery plane produced the node (read
from the URN name segment — ``aid-`` = entra-agent-id, ``pp-`` =
power-platform, anything else = declared/attested inventory), the finding
trust classes, and the per-control results. A collectors table on top shows
which collector ran, its status and document count.

The script only rearranges what is already in the report — it adds nothing,
resolves nothing, and works identically on redacted and full profiles.
Run the output through ``scripts/check_redaction.py`` before sharing it.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Any

#: URN name-segment prefixes of the discovery planes (ADR-0006 §4, ADR-0007 §5).
PLANE_PREFIXES: tuple[tuple[str, str], ...] = (
    ("aid-", "entra-agent-id (discovered)"),
    ("pp-", "power-platform (discovered)"),
)
DEFAULT_PLANE = "declared/attested inventory"

CSV_COLUMNS: tuple[str, ...] = (
    "subject_id",
    "urn_type",
    "plane",
    "trust_classes",
    "pass",
    "fail",
    "unknown",
    "controls",
)


def classify_plane(subject_id: str) -> tuple[str, str]:
    """Return (urn_type, plane) for an ``agentspm:<type>:<org>:<name>`` URN."""
    parts = subject_id.split(":")
    urn_type = parts[1] if len(parts) >= 4 and parts[0] == "agentspm" else "?"
    name = parts[3] if len(parts) >= 4 else subject_id
    for prefix, plane in PLANE_PREFIXES:
        if name.startswith(prefix):
            return urn_type, plane
    return urn_type, DEFAULT_PLANE


def build_rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    """One matrix row per finding subject, sorted by subject id."""
    by_subject: dict[str, dict[str, Any]] = {}
    for finding in report.get("findings", []):
        subject_id = str(finding.get("subject_id", ""))
        row = by_subject.get(subject_id)
        if row is None:
            urn_type, plane = classify_plane(subject_id)
            row = {
                "subject_id": subject_id,
                "urn_type": urn_type,
                "plane": plane,
                "trust_classes": set(),
                "pass": 0,
                "fail": 0,
                "unknown": 0,
                "controls": {},
            }
            by_subject[subject_id] = row
        result = str(finding.get("result", "unknown"))
        if result in ("pass", "fail", "unknown"):
            row[result] += 1
        trust = finding.get("trust_class")
        if trust:
            row["trust_classes"].add(str(trust))
        control_id = str(finding.get("control_id", "?"))
        row["controls"][control_id] = result
    rows = []
    for row in sorted(by_subject.values(), key=lambda item: str(item["subject_id"])):
        rows.append(
            {
                "subject_id": row["subject_id"],
                "urn_type": row["urn_type"],
                "plane": row["plane"],
                "trust_classes": ",".join(sorted(row["trust_classes"])) or "-",
                "pass": row["pass"],
                "fail": row["fail"],
                "unknown": row["unknown"],
                "controls": "; ".join(
                    f"{control}={result}"
                    for control, result in sorted(row["controls"].items())
                ),
            }
        )
    return rows


def _md_escape(value: Any) -> str:
    return str(value).replace("|", "\\|")


def render_markdown(report: dict[str, Any], rows: list[dict[str, Any]]) -> str:
    header = report.get("header", {})
    coverage = report.get("coverage", {})
    lines: list[str] = []
    lines.append("# Lab matrix — who sees what")
    lines.append("")
    graph_hash = str(header.get("graph_hash", ""))
    lines.append(
        f"Scan `{header.get('scan_id', '?')}` at {header.get('generated_at', '?')}, "
        f"graph `{graph_hash[:16]}…`, "
        f"policy pack {header.get('policy_pack_version', '?')}, "
        f"profile {header.get('profile', '?')}."
    )
    lines.append("")
    lines.append("## Collectors")
    lines.append("")
    lines.append("| collector | status | documents | dropped | warnings |")
    lines.append("|---|---|---|---|---|")
    collectors = coverage.get("collectors", {})
    for name in sorted(collectors):
        entry = collectors[name]
        warnings = entry.get("warnings", [])
        lines.append(
            f"| {_md_escape(name)} | {_md_escape(entry.get('status', '?'))} "
            f"| {entry.get('documents', 0)} | {entry.get('dropped', 0)} "
            f"| {len(warnings)} |"
        )
    lines.append("")
    lines.append(
        f"Assets by kind: `{json.dumps(coverage.get('assets_by_kind', {}), sort_keys=True)}` · "
        f"suspected duplicates: {len(report.get('suspected_duplicates', []))} · "
        f"shadow agents (event-derived): {len(coverage.get('shadow_agents', []))}"
    )
    lines.append("")
    lines.append("## Finding subjects")
    lines.append("")
    lines.append(
        "| subject | type | plane | trust classes | pass | fail | unknown | controls |"
    )
    lines.append("|---|---|---|---|---|---|---|---|")
    for row in rows:
        lines.append(
            f"| `{_md_escape(row['subject_id'])}` | {_md_escape(row['urn_type'])} "
            f"| {_md_escape(row['plane'])} | {_md_escape(row['trust_classes'])} "
            f"| {row['pass']} | {row['fail']} | {row['unknown']} "
            f"| {_md_escape(row['controls'])} |"
        )
    if not rows:
        lines.append("| (no findings in the report) | | | | | | | |")
    lines.append("")
    return "\n".join(lines)


def write_csv(rows: list[dict[str, Any]], path: Path) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "report", type=Path, help="agentspm JSON report (report --format json)"
    )
    parser.add_argument(
        "--out-md", type=Path, default=None, help="write Markdown here (default: stdout)"
    )
    parser.add_argument(
        "--out-csv", type=Path, default=None, help="also write the matrix as CSV"
    )
    args = parser.parse_args(argv)

    try:
        report = json.loads(args.report.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"lab-matrix: cannot read report {args.report}: {exc}", file=sys.stderr)
        return 2
    if not isinstance(report, dict) or "findings" not in report:
        print(
            f"lab-matrix: {args.report} is not an agentspm JSON report "
            "(expected a top-level object with a 'findings' list)",
            file=sys.stderr,
        )
        return 2

    rows = build_rows(report)
    markdown = render_markdown(report, rows)
    if args.out_md is not None:
        args.out_md.write_text(markdown, encoding="utf-8")
    else:
        print(markdown)
    if args.out_csv is not None:
        write_csv(rows, args.out_csv)
    return 0


if __name__ == "__main__":
    sys.exit(main())
