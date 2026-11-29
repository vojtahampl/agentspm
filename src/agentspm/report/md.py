"""Markdown report renderer — every collected value is escaped (RR-04).

Anti injection contract (RR-04, CWE-1236 analogy for Markdown): everything
that originates in collected content (asset names, subject URNs, evidence
values, SKILL.md fragments, collector warnings) is sanitized BEFORE it is
interpolated into the Markdown template:

* zero-width and control characters are stripped,
* newlines collapse to spaces (no cell/heading breakout),
* Markdown-active punctuation (`` ` ``, ``|``, ``[``, ``]``, ``(``, ``)``,
  ``#``, ``*``, ``_``, ``!``, ``{``, ``}``) and HTML metacharacters
  (``<``, ``>``, ``&``) are backslash-escaped,

so a payload like ``](http://x)`` or ``<script>`` renders as inert text and a
``|`` cannot break out of a table cell.
"""

from __future__ import annotations

from typing import Any

from agentspm.canonical import canonical_json

#: zero-width / invisible characters stripped outright (TC-15 payloads).
_ZERO_WIDTH = dict.fromkeys(
    (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD), None
)

#: Markdown-active + HTML-active characters, backslash-escaped (CommonMark
#: honors backslash escapes for all ASCII punctuation).
_ESCAPE_CHARS = "\\`|[](){}#*_!<>&"

_EVIDENCE_MAX_CHARS = 200


def md_escape(value: Any) -> str:
    """Sanitize one collected value for safe interpolation into Markdown."""
    text = str(value)
    text = text.translate(_ZERO_WIDTH)
    text = "".join(ch if ch >= " " else " " for ch in text)
    escaped: list[str] = []
    for ch in text:
        if ch in _ESCAPE_CHARS:
            escaped.append("\\" + ch)
        else:
            escaped.append(ch)
    return "".join(escaped)


def _evidence_cell(evidence: dict[str, Any]) -> str:
    text = canonical_json(evidence)
    if len(text) > _EVIDENCE_MAX_CHARS:
        text = text[:_EVIDENCE_MAX_CHARS] + "…"
    return md_escape(text)


def _findings_table(findings: list[dict[str, Any]], titles: dict[str, str]) -> list[str]:
    lines = [
        "| Control | Title | Severity | Subject | Trust | Evidence |",
        "|---|---|---|---|---|---|",
    ]
    for finding in findings:
        # Computed from the decisive inputs' provenance (audit 0.1.5); the
        # asset source block is only a fallback for callers without controls.
        trust = str(
            finding.get("trust_class") or finding["source"].get("trust_class", "declared")
        )
        lines.append(
            "| {control} | {title} | {severity} | {subject} | {trust} | {evidence} |".format(
                control=md_escape(finding["control_id"]),
                title=md_escape(titles.get(finding["control_id"], "")),
                severity=md_escape(finding["severity"]),
                subject=md_escape(finding["subject_id"]),
                trust=md_escape(trust),
                evidence=_evidence_cell(finding["evidence"]),
            )
        )
    return lines


def render_md(report: dict[str, Any], controls: list[dict[str, Any]] | None = None) -> str:
    """Render the report model to Markdown (collected content escaped)."""
    header = report["header"]
    coverage = report["coverage"]
    titles = {
        str(control.get("id")): str(control.get("title", ""))
        for control in (controls or [])
    }

    lines: list[str] = ["# agentspm posture report", ""]
    lines.append(f"> Classification: **{md_escape(header['classification'])}**"
                 f" · Profile: **{md_escape(header['profile'])}**")
    if header.get("synthetic_data"):
        lines.append(">")
        lines.append(f"> **{md_escape(header.get('synthetic_note', ''))}**")
    lines.append("")

    retention = header["retention"]
    lines += [
        "## Scan metadata",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Generated at (scan time) | {md_escape(header['generated_at'])} |",
        f"| Scan id | {md_escape(header['scan_id'])} |",
        f"| Graph hash (canonical) | {md_escape(header['graph_hash'])} |",
        f"| Policy pack version | {md_escape(header['policy_pack_version'])} |",
        f"| Policy pack hash (content) | {md_escape(header.get('policy_pack_hash') or 'n/a')} |",
        (
            f"| Active retention | raw {retention['raw_days']} days / "
            f"redacted {retention['redacted_days']} days |"
        ),
        "",
    ]

    dropped = coverage["dropped_documents"]
    lines += [
        "## Coverage",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Assets in graph | {coverage['assets_total']} |",
        f"| Findings total | {coverage['findings_total']} |",
        f"| Pass | {coverage['pass']} |",
        f"| Fail | {coverage['fail']} |",
        f"| Unknown (coverage gap, never a failure) | {coverage['unknown']} |",
        f"| Coverage (decided / total) | {coverage['coverage_percent']} % |",
        f"| Documents dropped by validation | {dropped.get('total', 0)} |",
        f"| Findings dropped by validation | {coverage['findings_dropped']} |",
        "",
    ]
    by_collector = dropped.get("by_collector") or {}
    if by_collector:
        lines.append("Dropped documents per collector: " + ", ".join(
            f"{md_escape(name)}: {count}" for name, count in sorted(by_collector.items())
        ))
        lines.append("")

    partial = coverage["partial_scan"]
    if partial:
        lines += ["### Stale sources (partial scan)", ""]
        lines += [
            "| Collector | Reason | Last complete snapshot |",
            "|---|---|---|",
        ]
        for name in sorted(partial):
            marker = partial[name]
            lines.append(
                f"| {md_escape(name)} | {md_escape(marker.get('reason', ''))} | "
                f"{md_escape(marker.get('last_collected_at') or 'unknown')} |"
            )
        lines += [
            "",
            "The previous snapshot of each stale source is still in the graph; "
            "its findings reflect the age shown above.",
            "",
        ]

    shadow = coverage["shadow_agents"]
    if shadow:
        lines += ["### Shadow agents observed in events", ""]
        lines += [f"- {md_escape(agent_id)}" for agent_id in shadow]
        lines.append("")

    truncated = coverage.get("events_observed_truncated") or {}
    if truncated:
        lines += [
            "### Event accumulator truncated",
            "",
            (
                f"The shadow-observation accumulator hit its cap "
                f"(`derive.events_observed_max_agents` = "
                f"{truncated.get('max_agents', '?')}): "
                f"{truncated.get('evicted_total', 0)} record(s) evicted in total "
                f"({truncated.get('last_eviction_count', 0)} in the last eviction). "
                "Evicted shadow observations no longer appear in the list above."
            ),
            "",
        ]

    unattested = coverage.get("unattested_declarations") or []
    if unattested:
        lines += ["### Unattested agent declarations", ""]
        lines += [
            "These inventoried agents acted under a caller-declared `X-Agent-Id` "
            "that the gateway did NOT attest (no registered client-and-URN pair). "
            "The declaration is a claim, not a measurement, so it contributes no "
            "`last_seen`, `uses_model` or routing evidence.",
            "",
        ]
        lines += [f"- {md_escape(agent_id)}" for agent_id in unattested]
        lines.append("")

    # Collector warnings (RR-04 anti-injection escaping applies — e.g. a tamper
    # or feed-degradation warning must be visible in the human-read output, not
    # only in JSON coverage and the logs).
    collectors = coverage.get("collectors") or {}
    collector_warnings = [
        (name, warning)
        for name in sorted(collectors)
        for warning in (collectors[name].get("warnings") or [])
    ]
    if collector_warnings:
        lines += ["### Collector warnings", ""]
        lines += ["| Collector | Warning |", "|---|---|"]
        lines += [
            f"| {md_escape(name)} | {md_escape(warning)} |"
            for name, warning in collector_warnings
        ]
        lines.append("")

    findings = report["findings"]
    for result, heading, note in (
        ("fail", "Findings — fail", None),
        (
            "unknown",
            "Findings — unknown",
            "Unknown means the decisive attribute was not collected; it is "
            "reported as a coverage gap and never counted as a failure (INV-02).",
        ),
        ("pass", "Findings — pass", None),
    ):
        subset = [f for f in findings if f["result"] == result]
        lines += [f"## {heading} ({len(subset)})", ""]
        if note:
            lines += [note, ""]
        if subset:
            lines += _findings_table(subset, titles)
        else:
            lines.append("_None._")
        lines.append("")

    conflicts = report.get("urn_conflicts") or []
    lines += [f"## URN attribute conflicts ({len(conflicts)})", ""]
    if conflicts:
        lines += [
            "Two collectors asserted different values for the same attribute of "
            "the same URN. The attested (or most recent) winner holds — INV-08 "
            "— but the dispute itself is posture signal:",
            "",
            "| URN | Attribute | Winner (collector / trust) | Sources |",
            "|---|---|---|---|",
        ]
        lines += [
            "| {urn} | {attr} | {winner} | {sources} |".format(
                urn=md_escape(conflict.get("urn", "")),
                attr=md_escape(conflict.get("attribute", "")),
                winner=md_escape(
                    f"{conflict.get('winner_collector', '')} / "
                    f"{conflict.get('winner_trust', '')}"
                ),
                sources=md_escape(", ".join(conflict.get("sources") or [])),
            )
            for conflict in conflicts
        ]
    else:
        lines.append("_None._")
    lines.append("")

    duplicates = report["suspected_duplicates"]
    lines += [f"## Suspected duplicates ({len(duplicates)})", ""]
    if duplicates:
        lines += [
            "Near-identical URNs are never auto-merged; review them manually:",
            "",
        ]
        lines += [
            f"- {md_escape(pair[0])} ↔ {md_escape(pair[1])}" for pair in duplicates
        ]
    else:
        lines.append("_None._")
    lines.append("")

    lines += ["## Disclaimer", "", header["disclaimer"], ""]
    return "\n".join(lines)


__all__ = ["md_escape", "render_md"]
