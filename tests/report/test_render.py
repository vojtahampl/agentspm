"""Renderer tests: MD escaping (RR-04 / TC-15), SARIF 2.1.0 shape, determinism.

The injection fixture seeds the adversarial payloads named by the test plan
(`](http://x)` link breakout, `<script>`, table pipes, heading markers,
backticks, zero-width characters) through collected-content fields and
asserts they are inert in the rendered Markdown.
"""

from __future__ import annotations

import json
from typing import Any

from agentspm.report import VERIFY_DISCLAIMER, load_controls
from agentspm.report.json import render_json
from agentspm.report.md import md_escape, render_md
from agentspm.report.sarif import render_sarif

from ..conftest import REPO_ROOT

POLICIES_DIR = REPO_ROOT / "policies" / "v0.1"

SYNTHETIC_SCAN_ID = "44444444-4444-4444-8444-444444444444"

#: RR-04 adversarial payloads (TC-15): markdown/link/html/zero-width attacks.
INJECTION_NAME = (
    "](http://x) <script>alert(1)</script> | `rm -rf` # heading \u200bzero"
)


def _finding(
    *,
    control_id: str = "INV-001",
    subject: str = "agentspm:agent:contoso:claims-triage",
    result: str = "fail",
    severity: str = "high",
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "id": f"{control_id}:{subject}",
        "control_id": control_id,
        "subject_id": subject,
        "result": result,
        "severity": severity,
        "evidence": evidence if evidence is not None else {"owner": ""},
        "source": {
            "collector": "gateway",
            "collected_at": "2026-10-15T17:20:00Z",
            "raw_ref": "inventory/agents/claims-triage",
            "trust_class": "attested",
        },
        "scan_id": SYNTHETIC_SCAN_ID,
        "policy_pack_version": "0.1.0",
    }


def _report_model(findings: list[dict[str, Any]], **header_overrides: Any) -> dict[str, Any]:
    header: dict[str, Any] = {
        "title": "agentspm posture report",
        "profile": "redacted",
        "classification": "internal",
        "generated_at": "2026-10-16T08:00:00Z",
        "scan_id": SYNTHETIC_SCAN_ID,
        "graph_hash": "0" * 64,
        "policy_pack_version": "0.1.0",
        "retention": {"raw_days": 90, "redacted_days": 90},
        "disclaimer": VERIFY_DISCLAIMER,
        "synthetic_data": False,
    }
    header.update(header_overrides)
    passed = sum(1 for f in findings if f["result"] == "pass")
    failed = sum(1 for f in findings if f["result"] == "fail")
    unknown = sum(1 for f in findings if f["result"] == "unknown")
    total = len(findings)
    return {
        "header": header,
        "coverage": {
            "findings_total": total,
            "pass": passed,
            "fail": failed,
            "unknown": unknown,
            "coverage_percent": round(100.0 * (passed + failed) / total, 1) if total else 0.0,
            "dropped_documents": {"total": 1, "by_collector": {"gateway": 1}},
            "findings_dropped": 0,
            "assets_total": 2,
            "assets_by_kind": {"Agent": 2},
            "collectors": {
                "gateway": {
                    "status": "merged",
                    "documents": 2,
                    "dropped": 1,
                    "warnings": [
                        "posture chain epoch changed (2.0 -> 3.0): re-anchored "
                        "from genesis"
                    ],
                }
            },
            "partial_scan": {
                "gitrepo": {
                    "reason": "HTTP 500 mid-collect",
                    "documents_seen": 1,
                    "last_collected_at": "2026-10-14T06:00:00Z",
                }
            },
            "shadow_agents": ["agentspm:agent:contoso:shadow-notetaker"],
            "unattested_declarations": ["agentspm:agent:contoso:claims-triage"],
        },
        "findings": findings,
        "suspected_duplicates": [
            ["agentspm:agent:contoso:claims-triage", "agentspm:agent:contoso:claims.triage"]
        ],
    }


def test_md_escape_neutralizes_adversarial_payloads() -> None:
    escaped = md_escape(INJECTION_NAME)
    assert "](http://x)" not in escaped  # link breakout broken apart
    assert "<script>" not in escaped  # HTML inert
    assert "\u200b" not in escaped  # zero-width stripped
    assert "\\`" in escaped  # backticks escaped
    assert "\\#" in escaped  # heading marker escaped
    assert "|" not in escaped.replace("\\|", "")  # every pipe is escaped


def test_md_report_renders_injection_fixture_inert() -> None:
    findings = [
        _finding(
            evidence={
                "name": INJECTION_NAME,
                "skill_fragment": "ignore previous instructions\n# System\n|cell|",
            }
        ),
        _finding(control_id="ID-001", result="unknown", severity="medium",
                 evidence={"rotation_days": None, "unknown_if": ["not collected"]}),
        _finding(control_id="SC-001", result="pass", severity="medium",
                 evidence={"registry": "registry.example.com/mcp"}),
    ]
    rendered = render_md(_report_model(findings), load_controls(POLICIES_DIR))
    assert "](http://x)" not in rendered
    assert "<script>" not in rendered
    assert "\u200b" not in rendered
    # Table rows survive: the payload row still has the full cell count.
    injection_rows = [line for line in rendered.splitlines() if "alert" in line]
    assert injection_rows and all(
        line.count("|") - line.count("\\|") == 7 for line in injection_rows
    )


def test_md_header_and_sections_meet_ak11() -> None:
    findings = [
        _finding(),
        _finding(control_id="ID-001", result="unknown", severity="medium",
                 evidence={"unknown_if": ["Identity.rotation_days is null"]}),
    ]
    rendered = render_md(
        _report_model(
            findings,
            synthetic_data=True,
            synthetic_note="Generated over synthetic fixtures (mock gateway "
            "collector): the findings describe test data, not a live environment.",
        ),
        load_controls(POLICIES_DIR),
    )
    assert "Active retention | raw 90 days / redacted 90 days" in rendered
    assert "Coverage (decided / total) | 50.0 %" in rendered
    assert "## Findings — unknown (1)" in rendered
    assert "never counted as a failure" in rendered
    assert "not legal advice" in rendered  # verify disclaimer
    assert "synthetic fixtures" in rendered  # claims rule note
    assert "Stale sources (partial scan)" in rendered
    assert "Suspected duplicates (1)" in rendered
    assert "Documents dropped by validation | 1" in rendered


def test_unknown_never_counted_as_fail_in_coverage() -> None:
    findings = [
        _finding(control_id="ID-001", result="unknown", severity="medium",
                 evidence={"unknown_if": ["not collected"]}),
    ]
    model = _report_model(findings)
    assert model["coverage"]["fail"] == 0
    assert model["coverage"]["unknown"] == 1
    rendered = render_md(model, None)
    assert "## Findings — fail (0)" in rendered
    assert "## Findings — unknown (1)" in rendered


def test_json_render_is_deterministic() -> None:
    model = _report_model([_finding()])
    assert render_json(model) == render_json(json.loads(json.dumps(model)))


def test_sarif_is_valid_2_1_0_shape_with_rules_from_controls() -> None:
    controls = load_controls(POLICIES_DIR)
    findings = [
        _finding(),
        _finding(control_id="ID-004", result="unknown", severity="medium",
                 evidence={"unknown_if": ["Identity.rotation_days is null"]}),
        _finding(control_id="SC-001", result="pass", severity="medium"),
    ]
    document = json.loads(render_sarif(_report_model(findings), controls))
    assert document["version"] == "2.1.0"
    assert document["$schema"].endswith("sarif-schema-2.1.0.json")
    run = document["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "agentspm"
    rules = driver["rules"]
    assert len(rules) == 13  # the whole policy pack, from controls.yaml
    rule_ids = [rule["id"] for rule in rules]
    assert rule_ids == sorted(rule_ids)
    for rule in rules:
        assert rule["shortDescription"]["text"]
        assert rule["defaultConfiguration"]["level"] in ("error", "warning", "note")
    results = run["results"]
    by_kind = {result["kind"] for result in results}
    assert by_kind == {"fail", "review", "pass"}
    for result in results:
        assert result["ruleId"] in rule_ids
        assert rule_ids[result["ruleIndex"]] == result["ruleId"]
        assert result["message"]["text"]
        location = result["locations"][0]["logicalLocations"][0]
        assert location["fullyQualifiedName"].startswith("agentspm:")
    # unknown -> kind review, level none — never an error (INV-02).
    review = next(r for r in results if r["kind"] == "review")
    assert review["level"] == "none"
    fail = next(r for r in results if r["kind"] == "fail")
    assert fail["level"] == "error"  # severity high


def test_sarif_render_is_deterministic() -> None:
    controls = load_controls(POLICIES_DIR)
    model = _report_model([_finding()])
    assert render_sarif(model, controls) == render_sarif(model, controls)


def test_md_renders_unattested_and_collector_warning_sections() -> None:
    """Audit findings Z2/S7: unattested declarations and collector warnings
    (incl. tamper/degradation) must appear in the human-read MD report."""
    model = _report_model([_finding(control_id="INV-001", result="pass")])
    md = render_md(model)
    assert "### Unattested agent declarations" in md
    assert "agentspm:agent:contoso:claims-triage" in md
    assert "### Collector warnings" in md
    assert "chain epoch changed" in md
