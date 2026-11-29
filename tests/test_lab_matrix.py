"""Tests for scripts/lab_matrix.py (the lab "who sees what" matrix builder).

The fixture report uses only documented synthetic GUIDs and example domains
(scripts/identifier_scan.py constants).
"""

from __future__ import annotations

import csv
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

from .conftest import REPO_ROOT

SCRIPT = REPO_ROOT / "scripts" / "lab_matrix.py"

AID_SUBJECT = "agentspm:agent:contoso-lab:aid-33333333-3333-4333-8333-333333333333"
PP_SUBJECT = (
    "agentspm:agent:contoso-lab:pp-11111111-1111-4111-8111-111111111111"
    "-33333333-3333-4333-8333-333333333333"
)
DECLARED_SUBJECT = "agentspm:agent:contoso-lab:22222222-2222-4222-8222-222222222222"


def _load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("lab_matrix", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


MATRIX = _load_module()


def _finding(
    subject_id: str, control_id: str, result: str, trust_class: str = "declared"
) -> dict[str, Any]:
    return {
        "id": f"{control_id}:{subject_id}",
        "control_id": control_id,
        "subject_id": subject_id,
        "result": result,
        "severity": "high",
        "evidence": {},
        "source": {"collector": "test"},
        "scan_id": "44444444-4444-4444-8444-444444444444",
        "policy_pack_version": "0.1",
        "trust_class": trust_class,
    }


def _report() -> dict[str, Any]:
    return {
        "header": {
            "scan_id": "44444444-4444-4444-8444-444444444444",
            "generated_at": "2026-11-29T10:00:00Z",
            "graph_hash": "0" * 64,
            "policy_pack_version": "0.1",
            "profile": "redacted",
        },
        "coverage": {
            "collectors": {
                "entra-agent-id": {
                    "status": "ok",
                    "documents": 2,
                    "dropped": 0,
                    "warnings": [],
                },
                "power-platform": {
                    "status": "ok",
                    "documents": 1,
                    "dropped": 0,
                    "warnings": ["zero agents in environment lab-second"],
                },
            },
            "assets_by_kind": {"Agent": 3},
            "shadow_agents": [],
        },
        "findings": [
            _finding(AID_SUBJECT, "INV-OWNER-001", "unknown"),
            _finding(AID_SUBJECT, "EGRESS-001", "unknown"),
            _finding(PP_SUBJECT, "INV-OWNER-001", "unknown"),
            _finding(DECLARED_SUBJECT, "INV-OWNER-001", "pass", "attested"),
        ],
        "suspected_duplicates": [[AID_SUBJECT, DECLARED_SUBJECT]],
    }


def test_plane_classification() -> None:
    assert MATRIX.classify_plane(AID_SUBJECT) == (
        "agent",
        "entra-agent-id (discovered)",
    )
    assert MATRIX.classify_plane(PP_SUBJECT) == (
        "agent",
        "power-platform (discovered)",
    )
    assert MATRIX.classify_plane(DECLARED_SUBJECT) == (
        "agent",
        "declared/attested inventory",
    )


def test_rows_are_aggregated_and_sorted() -> None:
    rows = MATRIX.build_rows(_report())
    assert [row["subject_id"] for row in rows] == sorted(
        [AID_SUBJECT, PP_SUBJECT, DECLARED_SUBJECT]
    )
    aid_row = next(row for row in rows if row["subject_id"] == AID_SUBJECT)
    assert aid_row["unknown"] == 2
    assert aid_row["pass"] == 0
    assert "EGRESS-001=unknown" in aid_row["controls"]
    assert "INV-OWNER-001=unknown" in aid_row["controls"]
    declared_row = next(
        row for row in rows if row["subject_id"] == DECLARED_SUBJECT
    )
    assert declared_row["trust_classes"] == "attested"


def test_markdown_contains_collectors_and_subjects() -> None:
    report = _report()
    markdown = MATRIX.render_markdown(report, MATRIX.build_rows(report))
    assert "| entra-agent-id | ok | 2 | 0 | 0 |" in markdown
    assert "| power-platform | ok | 1 | 0 | 1 |" in markdown
    assert "entra-agent-id (discovered)" in markdown
    assert "suspected duplicates: 1" in markdown


def test_main_writes_markdown_and_csv(tmp_path: Path) -> None:
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(_report()), encoding="utf-8")
    out_md = tmp_path / "matrix.md"
    out_csv = tmp_path / "matrix.csv"

    assert MATRIX.main([str(report_path), "--out-md", str(out_md), "--out-csv", str(out_csv)]) == 0

    assert "# Lab matrix" in out_md.read_text(encoding="utf-8")
    with out_csv.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 3
    assert set(rows[0]) == set(MATRIX.CSV_COLUMNS)
    pp_row = next(row for row in rows if row["subject_id"] == PP_SUBJECT)
    assert pp_row["plane"] == "power-platform (discovered)"


def test_main_rejects_non_report_input(tmp_path: Path) -> None:
    not_report = tmp_path / "x.json"
    not_report.write_text("[]", encoding="utf-8")
    assert MATRIX.main([str(not_report)]) == 2
    assert MATRIX.main([str(tmp_path / "missing.json")]) == 2
