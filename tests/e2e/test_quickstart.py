"""E2E quickstart (AK-01 / TC-30 basis): scan -> evaluate -> report under 10 min.

Runs the REAL pipeline: the mock gateway collector (in-process, no network),
the real pinned OPA binary as a subprocess, and all three report formats.
Asserts the AK-11 header contract, FR-10 determinism (two renders are
byte-identical) and the claims rule ("generated over synthetic fixtures").

Skips cleanly when no opa binary is available (CI pins one via OPA_BIN).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from agentspm.cli import app

TIME_LIMIT_SECONDS = 600  # AK-01 / AK-06: the whole quickstart in <= 10 min

runner = CliRunner()


def _find_opa() -> str | None:
    candidate = os.environ.get("OPA_BIN")
    if candidate and Path(candidate).is_file():
        return candidate
    on_path = shutil.which("opa")
    if on_path:
        return on_path
    local = Path.home() / ".local" / "bin" / "opa"
    return str(local) if local.is_file() else None


OPA = _find_opa()
pytestmark = pytest.mark.skipif(
    OPA is None, reason="opa binary not found (set OPA_BIN; CI pins and provides it)"
)


@pytest.fixture()
def pipeline_env(tmp_path: Path) -> dict[str, str]:
    assert OPA is not None
    return {
        "AGENTSPM_EVIDENCE_STORE": str(tmp_path / "evidence"),
        "AGENTSPM_DB": str(tmp_path / "agentspm.sqlite"),
        "AGENTSPM_OPA_PATH": OPA,
        "AGENTSPM_OPA_SHA256": hashlib.sha256(Path(OPA).read_bytes()).hexdigest(),
        "AGENTSPM_POLICIES_DIR": str(
            Path(__file__).resolve().parents[2] / "policies" / "v0.1"
        ),
    }


def _invoke(args: list[str], env: dict[str, str]) -> Any:
    result = runner.invoke(app, args, env=dict(env), catch_exceptions=False)
    assert result.exit_code == 0, f"{args} failed: {result.output}"
    return result


def test_quickstart_scan_evaluate_report_within_limit(
    tmp_path: Path, pipeline_env: dict[str, str]
) -> None:
    started = time.monotonic()
    _invoke(["scan", "--collector", "mock-gateway"], pipeline_env)
    _invoke(["evaluate"], pipeline_env)
    outputs = {
        fmt: tmp_path / f"report.{fmt}" for fmt in ("md", "json", "sarif")
    }
    for fmt, out in outputs.items():
        _invoke(["report", "--format", fmt, "--out", str(out)], pipeline_env)
    elapsed = time.monotonic() - started
    assert elapsed < TIME_LIMIT_SECONDS, f"quickstart took {elapsed:.1f}s"

    # -- AK-11: header fields in the Markdown report -----------------------------
    rendered = outputs["md"].read_text(encoding="utf-8")
    assert "Coverage (decided / total)" in rendered
    assert "## Findings — unknown" in rendered  # unknown separate from fail
    assert "Active retention | raw 90 days / redacted 90 days" in rendered
    assert "not legal advice" in rendered  # maps_to verify disclaimer
    assert "Classification" in rendered
    assert "synthetic fixtures" in rendered  # claims rule: mock collector data
    assert "Graph hash (canonical)" in rendered

    # -- JSON report: structural header assertions -------------------------------
    document = json.loads(outputs["json"].read_text(encoding="utf-8"))
    header = document["header"]
    coverage = document["coverage"]
    assert header["profile"] == "redacted"
    assert header["policy_pack_version"] == "0.1.0"
    assert len(header["graph_hash"]) == 64
    assert header["synthetic_data"] is True
    assert coverage["findings_total"] == coverage["pass"] + coverage["fail"] + (
        coverage["unknown"]
    )
    assert coverage["unknown"] > 0  # the fixtures include unknown branches
    # The demo catches a real governance gap: the owner-less prod agent fails
    # INV-001 (audit 0.1.5 #14). Unknown stays separate from fail (INV-02).
    assert coverage["fail"] >= 1
    assert coverage["pass"] > 0
    assert "dropped_documents" in coverage

    # -- SARIF: 2.1.0 document over the policy pack rules ------------------------
    sarif = json.loads(outputs["sarif"].read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert len(run["tool"]["driver"]["rules"]) == 13
    kinds = {result["kind"] for result in run["results"]}
    assert "review" in kinds  # unknown findings surface as review
    assert all(
        result["kind"] in ("pass", "fail", "review") for result in run["results"]
    )

    # Timing evidence for the protocol note.
    (tmp_path / "e2e-elapsed.txt").write_text(f"{elapsed:.2f}\n", encoding="utf-8")


def test_reports_are_deterministic_across_runs(
    tmp_path: Path, pipeline_env: dict[str, str]
) -> None:
    """FR-10 / AK-08: evaluate + report re-runs are byte-identical."""
    _invoke(["scan", "--collector", "mock-gateway"], pipeline_env)
    _invoke(["evaluate"], pipeline_env)
    first = tmp_path / "one.json"
    second = tmp_path / "two.json"
    _invoke(["report", "--format", "json", "--out", str(first)], pipeline_env)
    _invoke(["evaluate"], pipeline_env)  # re-evaluate over the same graph
    _invoke(["report", "--format", "json", "--out", str(second)], pipeline_env)
    assert first.read_bytes() == second.read_bytes()
    md_one = tmp_path / "one.md"
    md_two = tmp_path / "two.md"
    _invoke(["report", "--out", str(md_one)], pipeline_env)
    _invoke(["report", "--out", str(md_two)], pipeline_env)
    assert md_one.read_bytes() == md_two.read_bytes()


def test_second_scan_hits_etag_and_keeps_snapshot(
    pipeline_env: dict[str, str]
) -> None:
    """The persisted inventory ETag turns the second scan into 304/unchanged."""
    _invoke(["scan", "--collector", "mock-gateway"], pipeline_env)
    result = _invoke(["scan", "--collector", "mock-gateway"], pipeline_env)
    assert "unchanged" in result.output
    assert "10 assets in graph" in result.output
