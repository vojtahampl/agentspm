"""Audit 0.1.5 #3: the policy pack is resolved from the packaged copy / explicit
config, never a bare ./policies in the working directory, and its content hash
is in the report header so a swapped pack is visible."""

from __future__ import annotations

import shutil

from agentspm.evaluate import find_policies_dir, policy_pack_hash
from agentspm.graph import GraphStore
from agentspm.graph.derive import GRAPH_HASH_META
from agentspm.report import (
    META_POLICY_PACK_HASH,
    META_POLICY_PACK_VERSION,
    META_SCAN_ID,
    META_SCAN_TIME,
    build_report,
)

from .conftest import REPO_ROOT

REAL_PACK = REPO_ROOT / "policies" / "v0.1"


def test_cwd_policies_dir_is_not_a_candidate(monkeypatch, tmp_path) -> None:
    # A hostile working directory with its own ./policies/v0.1 must NOT win.
    hostile = tmp_path / "policies" / "v0.1" / "rego"
    hostile.mkdir(parents=True)
    (hostile / "evil.rego").write_text("package x\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    resolved = find_policies_dir({}, {})
    assert resolved.resolve() != (tmp_path / "policies" / "v0.1").resolve()
    assert (resolved / "controls.yaml").is_file()  # it is the real pack


def test_explicit_config_still_wins(tmp_path) -> None:
    # An explicitly named directory is honored (that is the supported override).
    dst = tmp_path / "pack"
    shutil.copytree(REAL_PACK, dst)
    resolved = find_policies_dir({"policies_dir": str(dst)}, {})
    assert resolved.resolve() == dst.resolve()


def test_pack_hash_changes_when_a_control_is_dropped(tmp_path) -> None:
    baseline = policy_pack_hash(REAL_PACK)
    swapped_dir = tmp_path / "v0.1"
    shutil.copytree(REAL_PACK, swapped_dir)
    victim = next(iter((swapped_dir / "rego").glob("inv_*.rego")))
    victim.unlink()
    assert policy_pack_hash(swapped_dir) != baseline


def test_report_header_carries_pack_hash() -> None:
    store = GraphStore()
    store.set_meta(META_SCAN_ID, "22222222-2222-4222-8222-222222222222")
    store.set_meta(META_SCAN_TIME, "2026-11-28T08:00:00Z")
    store.set_meta(GRAPH_HASH_META, "0" * 64)
    store.set_meta(META_POLICY_PACK_VERSION, "0.1.0")
    store.set_meta(META_POLICY_PACK_HASH, "deadbeef" * 8)
    report = build_report(store, {}, profile="redacted")
    assert report["header"]["policy_pack_hash"] == "deadbeef" * 8
