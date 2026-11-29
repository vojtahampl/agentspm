"""CLI behavior tests (AK-06): exit codes, profiles, export and doctor.

Everything runs in-process through Typer's CliRunner over temporary
databases; the only subprocesses are the pinned OPA binary (e2e suite) and
the system ``age`` binary (export tests, skipped when absent). All data is
synthetic (NFR-D1).
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import stat
import subprocess
import tarfile
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from agentspm.canonical import canonical_json
from agentspm.cli import app
from agentspm.collectors import base as collectors_base
from agentspm.collectors.base import CollectResult, register_collector
from agentspm.doctor import CheckResult, run_doctor
from agentspm.graph.derive import GRAPH_HASH_META
from agentspm.graph.store import FindingRow, GraphStore
from agentspm.report import (
    META_POLICY_PACK_VERSION,
    META_SCAN_ID,
    META_SCAN_TIME,
)

from ..conftest import REPO_ROOT

POLICIES_DIR = REPO_ROOT / "policies" / "v0.1"
SYNTHETIC_SCAN_ID = "44444444-4444-4444-8444-444444444444"

runner = CliRunner()


def _base_env(tmp_path: Path) -> dict[str, str]:
    """Hermetic AGENTSPM_* environment for one test (empty value = unset)."""
    return {
        "AGENTSPM_EVIDENCE_STORE": str(tmp_path / "evidence"),
        "AGENTSPM_POLICIES_DIR": str(POLICIES_DIR),
        "AGENTSPM_DB": str(tmp_path / "agentspm.sqlite"),
        "AGENTSPM_CONFIG": "",
        "AGENTSPM_PSEUDO_KEY_PATH": "",
        "AGENTSPM_OPA_PATH": "",
        "AGENTSPM_OPA_SHA256": "",
    }


def _invoke(args: list[str], env: Mapping[str, str]) -> Any:
    # Click semantics: value None unsets the variable for the invocation.
    merged: dict[str, str | None] = {
        key: (value if value else None) for key, value in env.items()
    }
    return runner.invoke(app, args, env=merged, catch_exceptions=False)


def _all_output(result: Any) -> str:
    """stdout + stderr regardless of the installed click capture behavior."""
    text = str(result.output)
    with contextlib.suppress(ValueError, AttributeError):
        text += str(result.stderr)
    return text


def _seed_store(
    db_path: Path, findings: list[dict[str, Any]], *, synthetic: bool = False
) -> None:
    store = GraphStore(db_path)
    store.set_meta(META_SCAN_ID, SYNTHETIC_SCAN_ID)
    store.set_meta(META_SCAN_TIME, "2026-10-16T08:00:00Z")
    store.set_meta(GRAPH_HASH_META, "0" * 64)
    store.set_meta(META_POLICY_PACK_VERSION, "0.1.0")
    store.set_meta("synthetic_data", "true" if synthetic else "false")
    store.replace_findings(
        [
            FindingRow(
                id=str(f["id"]),
                control_id=str(f["control_id"]),
                subject_id=str(f["subject_id"]),
                result=str(f["result"]),
                severity=str(f["severity"]),
                evidence=canonical_json(f["evidence"]),
                source=canonical_json(f["source"]),
                scan_id=str(f["scan_id"]),
                policy_pack_version=str(f["policy_pack_version"]),
            )
            for f in findings
        ]
    )


def _finding_with_email() -> dict[str, Any]:
    return {
        "id": "ID-001:agentspm:identity:contoso:claims-triage-sp",
        "control_id": "ID-001",
        "subject_id": "agentspm:identity:contoso:claims-triage-sp",
        "result": "fail",
        "severity": "high",
        "evidence": {
            "owner": "alice.admin@example.com",
            "committer": "Synthetic Dev <dev@example.org>",
        },
        "source": {
            "collector": "entra",
            "collected_at": "2026-10-15T17:20:00Z",
            "raw_ref": "/v1.0/applications/synthetic",
            "trust_class": "declared",
        },
        "scan_id": SYNTHETIC_SCAN_ID,
        "policy_pack_version": "0.1.0",
    }


# -- scan ------------------------------------------------------------------------


def test_scan_mock_gateway_populates_graph_and_freshness(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    result = _invoke(["scan", "--collector", "mock-gateway"], env)
    assert result.exit_code == 0, result.output
    db_path = Path(env["AGENTSPM_DB"])
    store = GraphStore(db_path)
    assert len(store.list_asset_rows()) == 10
    assert store.get_meta("synthetic_data") == "true"
    assert store.get_meta(META_SCAN_ID)
    freshness = json.loads(
        db_path.with_suffix(".freshness.json").read_text(encoding="utf-8")
    )
    assert freshness["collectors"]["mock-gateway"]["status"] == "merged"


def test_scan_with_zero_assets_exits_nonzero(tmp_path: Path) -> None:
    result = _invoke(["scan"], _base_env(tmp_path))
    assert result.exit_code == 1
    assert "empty graph" in _all_output(result)


def test_scan_unknown_collector_is_a_config_error(tmp_path: Path) -> None:
    result = _invoke(["scan", "--collector", "no-such"], _base_env(tmp_path))
    assert result.exit_code == 2
    assert "unknown collector" in _all_output(result)


def test_scan_missing_config_file_is_a_config_error(tmp_path: Path) -> None:
    result = _invoke(
        ["scan", "--config", str(tmp_path / "nope.yaml")], _base_env(tmp_path)
    )
    assert result.exit_code == 2
    assert "config file not found" in _all_output(result)


@pytest.fixture()
def failing_collector() -> Iterator[str]:
    name = "boom-test"

    class BoomCollector:
        def __init__(self) -> None:
            self.name = name

        def collect(self, state: Mapping[str, Any] | None = None) -> CollectResult:
            raise RuntimeError("synthetic collector failure")

    @register_collector(name)
    def _factory(config: Mapping[str, Any], env: Mapping[str, str]) -> BoomCollector:
        return BoomCollector()

    yield name
    collectors_base._REGISTRY.pop(name, None)


def test_scan_collector_failure_degrades_without_strict(
    tmp_path: Path, failing_collector: str
) -> None:
    env = _base_env(tmp_path)
    args = ["scan", "--collector", "mock-gateway", "--collector", failing_collector]
    result = _invoke(args, env)
    # Partial scan: previous/mock snapshot stays, exit 0 without --strict.
    assert result.exit_code == 0, result.output
    assert "failed" in _all_output(result)
    # --strict: the same degraded run exits non-zero.
    strict = _invoke([*args, "--strict"], env)
    assert strict.exit_code == 1
    assert "degraded" in _all_output(strict)


# -- evaluate (hard-fail branches; the happy path lives in the e2e suite) -------


def test_evaluate_without_pin_is_a_hard_fail(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    env["AGENTSPM_OPA_PATH"] = _opa_or_skip()
    _invoke(["scan", "--collector", "mock-gateway"], env)
    result = _invoke(["evaluate"], env)
    assert result.exit_code == 1
    assert "sha256 pin" in _all_output(result)


def test_evaluate_with_wrong_pin_is_a_hard_fail(tmp_path: Path) -> None:
    opa = _opa_or_skip()
    env = _base_env(tmp_path)
    env["AGENTSPM_OPA_PATH"] = opa
    env["AGENTSPM_OPA_SHA256"] = "0" * 64
    _invoke(["scan", "--collector", "mock-gateway"], env)
    result = _invoke(["evaluate"], env)
    assert result.exit_code == 1
    assert "does not match the pinned sha256" in _all_output(result)


# -- report -----------------------------------------------------------------------


def test_report_redacted_default_pseudonymizes_and_maps(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    db_path = Path(env["AGENTSPM_DB"])
    _seed_store(db_path, [_finding_with_email()])
    out = tmp_path / "report.md"
    result = _invoke(["report", "--out", str(out)], env)
    assert result.exit_code == 0, result.output
    rendered = out.read_text(encoding="utf-8")
    assert "@example" not in rendered  # TC-12: no raw UPN/e-mail
    assert "user-" in rendered
    assert "committer-" in rendered
    # Mapping + key stay in the evidence store, never in the report dir.
    evidence = Path(env["AGENTSPM_EVIDENCE_STORE"])
    key_path = evidence / "pseudonymization.key"
    map_path = evidence / "pseudonym-map.json"
    assert key_path.is_file() and map_path.is_file()
    assert stat.S_IMODE(map_path.stat().st_mode) == 0o600
    mapping = json.loads(map_path.read_text(encoding="utf-8"))
    assert "alice.admin@example.com" in mapping.values()
    # Determinism (FR-10 + HMAC): a second run renders byte-identical output.
    again = tmp_path / "again.md"
    assert _invoke(["report", "--out", str(again)], env).exit_code == 0
    assert again.read_bytes() == out.read_bytes()


def test_report_full_profile_only_inside_evidence_store(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    _seed_store(Path(env["AGENTSPM_DB"]), [_finding_with_email()])
    outside = tmp_path / "leak.md"
    refused = _invoke(
        ["report", "--profile", "full", "--out", str(outside)], env
    )
    assert refused.exit_code == 1
    assert "outside the evidence" in _all_output(refused)
    assert not outside.exists()
    # Default full target inside the evidence store carries the raw values.
    accepted = _invoke(["report", "--profile", "full"], env)
    assert accepted.exit_code == 0, accepted.output
    full_path = (
        Path(env["AGENTSPM_EVIDENCE_STORE"]) / "reports" / "agentspm-report-full.md"
    )
    rendered = full_path.read_text(encoding="utf-8")
    assert "alice.admin@example.com" in rendered
    assert stat.S_IMODE(full_path.stat().st_mode) == 0o600


def test_report_full_without_evidence_store_is_refused(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    env.pop("AGENTSPM_EVIDENCE_STORE")
    _seed_store(Path(env["AGENTSPM_DB"]), [_finding_with_email()])
    result = _invoke(["report", "--profile", "full"], env)
    assert result.exit_code == 1
    assert "evidence store" in _all_output(result)


def test_report_redacted_without_key_location_is_refused(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    env.pop("AGENTSPM_EVIDENCE_STORE")
    _seed_store(Path(env["AGENTSPM_DB"]), [_finding_with_email()])
    result = _invoke(["report", "--out", str(tmp_path / "r.md")], env)
    assert result.exit_code == 1
    assert "pseudonymization key" in _all_output(result)


def test_report_json_and_sarif_are_redacted_too(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    _seed_store(Path(env["AGENTSPM_DB"]), [_finding_with_email()])
    for fmt in ("json", "sarif"):
        out = tmp_path / f"report.{fmt}"
        result = _invoke(["report", "--format", fmt, "--out", str(out)], env)
        assert result.exit_code == 0, result.output
        rendered = out.read_text(encoding="utf-8")
        assert "@example" not in rendered
        json.loads(rendered)  # both formats are valid JSON documents


def test_report_without_scan_state_fails_readably(tmp_path: Path) -> None:
    result = _invoke(["report"], _base_env(tmp_path))
    assert result.exit_code == 1
    assert "agentspm scan" in _all_output(result)


# -- export -----------------------------------------------------------------------


def _age_keygen(tmp_path: Path, name: str) -> tuple[Path, str]:
    keygen = shutil.which("age-keygen")
    assert keygen is not None
    identity = tmp_path / f"{name}.txt"
    completed = subprocess.run(
        [keygen, "-o", str(identity)], capture_output=True, text=True, check=True
    )
    public_key = completed.stderr.strip().split()[-1]
    assert public_key.startswith("age1")
    return identity, public_key


def test_export_refuses_fewer_than_two_recipients(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    _seed_store(Path(env["AGENTSPM_DB"]), [_finding_with_email()])
    result = _invoke(
        ["export", "--encrypt", "age:age1syntheticrecipient"], env
    )
    assert result.exit_code == 1
    assert "at least 2" in _all_output(result)


def test_export_rejects_recipients_without_age_prefix(tmp_path: Path) -> None:
    result = _invoke(["export", "--encrypt", "notage"], _base_env(tmp_path))
    assert result.exit_code == 2
    assert "age:<recipient>" in _all_output(result)


@pytest.mark.skipif(
    shutil.which("age") is None and not Path("/usr/bin/age").is_file(),
    reason="age binary not available",
)
@pytest.mark.skipif(shutil.which("age-keygen") is None, reason="age-keygen missing")
def test_export_with_two_recipients_roundtrips(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    db_path = Path(env["AGENTSPM_DB"])
    _seed_store(db_path, [_finding_with_email()])
    identity, public_one = _age_keygen(tmp_path, "one")
    _, public_two = _age_keygen(tmp_path, "two")
    out = tmp_path / "snapshot.tar.age"
    result = _invoke(
        [
            "export",
            "--encrypt",
            f"age:{public_one}",
            "--encrypt",
            f"age:{public_two}",
            "--out",
            str(out),
        ],
        env,
    )
    assert result.exit_code == 0, result.output
    assert out.is_file()
    # Decrypt with the first identity and verify the snapshot contents.
    age = shutil.which("age") or "/usr/bin/age"
    decrypted = tmp_path / "snapshot.tar"
    subprocess.run(
        [age, "-d", "-i", str(identity), "-o", str(decrypted), str(out)],
        check=True,
        capture_output=True,
    )
    with tarfile.open(decrypted) as archive:
        names = archive.getnames()
    assert f"db/{db_path.name}" in names


def _fake_age(tmp_path: Path, script_body: str) -> Path:
    """A stand-in `age` binary wired in via AGENTSPM_AGE_PATH."""
    path = tmp_path / "fake-age"
    path.write_text("#!/bin/sh\n" + script_body, encoding="utf-8")
    path.chmod(0o700)
    return path


def test_2a12_export_pipes_the_plaintext_and_passes_no_input_file(
    tmp_path: Path,
) -> None:
    """The plaintext tar must reach age via stdin only (audit 2A12).

    The fake age refuses any positional input-file argument — the pre-fix
    implementation handed it a plaintext snapshot.tar path and would fail
    this test — and copies stdin to the -o target, so the output being a
    readable tar proves the stream carried the whole snapshot.
    """
    env = _base_env(tmp_path)
    db_path = Path(env["AGENTSPM_DB"])
    _seed_store(db_path, [_finding_with_email()])
    env["AGENTSPM_AGE_PATH"] = str(
        _fake_age(
            tmp_path,
            'out=""\n'
            "while [ $# -gt 0 ]; do\n"
            '  case "$1" in\n'
            '    -r) shift 2 ;;\n'
            '    -o) out="$2"; shift 2 ;;\n'
            '    *) echo "unexpected positional argument: $1" >&2; exit 64 ;;\n'
            "  esac\n"
            "done\n"
            'cat > "$out"\n',
        )
    )
    out = tmp_path / "snapshot.tar.age"
    result = _invoke(
        [
            "export",
            "--encrypt",
            "age:age1syntheticone",
            "--encrypt",
            "age:age1synthetictwo",
            "--out",
            str(out),
        ],
        env,
    )
    assert result.exit_code == 0, result.output
    with tarfile.open(out) as archive:
        assert f"db/{db_path.name}" in archive.getnames()
    assert (out.stat().st_mode & 0o777) == 0o600


def test_2a12_export_failure_leaves_no_partial_output_and_no_plaintext(
    tmp_path: Path,
) -> None:
    """A failing encryption leaves neither ciphertext nor a plaintext tar."""
    env = _base_env(tmp_path)
    _seed_store(Path(env["AGENTSPM_DB"]), [_finding_with_email()])
    env["AGENTSPM_AGE_PATH"] = str(
        _fake_age(
            tmp_path,
            'out=""\n'
            "while [ $# -gt 0 ]; do\n"
            '  case "$1" in\n'
            '    -o) out="$2"; shift 2 ;;\n'
            "    *) shift ;;\n"
            "  esac\n"
            "done\n"
            'head -c 16 > "$out"\n'  # partial ciphertext, then die
            'echo "synthetic age failure" >&2\n'
            "exit 1\n",
        )
    )
    out = tmp_path / "broken.tar.age"
    result = _invoke(
        [
            "export",
            "--encrypt",
            "age:age1syntheticone",
            "--encrypt",
            "age:age1synthetictwo",
            "--out",
            str(out),
        ],
        env,
    )
    assert result.exit_code == 1
    assert "synthetic age failure" in _all_output(result)
    assert not out.exists(), "partial ciphertext must be removed"
    stray_tars = [
        path
        for path in tmp_path.rglob("*.tar")
        if path.is_file()
    ]
    assert stray_tars == [], f"plaintext tar left on disk: {stray_tars}"


# -- doctor -----------------------------------------------------------------------


def _doctor_config(opa: str) -> dict[str, Any]:
    import hashlib

    digest = hashlib.sha256(Path(opa).read_bytes()).hexdigest()
    return {
        "opa": {"path": opa, "sha256": digest},
        "policies_dir": str(POLICIES_DIR),
        "export": {"age_recipients": ["age1syntheticone", "age1synthetictwo"]},
        "credentials": [
            {"name": "collector-cert", "not_after": "2099-01-01T00:00:00Z"}
        ],
    }


def _opa_or_skip() -> str:
    """Locate a usable OPA binary, honouring the env CI uses to pin it.

    CI never puts OPA on PATH; it exports AGENTSPM_OPA_PATH (the same variable
    `agentspm evaluate` reads) so the pin-enforcement tests actually run instead
    of skipping. Fall back to OPA_BIN, PATH and ~/.local/bin for local checkouts.
    """
    candidates = (
        os.environ.get("AGENTSPM_OPA_PATH"),
        os.environ.get("OPA_BIN"),
        shutil.which("opa"),
        str(Path.home() / ".local" / "bin" / "opa"),
    )
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    pytest.skip("opa binary not available")


def _status(results: list[CheckResult], name: str) -> str:
    return next(result.status for result in results if result.name == name)


def test_doctor_passes_on_a_healthy_configuration(tmp_path: Path) -> None:
    opa = _opa_or_skip()
    results = run_doctor(_doctor_config(opa), env={}, now=None)
    assert not any(result.status == "fail" for result in results), results
    assert _status(results, "opa sha256 pin") == "ok"
    assert _status(results, "age recipients") == "ok"
    assert _status(results, "policy pack hash") == "ok"  # audit A3


def _permission_results(tmp_path: Path, *, is_example: bool) -> list[CheckResult]:
    cfg = tmp_path / "agentspm.yaml"
    cfg.write_text("evidence_store: /tmp/e\n", encoding="utf-8")
    cfg.chmod(0o664)
    return run_doctor(
        {}, env={}, now=None, config_path=cfg, config_is_example=is_example
    )


def test_doctor_warns_on_loose_permissions_of_an_operator_config(tmp_path: Path) -> None:
    """0600 applies to a production config — this check must not disappear."""
    results = _permission_results(tmp_path, is_example=False)
    perms = [r for r in results if r.name == "config permissions"]
    assert perms and perms[0].status == "warn"
    assert "expected 0600" in perms[0].detail


def test_doctor_does_not_warn_on_the_shipped_example_config(tmp_path: Path) -> None:
    """The shipped example config will never be 0600 and carries no secret.

    Warning on it would teach the user that `doctor` is noisy — and a check
    people ignore guards nothing. The expectation is therefore moved explicitly
    onto their own config instead of being silently switched off.
    """
    results = _permission_results(tmp_path, is_example=True)
    perms = [r for r in results if r.name == "config permissions"]
    assert perms and perms[0].status == "ok"
    assert "permission check skipped" in perms[0].detail
    assert "your own config" in perms[0].detail


def test_doctor_fail_branches(tmp_path: Path) -> None:
    opa = _opa_or_skip()
    config = _doctor_config(opa)

    bad_pin = dict(config)
    bad_pin["opa"] = {"path": opa, "sha256": "0" * 64}
    results = run_doctor(bad_pin, env={})
    assert _status(results, "opa sha256 pin") == "fail"

    one_recipient = dict(config)
    one_recipient["export"] = {"age_recipients": ["age1onlyone"]}
    results = run_doctor(one_recipient, env={})
    assert _status(results, "age recipients") == "fail"

    expired = dict(config)
    expired["credentials"] = [
        {"name": "old-cert", "not_after": "2020-01-01T00:00:00Z"}
    ]
    results = run_doctor(expired, env={})
    assert _status(results, "credential expiry (old-cert)") == "fail"

    # policy pack present but capabilities.json missing -> fail (INV-07).
    bare_pack = tmp_path / "pack"
    (bare_pack / "rego").mkdir(parents=True)
    no_caps = dict(config)
    no_caps["policies_dir"] = str(bare_pack)
    results = run_doctor(no_caps, env={})
    assert _status(results, "opa capabilities") == "fail"

    missing_ca = run_doctor(
        config, env={"AGENTSPM_CA_BUNDLE": str(tmp_path / "no-bundle.pem")}
    )
    assert _status(missing_ca, "ca bundle") == "fail"


def test_doctor_warn_branches(tmp_path: Path) -> None:
    opa = _opa_or_skip()
    config = _doctor_config(opa)
    config["collectors"] = {"entra": {"enabled": True, "include_grants": True}}
    config["credentials"] = [
        {"name": "soon-cert", "not_after": "2026-10-30T00:00:00Z"}
    ]
    from datetime import UTC, datetime

    results = run_doctor(
        config, env={}, now=datetime(2026, 10, 16, tzinfo=UTC)
    )
    assert not any(result.status == "fail" for result in results), results
    assert _status(results, "graph scope") == "warn"
    assert _status(results, "credential expiry (soon-cert)") == "warn"


def test_doctor_cli_exits_nonzero_and_lists_failures(tmp_path: Path) -> None:
    opa = _opa_or_skip()
    config_path = tmp_path / "agentspm.yaml"
    config_path.write_text(
        "opa:\n"
        f"  path: {opa}\n"
        f"  sha256: {'0' * 64}\n"
        f"policies_dir: {POLICIES_DIR}\n"
        "export:\n"
        "  age_recipients: []\n",
        encoding="utf-8",
    )
    env = _base_env(tmp_path)
    result = _invoke(["doctor", "--config", str(config_path)], env)
    assert result.exit_code == 1
    assert "opa sha256 pin" in _all_output(result)
    assert "age recipients" in _all_output(result)
    assert "check(s) failed" in _all_output(result)


# -- graph database permissions (audit #5) ---------------------------------------


def test_graph_store_creates_db_mode_0600(tmp_path: Path) -> None:
    """A freshly created graph DB (personal data) must not be world/group-readable."""
    db = tmp_path / "fresh.sqlite"
    GraphStore(db)
    assert stat.S_IMODE(db.stat().st_mode) == 0o600


def test_doctor_fails_on_world_readable_graph_database(tmp_path: Path) -> None:
    """A group/other-readable graph DB is a disclosure -> doctor FAILS."""
    db = tmp_path / "graph.sqlite"
    GraphStore(db)
    db.chmod(0o644)  # a deployment that loosened the file
    results = run_doctor({"database": str(db)}, env={})
    perms = [r for r in results if r.name == "graph database permissions"]
    assert perms and perms[0].status == "fail"
    assert "0600" in perms[0].detail


def test_doctor_ok_on_0600_graph_database_from_config_or_env(tmp_path: Path) -> None:
    db = tmp_path / "graph.sqlite"
    GraphStore(db)  # created 0600 by the store
    assert _status(run_doctor({"database": str(db)}, env={}), "graph database permissions") == "ok"
    # AGENTSPM_DB is the path CI/deployments pass; it must be checked too.
    env_results = run_doctor({}, env={"AGENTSPM_DB": str(db)})
    assert _status(env_results, "graph database permissions") == "ok"


def test_doctor_skips_graph_db_check_when_unconfigured(tmp_path: Path) -> None:
    """No `database:` and no AGENTSPM_DB -> the bare cwd default is not checked."""
    results = run_doctor({}, env={})
    assert not any(r.name.startswith("graph database") for r in results)


# -- proxy credential masking (audit #10) ----------------------------------------


def test_doctor_masks_proxy_password(tmp_path: Path) -> None:
    """The proxy password must never reach doctor's output."""
    env = {"HTTPS_PROXY": "http://proxyuser:example-pw@proxy.example.com:8080"}
    proxy = [r for r in run_doctor({}, env=env) if r.name == "proxy"]
    assert proxy and proxy[0].status == "ok"
    assert "example-pw" not in proxy[0].detail
    assert "proxyuser:***@proxy.example.com:8080" in proxy[0].detail


def test_doctor_masks_proxy_password_without_scheme(tmp_path: Path) -> None:
    env = {"HTTPS_PROXY": "proxyuser:example-pw@proxy.example.com:8080"}
    proxy = [r for r in run_doctor({}, env=env) if r.name == "proxy"]
    assert proxy and proxy[0].status == "warn"
    assert "example-pw" not in proxy[0].detail
    assert "proxyuser:***@" in proxy[0].detail
