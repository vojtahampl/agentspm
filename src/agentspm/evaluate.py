"""Evaluate stage: pinned OPA subprocess over the exported graph (FR-03/04).

Hard-fail contract (INV-07 posture): any OPA problem — binary not found,
sha256 pin missing or mismatched, missing capabilities file, non-zero exit,
unexpected output shape, scan metadata not ready — raises
:class:`EvaluateError`. There are NO default results, ever: a broken policy
engine must surface as a broken run, not as a clean report.

Determinism (FR-10): the reference clock handed to the pack
(``data.scan.evaluated_at``) is the persisted scan time from ``meta`` —
re-running evaluate over the same graph produces byte-identical findings.

The binary is resolved from ``AGENTSPM_OPA_PATH``, the config (``opa.path``)
or ``PATH`` — and its sha256 is ALWAYS verified against the deployment pin
(``opa.sha256`` in the config, ``AGENTSPM_OPA_SHA256`` as the env reference)
before it runs. Policies are evaluated with the pack's ``capabilities.json``
(no network builtins, INV-07).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import structlog
import yaml

from agentspm.canonical import canonical_json, sha256_hex
from agentspm.graph.store import FindingRow, GraphStore
from agentspm.report import (
    META_FINDINGS_DROPPED,
    META_POLICY_PACK_HASH,
    META_POLICY_PACK_VERSION,
    META_SCAN_ID,
    META_SCAN_TIME,
)
from agentspm.validate import DocumentValidator

log = structlog.get_logger(__name__)

ENV_OPA_PATH = "AGENTSPM_OPA_PATH"
ENV_OPA_SHA256 = "AGENTSPM_OPA_SHA256"
ENV_POLICIES_DIR = "AGENTSPM_POLICIES_DIR"

_QUERY = '{"ready": data.agentspm.main.ready, "findings": data.agentspm.main.findings}'
_OPA_TIMEOUT_SECONDS = 300


class EvaluateError(Exception):
    """The evaluate stage could not produce trustworthy findings (hard fail)."""


@dataclass(frozen=True)
class EvaluateResult:
    findings_stored: int
    findings_dropped: int
    policy_pack_version: str
    opa_path: str


def _opa_config(config: Mapping[str, Any]) -> Mapping[str, Any]:
    section = config.get("opa")
    return section if isinstance(section, Mapping) else {}


def resolve_opa_path(
    config: Mapping[str, Any], env: Mapping[str, str] | None = None
) -> Path:
    """OPA binary: env override, then config ``opa.path``, then ``PATH``."""
    environment = env if env is not None else os.environ
    candidates: list[str] = []
    if environment.get(ENV_OPA_PATH):
        candidates.append(str(environment[ENV_OPA_PATH]))
    configured = _opa_config(config).get("path")
    if isinstance(configured, str) and configured:
        candidates.append(configured)
    for candidate in candidates:
        if Path(candidate).is_file():
            return Path(candidate)
        raise EvaluateError(f"configured opa binary not found at {candidate}")
    on_path = shutil.which("opa")
    if on_path:
        return Path(on_path)
    raise EvaluateError(
        "opa binary not found (set AGENTSPM_OPA_PATH, opa.path in the config, "
        "or put opa on PATH)"
    )


def verify_opa_binary(
    opa_path: Path, config: Mapping[str, Any], env: Mapping[str, str] | None = None
) -> str:
    """ALWAYS verify the binary sha256 against the deployment pin."""
    environment = env if env is not None else os.environ
    # Env pin wins over a config pin (audit 2A1): a config — especially one an
    # attacker could plant in a scanned checkout — must not be able to "pin" a
    # binary the operator's environment did not sanction.
    pin = environment.get(ENV_OPA_SHA256)
    if not (isinstance(pin, str) and pin):
        pin = _opa_config(config).get("sha256")
    if not pin:
        raise EvaluateError(
            "no sha256 pin for the opa binary (set opa.sha256 in the config "
            "or AGENTSPM_OPA_SHA256); evaluate never runs an unpinned engine"
        )
    actual = sha256_hex(opa_path.read_bytes())
    if actual != pin.strip().lower():
        raise EvaluateError(
            f"opa binary at {opa_path} does not match the pinned sha256 "
            f"(expected {pin.strip().lower()}, got {actual})"
        )
    return actual


def find_policies_dir(
    config: Mapping[str, Any], env: Mapping[str, str] | None = None
) -> Path:
    """Policy pack directory: explicit env/config, then the packaged copy, then
    a repo checkout.

    A bare ``./policies/v0.1`` in the current working directory is deliberately
    NOT a candidate: it would let a hostile working directory silently swap the
    pack (e.g. drop controls) while the report still shows the same version
    string. Non-standard locations must be named explicitly via
    ``AGENTSPM_POLICIES_DIR`` or ``policies_dir`` (audit 0.1.5)."""
    environment = env if env is not None else os.environ
    candidates: list[Path] = []
    if environment.get(ENV_POLICIES_DIR):
        candidates.append(Path(environment[ENV_POLICIES_DIR]))
    configured = config.get("policies_dir")
    if isinstance(configured, str) and configured:
        candidates.append(Path(configured))
    # Packaged copy inside the wheel is the default for installed use...
    candidates.append(Path(__file__).resolve().parent / "policies" / "v0.1")
    # ...and the repo checkout covers running from source (no packaged copy).
    candidates.append(Path(__file__).resolve().parents[2] / "policies" / "v0.1")
    for candidate in candidates:
        if (candidate / "rego").is_dir():
            return candidate
    raise EvaluateError(
        "policy pack not found (set AGENTSPM_POLICIES_DIR or policies_dir "
        "in the config to a directory containing rego/ and capabilities.json)"
    )


def policy_pack_version(policies_dir: Path) -> str:
    controls_path = policies_dir / "controls.yaml"
    if not controls_path.is_file():
        raise EvaluateError(f"controls.yaml not found at {controls_path}")
    loaded = yaml.safe_load(controls_path.read_text(encoding="utf-8"))
    version = loaded.get("policy_pack_version") if isinstance(loaded, dict) else None
    if not isinstance(version, str) or not version:
        raise EvaluateError(f"policy_pack_version missing in {controls_path}")
    return version


def policy_pack_hash(policies_dir: Path) -> str:
    """Content hash of the whole pack — the integrity witness a version string
    is not.

    Covers every ``rego/**/*.rego`` file plus ``controls.yaml`` and
    ``capabilities.json``, each as ``<relative-path>\\0<bytes>`` concatenated in
    sorted path order. A swapped pack (e.g. three controls dropped) keeps the
    same ``policy_pack_version`` but changes this hash, so the report header
    makes the swap visible (audit 0.1.5). Recurses into subdirectories because
    OPA loads ``rego/`` recursively — a .rego dropped in ``rego/<sub>/`` would
    otherwise execute without changing the pack hash (audit 2A7)."""
    members: list[Path] = sorted((policies_dir / "rego").rglob("*.rego"))
    for name in ("controls.yaml", "capabilities.json"):
        member = policies_dir / name
        if member.is_file():
            members.append(member)
    digest = hashlib.sha256()
    for member in sorted(members, key=lambda p: p.relative_to(policies_dir).as_posix()):
        rel = member.relative_to(policies_dir).as_posix().encode("utf-8")
        digest.update(rel + b"\0" + member.read_bytes() + b"\0")
    return digest.hexdigest()


def _export_data(store: GraphStore, config: Mapping[str, Any], version: str) -> dict[str, Any]:
    scan_id = store.get_meta(META_SCAN_ID)
    scan_time = store.get_meta(META_SCAN_TIME)
    if not scan_id or not scan_time:
        raise EvaluateError(
            "no scan state found in the database — run `agentspm scan` first"
        )
    policy_input = config.get("policy_input")
    return {
        "assets": {str(doc["id"]): doc for doc in store.list_assets()},
        "scan": {
            "scan_id": scan_id,
            "policy_pack_version": version,
            # Deterministic reference clock: the persisted scan time (FR-10).
            "evaluated_at": scan_time,
        },
        "config": dict(policy_input) if isinstance(policy_input, Mapping) else {},
    }


def run_evaluate(
    store: GraphStore,
    config: Mapping[str, Any],
    env: Mapping[str, str] | None = None,
) -> EvaluateResult:
    """Run ``opa eval`` over the exported graph and store the findings."""
    opa_path = resolve_opa_path(config, env)
    verify_opa_binary(opa_path, config, env)
    policies_dir = find_policies_dir(config, env)
    capabilities = policies_dir / "capabilities.json"
    if not capabilities.is_file():
        raise EvaluateError(f"capabilities.json not found at {capabilities}")
    version = policy_pack_version(policies_dir)
    pack_hash = policy_pack_hash(policies_dir)
    data_doc = _export_data(store, config, version)

    with tempfile.NamedTemporaryFile(
        "w", suffix=".json", prefix="agentspm-eval-", delete=False, encoding="utf-8"
    ) as handle:
        handle.write(canonical_json(data_doc))
        data_file = handle.name
    try:
        completed = subprocess.run(  # fixed argv, pinned binary — no shell
            [
                str(opa_path),
                "eval",
                "--format",
                "json",
                "--capabilities",
                str(capabilities),
                "-d",
                str(policies_dir / "rego"),
                "-d",
                data_file,
                _QUERY,
            ],
            capture_output=True,
            text=True,
            timeout=_OPA_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise EvaluateError(f"opa eval could not run: {exc}") from exc
    finally:
        os.unlink(data_file)

    if completed.returncode != 0:
        raise EvaluateError(
            "opa eval failed (no default results are ever produced): "
            f"{completed.stderr.strip() or completed.stdout.strip()}"
        )
    try:
        payload = json.loads(completed.stdout)
        results = payload["result"]
    except (ValueError, KeyError, TypeError) as exc:
        raise EvaluateError(f"opa eval returned an unexpected shape: {exc}") from exc
    if not results:
        raise EvaluateError(
            "policy pack is not ready (data.agentspm.main.ready is undefined — "
            "scan metadata missing); refusing to fabricate results"
        )
    value = results[0]["expressions"][0]["value"]
    if not isinstance(value, dict) or value.get("ready") is not True:
        raise EvaluateError("policy pack is not ready; refusing to fabricate results")
    raw_findings = value.get("findings")
    if not isinstance(raw_findings, list):
        raise EvaluateError("opa eval returned no findings set (unexpected shape)")

    validator = DocumentValidator()
    rows: list[FindingRow] = []
    for raw in raw_findings:
        model = validator.validate_finding(raw, collector="policy", raw_ref="opa:eval")
        if model is None:
            continue
        # Persist the validated raw document verbatim (no round-trip through
        # model serialization): byte-stable canonical JSON per field (FR-10).
        rows.append(
            FindingRow(
                id=str(raw["id"]),
                control_id=str(raw["control_id"]),
                subject_id=str(raw["subject_id"]),
                result=str(raw["result"]),
                severity=str(raw["severity"]),
                evidence=canonical_json(raw["evidence"]),
                source=canonical_json(raw["source"]),
                scan_id=str(raw["scan_id"]),
                policy_pack_version=str(raw["policy_pack_version"]),
            )
        )
    rows.sort(key=lambda row: row.id)
    store.replace_findings(rows)
    store.set_meta(META_POLICY_PACK_VERSION, version)
    store.set_meta(META_POLICY_PACK_HASH, pack_hash)
    store.set_meta(META_FINDINGS_DROPPED, str(validator.dropped_total))
    log.info(
        "evaluate_complete",
        findings=len(rows),
        dropped=validator.dropped_total,
        policy_pack_version=version,
        opa=str(opa_path),
    )
    return EvaluateResult(
        findings_stored=len(rows),
        findings_dropped=validator.dropped_total,
        policy_pack_version=version,
        opa_path=str(opa_path),
    )


__all__ = [
    "ENV_OPA_PATH",
    "ENV_OPA_SHA256",
    "ENV_POLICIES_DIR",
    "EvaluateError",
    "EvaluateResult",
    "find_policies_dir",
    "policy_pack_version",
    "resolve_opa_path",
    "run_evaluate",
    "verify_opa_binary",
]
