"""``agentspm doctor`` — deployment preflight checks (FR-08).

Each check yields ok / warn / fail with a readable detail line; the CLI exits
non-zero when any check fails. Doctor checks operational state (it may read
the wall clock for credential expiry); the report pipeline itself stays
deterministic (FR-10).

Checks (per the dev plan + the B8 brief):

* OPA binary present, version readable, sha256 matches the deployment pin,
* ``capabilities.json`` and ``controls.yaml`` of the policy pack exist,
* evidence store and config file permissions (0700 / 0600 expected — warn),
* age binary present and ≥ 2 age recipients configured (export refuses less),
* credential expiry from config metadata (fail when expired, warn < 30 days),
* broader-than-needed Graph scope (``include_grants`` without a recorded
  justification — warn),
* proxy / CA bundle environment sanity.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from agentspm.evaluate import (
    EvaluateError,
    find_policies_dir,
    policy_pack_hash,
    resolve_opa_path,
    verify_opa_binary,
)
from agentspm.report import resolve_evidence_store

ENV_AGE_PATH = "AGENTSPM_AGE_PATH"
DEFAULT_AGE_PATH = "/usr/bin/age"

#: Where the graph database path is declared (same keys the CLI resolves from;
#: the bare ``agentspm.sqlite`` working-directory default is deliberately not
#: treated as a deployment target worth a permission check).
ENV_DB_PATH = "AGENTSPM_DB"
CONFIG_DB_KEY = "database"

MIN_AGE_RECIPIENTS = 2
_EXPIRY_WARN_DAYS = 30

#: ``user:password@`` userinfo in a proxy URL — with or without a scheme. The
#: password is replaced with ``***`` before any proxy URL is printed (audit #10).
_PROXY_CREDENTIALS = re.compile(
    r"(?P<scheme>(?:[a-zA-Z][a-zA-Z0-9+.\-]*://)?)(?P<user>[^/:@\s]+):[^/@\s]+@"
)


def _mask_proxy_credentials(url: str) -> str:
    """Redact the password in a ``user:password@host`` proxy URL."""
    return _PROXY_CREDENTIALS.sub(r"\g<scheme>\g<user>:***@", url)


CheckStatus = Literal["ok", "warn", "fail"]


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: CheckStatus
    detail: str

    def __str__(self) -> str:
        return f"[{self.status:>4}] {self.name}: {self.detail}"


def resolve_age_path(env: Mapping[str, str]) -> Path | None:
    override = env.get(ENV_AGE_PATH)
    if override:
        return Path(override) if Path(override).is_file() else None
    default = Path(DEFAULT_AGE_PATH)
    if default.is_file():
        return default
    on_path = shutil.which("age")
    return Path(on_path) if on_path else None


def age_recipients_from_config(config: Mapping[str, Any]) -> list[str]:
    export = config.get("export")
    section = export if isinstance(export, Mapping) else {}
    recipients = section.get("age_recipients")
    if not isinstance(recipients, list):
        return []
    return [str(item) for item in recipients if isinstance(item, str) and item]


def _check_opa(config: Mapping[str, Any], env: Mapping[str, str]) -> list[CheckResult]:
    results: list[CheckResult] = []
    try:
        opa_path = resolve_opa_path(config, env)
    except EvaluateError as exc:
        return [CheckResult("opa binary", "fail", str(exc))]
    results.append(CheckResult("opa binary", "ok", str(opa_path)))
    try:
        completed = subprocess.run(  # fixed argv — no shell
            [str(opa_path), "version"], capture_output=True, text=True, timeout=30
        )
        version_line = completed.stdout.splitlines()[0] if completed.stdout else ""
        if completed.returncode == 0 and version_line:
            results.append(CheckResult("opa version", "ok", version_line))
        else:
            results.append(
                CheckResult("opa version", "fail", "opa version returned no output")
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        results.append(CheckResult("opa version", "fail", str(exc)))
    try:
        digest = verify_opa_binary(opa_path, config, env)
        results.append(CheckResult("opa sha256 pin", "ok", f"matches pin ({digest[:16]}…)"))
    except EvaluateError as exc:
        results.append(CheckResult("opa sha256 pin", "fail", str(exc)))
    return results


def _check_policy_pack(
    config: Mapping[str, Any], env: Mapping[str, str]
) -> list[CheckResult]:
    try:
        policies_dir = find_policies_dir(config, env)
    except EvaluateError as exc:
        return [CheckResult("policy pack", "fail", str(exc))]
    results = [CheckResult("policy pack", "ok", str(policies_dir))]
    capabilities = policies_dir / "capabilities.json"
    if capabilities.is_file():
        results.append(CheckResult("opa capabilities", "ok", str(capabilities)))
    else:
        results.append(
            CheckResult(
                "opa capabilities",
                "fail",
                f"capabilities.json not found at {capabilities} (INV-07: the "
                "policy engine must run without network builtins)",
            )
        )
    controls = policies_dir / "controls.yaml"
    if controls.is_file():
        results.append(CheckResult("controls metadata", "ok", str(controls)))
    else:
        results.append(
            CheckResult("controls metadata", "fail", f"controls.yaml not found at {controls}")
        )
    # The report header carries the pack hash (audit 0.1.5); surface it here too
    # (audit A3) so an operator can confirm the deployed pack matches what they
    # expect before a scan, exactly as the OPA sha256 pin is confirmed above.
    try:
        pack_hash = policy_pack_hash(policies_dir)
        results.append(
            CheckResult("policy pack hash", "ok", f"sha256 {pack_hash[:16]}…")
        )
    except OSError as exc:
        results.append(CheckResult("policy pack hash", "warn", f"could not hash pack: {exc}"))
    return results


def _mode_of(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _check_permissions(
    config: Mapping[str, Any],
    env: Mapping[str, str],
    config_path: Path | None,
    *,
    config_is_example: bool = False,
) -> list[CheckResult]:
    results: list[CheckResult] = []
    evidence = resolve_evidence_store(config, env)
    if evidence is None:
        results.append(
            CheckResult(
                "evidence store",
                "warn",
                "not configured (set evidence_store / AGENTSPM_EVIDENCE_STORE); "
                "full reports and exports need it",
            )
        )
    elif not evidence.exists():
        results.append(
            CheckResult(
                "evidence store",
                "warn",
                f"{evidence} does not exist yet (created on first use)",
            )
        )
    else:
        mode = _mode_of(evidence)
        if mode & 0o077:
            results.append(
                CheckResult(
                    "evidence store permissions",
                    "warn",
                    f"{evidence} has mode {mode:04o}; expected 0700 "
                    "(group/other access to raw evidence)",
                )
            )
        else:
            results.append(
                CheckResult("evidence store permissions", "ok", f"{evidence} ({mode:04o})")
            )
    if config_is_example and config_path is not None:
        # The shipped example config will never be 0600 (git does not version
        # permissions and the file carries no secret), so warning on it would
        # teach the user that `doctor` is noisy. The 0600 expectation applies to
        # a production config; until there is one, say so instead of warning.
        results.append(
            CheckResult(
                "config permissions",
                "ok",
                f"{config_path} is the shipped example (permission check skipped); "
                "the 0600 expectation applies to your own config — point --config at it",
            )
        )
    elif config_path is not None and config_path.is_file():
        mode = _mode_of(config_path)
        if mode & 0o077:
            results.append(
                CheckResult(
                    "config permissions",
                    "warn",
                    f"{config_path} has mode {mode:04o}; expected 0600 "
                    "(the config may reference credential locations)",
                )
            )
        else:
            results.append(
                CheckResult("config permissions", "ok", f"{config_path} ({mode:04o})")
            )
    return results


def _resolve_graph_db(
    config: Mapping[str, Any], env: Mapping[str, str]
) -> Path | None:
    """The configured graph database path, or ``None`` when none is declared.

    Only an explicitly configured database (``AGENTSPM_DB`` or ``database:``) is
    a real deployment target; the unconfigured ``agentspm.sqlite`` default is a
    throwaway in the working directory and is left unchecked.
    """
    db_env = env.get(ENV_DB_PATH)
    if db_env:
        return Path(db_env)
    configured = config.get(CONFIG_DB_KEY)
    if isinstance(configured, str) and configured:
        return Path(configured)
    return None


def _check_graph_db(
    config: Mapping[str, Any], env: Mapping[str, str]
) -> list[CheckResult]:
    db_path = _resolve_graph_db(config, env)
    if db_path is None:
        return []
    if not db_path.is_file():
        return [
            CheckResult(
                "graph database",
                "ok",
                f"{db_path} does not exist yet (created 0600 on the first scan)",
            )
        ]
    mode = _mode_of(db_path)
    if mode & 0o077:
        # The graph DB carries the full asset graph (personal data); unlike the
        # evidence-store warning this is a FAIL — a world/group-readable copy of
        # the graph is a disclosure, not a hardening nicety (audit #5).
        return [
            CheckResult(
                "graph database permissions",
                "fail",
                f"{db_path} has mode {mode:04o}; the graph database holds the "
                "full asset graph (personal data) and must be 0600 — group/other "
                "must not read it (chmod 600)",
            )
        ]
    return [
        CheckResult("graph database permissions", "ok", f"{db_path} ({mode:04o})")
    ]


def _check_age(config: Mapping[str, Any], env: Mapping[str, str]) -> list[CheckResult]:
    results: list[CheckResult] = []
    age_path = resolve_age_path(env)
    if age_path is None:
        results.append(
            CheckResult(
                "age binary",
                "warn",
                f"not found (looked at {ENV_AGE_PATH}, {DEFAULT_AGE_PATH}, PATH); "
                "`agentspm export` needs it (ASSUM-08: system binary, no "
                "Python age dependency)",
            )
        )
    else:
        results.append(CheckResult("age binary", "ok", str(age_path)))
    recipients = age_recipients_from_config(config)
    if len(recipients) >= MIN_AGE_RECIPIENTS:
        results.append(
            CheckResult("age recipients", "ok", f"{len(recipients)} configured")
        )
    else:
        results.append(
            CheckResult(
                "age recipients",
                "fail",
                f"{len(recipients)} configured; export requires at least "
                f"{MIN_AGE_RECIPIENTS} (export.age_recipients) so a single "
                "lost key cannot strand the evidence",
            )
        )
    return results


def _check_credentials(
    config: Mapping[str, Any], now: datetime
) -> list[CheckResult]:
    raw = config.get("credentials")
    entries = raw if isinstance(raw, list) else []
    if not entries:
        return [CheckResult("credential expiry", "ok", "no credential metadata declared")]
    results: list[CheckResult] = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        name = str(entry.get("name", "<unnamed>"))
        not_after_raw = entry.get("not_after")
        if not isinstance(not_after_raw, str) or not not_after_raw:
            results.append(
                CheckResult(
                    f"credential expiry ({name})", "warn", "no not_after recorded"
                )
            )
            continue
        try:
            not_after = datetime.fromisoformat(not_after_raw.replace("Z", "+00:00"))
        except ValueError:
            results.append(
                CheckResult(
                    f"credential expiry ({name})",
                    "warn",
                    f"not_after {not_after_raw!r} is not an ISO timestamp",
                )
            )
            continue
        if not_after.tzinfo is None:
            not_after = not_after.replace(tzinfo=UTC)
        remaining = (not_after - now).days
        if remaining < 0:
            results.append(
                CheckResult(
                    f"credential expiry ({name})",
                    "fail",
                    f"expired {-remaining} day(s) ago ({not_after_raw})",
                )
            )
        elif remaining < _EXPIRY_WARN_DAYS:
            results.append(
                CheckResult(
                    f"credential expiry ({name})",
                    "warn",
                    f"expires in {remaining} day(s) ({not_after_raw})",
                )
            )
        else:
            results.append(
                CheckResult(
                    f"credential expiry ({name})",
                    "ok",
                    f"{remaining} day(s) remaining",
                )
            )
    return results


def _check_graph_scope(config: Mapping[str, Any]) -> list[CheckResult]:
    collectors = config.get("collectors")
    sections = collectors if isinstance(collectors, Mapping) else {}
    entra = sections.get("entra")
    section = entra if isinstance(entra, Mapping) else {}
    if section.get("include_grants") and not section.get("include_grants_justification"):
        return [
            CheckResult(
                "graph scope",
                "warn",
                "collectors.entra.include_grants is enabled without "
                "include_grants_justification — DelegatedPermissionGrant.Read.All "
                "is broader than the minimal scope (SEC-D3); record why grants "
                "are in scope",
            )
        ]
    return [CheckResult("graph scope", "ok", "minimal Graph scope configuration")]


def _check_proxy_ca(env: Mapping[str, str]) -> list[CheckResult]:
    results: list[CheckResult] = []
    ca_bundle = env.get("AGENTSPM_CA_BUNDLE")
    if ca_bundle and not Path(ca_bundle).is_file():
        results.append(
            CheckResult(
                "ca bundle", "fail", f"AGENTSPM_CA_BUNDLE={ca_bundle} does not exist"
            )
        )
    elif ca_bundle:
        results.append(CheckResult("ca bundle", "ok", ca_bundle))
    proxy = env.get("AGENTSPM_HTTPS_PROXY") or env.get("HTTPS_PROXY")
    if proxy and not proxy.startswith(("http://", "https://")):
        results.append(
            CheckResult(
                "proxy",
                "warn",
                f"proxy URL {_mask_proxy_credentials(proxy)!r} has no http(s) scheme",
            )
        )
    elif proxy:
        results.append(CheckResult("proxy", "ok", _mask_proxy_credentials(proxy)))
    if not results:
        results.append(CheckResult("proxy/ca", "ok", "no proxy or CA override set"))
    return results


def run_doctor(
    config: Mapping[str, Any],
    *,
    env: Mapping[str, str] | None = None,
    config_path: Path | None = None,
    config_is_example: bool = False,
    now: datetime | None = None,
) -> list[CheckResult]:
    """Run every preflight check; the caller exits non-zero on any fail."""
    environment: Mapping[str, str] = env if env is not None else dict(os.environ)
    reference_now = now if now is not None else datetime.now(UTC)
    results: list[CheckResult] = []
    results.extend(_check_opa(config, environment))
    results.extend(_check_policy_pack(config, environment))
    results.extend(
        _check_permissions(
            config, environment, config_path, config_is_example=config_is_example
        )
    )
    results.extend(_check_graph_db(config, environment))
    results.extend(_check_age(config, environment))
    results.extend(_check_credentials(config, reference_now))
    results.extend(_check_graph_scope(config))
    results.extend(_check_proxy_ca(environment))
    return results


def has_failures(results: list[CheckResult]) -> bool:
    return any(result.status == "fail" for result in results)


__all__ = [
    "DEFAULT_AGE_PATH",
    "ENV_AGE_PATH",
    "MIN_AGE_RECIPIENTS",
    "CheckResult",
    "age_recipients_from_config",
    "has_failures",
    "resolve_age_path",
    "run_doctor",
]
