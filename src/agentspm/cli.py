"""agentspm CLI (AK-06): scan -> evaluate -> report, plus export and doctor.

Pipeline (ADR-0001): **collect -> validate -> merge -> derive** (``scan``) ->
**evaluate** (pinned OPA, hard fail on any engine problem) -> **report**
(redacted by default; the full profile never leaves the evidence store).

Exit codes:

* ``scan``: non-zero ONLY for a configuration error (2), an empty graph
  after the scan (1), or ``--strict`` with a degraded run (1). A failing
  collector alone degrades to a partial scan — the previous snapshot stays
  and the report shows the staleness.
* ``evaluate``: any OPA problem is a hard fail (1) — never default results.
* ``report``: refusing to write a full profile outside the evidence store,
  or failing the redaction gate, exits 1.
* ``export``: fewer than two age recipients is refused (1).
* ``doctor``: any failing check exits 1 with a readable list.

Everything tenant-specific comes from the deployment YAML + ``AGENTSPM_*``
environment variables (FR-D5); this module never hard-codes tenant state.
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import tarfile
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

import structlog
import typer

from agentspm.collectors import (
    Collector,
    CollectorConfigError,
    build_enabled_collectors,
    collector_registry,
    load_config,
    run_collectors,
)
from agentspm.doctor import (
    MIN_AGE_RECIPIENTS,
    age_recipients_from_config,
    has_failures,
    resolve_age_path,
    run_doctor,
)
from agentspm.evaluate import EvaluateError, find_policies_dir, run_evaluate
from agentspm.graph.derive import DeriveConfigError, DeriveSettings, derive
from agentspm.graph.store import GraphStore
from agentspm.report import (
    META_DROPPED_DOCUMENTS,
    META_SCAN_COLLECTORS,
    META_SCAN_ID,
    META_SCAN_TIME,
    META_SYNTHETIC_DATA,
    REPORT_FORMATS,
    REPORT_PROFILES,
    ReportError,
    active_retention,
    build_report,
    load_controls,
    resolve_evidence_store,
)
from agentspm.report.json import render_json
from agentspm.report.md import render_md
from agentspm.report.redact import (
    Pseudonymizer,
    RedactionError,
    assert_no_personal_identifiers,
    configure_logging,
    load_or_create_key,
    redact_structure,
    resolve_pseudo_key_path,
)
from agentspm.report.sarif import render_sarif

log = structlog.get_logger(__name__)

ENV_CONFIG = "AGENTSPM_CONFIG"
ENV_DB = "AGENTSPM_DB"

DEFAULT_DB = "agentspm.sqlite"
#: The example config that ships in the repo and is never a production config.
#: It must be named explicitly (`--config deploy/agentspm.example.yaml`); it is
#: no longer auto-discovered from the working directory (audit 2A1).
_EXAMPLE_CONFIG = "deploy/agentspm.example.yaml"

EXIT_ERROR = 1
EXIT_CONFIG = 2

MOCK_COLLECTOR = "mock-gateway"

app = typer.Typer(
    name="agentspm",
    help="Agent security posture: collect, evaluate against the policy pack, report.",
    no_args_is_help=True,
    add_completion=False,
)

ConfigOption = Annotated[
    Path | None,
    typer.Option(
        "--config",
        envvar=ENV_CONFIG,
        help="Deployment YAML. Required to configure collectors/OPA; no implicit "
        "./agentspm.yaml is read (audit 2A1). Omit to run with defaults.",
    ),
]
DbOption = Annotated[
    Path | None,
    typer.Option("--db", envvar=ENV_DB, help="SQLite graph database path."),
]


def _fail(message: str, exit_code: int = EXIT_ERROR) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(exit_code)


def _load_cli_config(config_opt: Path | None) -> tuple[dict[str, Any], Path | None]:
    """Load the deployment config from --config / AGENTSPM_CONFIG only.

    There is deliberately NO implicit ``./agentspm.yaml`` discovery (audit 2A1).
    agentspm frequently runs in CI over an untrusted checkout; an
    attacker-planted ``agentspm.yaml`` in the working directory could otherwise
    redirect which OPA binary ``evaluate`` runs (and the sha256 it is "pinned"
    against), or exfiltrate a chosen environment secret through a collector's
    ``token_env``. The config must be named explicitly; a missing one is fine —
    the run proceeds with built-in defaults.
    """
    if config_opt is None:
        return {}, None
    if not config_opt.is_file():
        raise _fail(f"config file not found: {config_opt}", EXIT_CONFIG)
    try:
        return load_config(config_opt), config_opt
    except (CollectorConfigError, OSError, ValueError) as exc:
        raise _fail(f"cannot load config {config_opt}: {exc}", EXIT_CONFIG) from exc


def _db_path(db_opt: Path | None, config: Mapping[str, Any]) -> Path:
    if db_opt is not None:
        path = db_opt
    else:
        configured = config.get("database")
        if isinstance(configured, str) and configured:
            path = Path(configured)
        else:
            # No explicit DB: default INTO the evidence store (0700) when one is
            # set, not the world-readable working directory — the graph DB holds
            # personal data (audit A5). Falls back to the cwd otherwise.
            try:
                evidence = resolve_evidence_store(config)
            except Exception:
                evidence = None
            path = Path(evidence) / DEFAULT_DB if evidence is not None else Path(DEFAULT_DB)
    # A missing parent directory otherwise surfaces as a raw sqlite
    # "unable to open database file" traceback (audit 2A11); say it plainly.
    parent = path.parent
    if str(parent) not in ("", ".") and not parent.exists():
        raise _fail(
            f"database directory {parent} does not exist — create it (0700) or "
            "point --db / evidence_store / AGENTSPM_EVIDENCE_STORE at an existing one",
            EXIT_CONFIG,
        )
    return path


def _freshness_path(db_path: Path) -> Path:
    return db_path.with_suffix(".freshness.json")


@app.callback()
def _main() -> None:
    configure_logging()


# -- scan ---------------------------------------------------------------------


def _build_selected_collectors(
    names: list[str], config: Mapping[str, Any]
) -> list[Collector]:
    registry = collector_registry()
    sections_raw = config.get("collectors")
    sections = sections_raw if isinstance(sections_raw, Mapping) else {}
    collectors: list[Collector] = []
    for name in names:
        factory = registry.get(name)
        if factory is None:
            raise _fail(
                f"unknown collector {name!r}; registered: "
                f"{', '.join(sorted(registry))}",
                EXIT_CONFIG,
            )
        section_raw = sections.get(name)
        section = dict(section_raw) if isinstance(section_raw, Mapping) else {}
        try:
            collectors.append(factory(section, dict(os.environ)))
        except CollectorConfigError as exc:
            raise _fail(str(exc), EXIT_CONFIG) from exc
    return collectors


@app.command()
def scan(
    collector: Annotated[
        list[str] | None,
        typer.Option(
            "--collector",
            help="Run only this collector (repeatable); default: all enabled in the config.",
        ),
    ] = None,
    config: ConfigOption = None,
    db: DbOption = None,
    strict: Annotated[
        bool,
        typer.Option(
            "--strict",
            help="Exit non-zero when any collector failed, degraded to partial, "
            "or dropped documents.",
        ),
    ] = False,
) -> None:
    """Collect -> validate -> merge -> derive into the SQLite graph."""
    cfg, _ = _load_cli_config(config)
    database = _db_path(db, cfg)
    store = GraphStore(database)

    if collector:
        collectors = _build_selected_collectors(list(collector), cfg)
    else:
        try:
            collectors = build_enabled_collectors(cfg)
        except CollectorConfigError as exc:
            raise _fail(str(exc), EXIT_CONFIG) from exc
        if not collectors:
            typer.echo(
                "no collectors enabled in the config and none selected via "
                "--collector; nothing was collected",
                err=True,
            )

    try:
        derive_settings = DeriveSettings.from_config(cfg)
    except DeriveConfigError as exc:
        raise _fail(str(exc), EXIT_CONFIG) from exc

    outcomes = run_collectors(store, collectors)
    events = [event for outcome in outcomes for event in outcome.events]
    derive_result = derive(store, events, derive_settings)

    scan_id = str(uuid.uuid4())
    scan_time = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    collectors_meta = {
        outcome.collector: {
            "status": outcome.status,
            "documents": outcome.documents,
            "dropped": outcome.dropped,
            "warnings": list(outcome.warnings),
        }
        for outcome in outcomes
    }
    dropped_total = sum(outcome.dropped for outcome in outcomes)
    dropped_by_collector = {
        outcome.collector: outcome.dropped for outcome in outcomes if outcome.dropped
    }
    synthetic = MOCK_COLLECTOR in {c.name for c in collectors} or (
        MOCK_COLLECTOR in store.collectors_with_contributions()
    )

    store.set_meta(META_SCAN_ID, scan_id)
    store.set_meta(META_SCAN_TIME, scan_time)
    store.set_meta_json(META_SCAN_COLLECTORS, collectors_meta)
    store.set_meta_json(
        META_DROPPED_DOCUMENTS,
        {"total": dropped_total, "by_collector": dropped_by_collector},
    )
    store.set_meta(META_SYNTHETIC_DATA, "true" if synthetic else "false")

    freshness = {
        "scan_id": scan_id,
        "scan_time": scan_time,
        "graph_hash": derive_result.graph_hash,
        "collectors": collectors_meta,
    }
    freshness_path = _freshness_path(database)
    freshness_path.write_text(
        json.dumps(freshness, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    # Freshness carries collector URNs/counts — keep it 0600 like the DB (A5).
    with contextlib.suppress(OSError):
        freshness_path.chmod(0o600)

    assets_total = len(store.list_asset_rows())
    for outcome in outcomes:
        typer.echo(
            f"collector {outcome.collector}: {outcome.status} "
            f"({outcome.documents} documents, {outcome.dropped} dropped)"
        )
    typer.echo(
        f"scan {scan_id}: {assets_total} assets in graph, "
        f"graph_hash {derive_result.graph_hash[:16]}…, freshness {freshness_path}"
    )

    if assets_total == 0:
        raise _fail("scan produced an empty graph (0 assets)")
    if strict:
        degraded = [
            outcome.collector
            for outcome in outcomes
            if outcome.status in ("failed", "partial") or outcome.dropped
        ]
        if degraded:
            raise _fail(
                "--strict: degraded collectors: " + ", ".join(sorted(degraded))
            )


# -- evaluate -------------------------------------------------------------------


@app.command()
def evaluate(
    config: ConfigOption = None,
    db: DbOption = None,
) -> None:
    """Evaluate the graph with the pinned OPA binary (hard fail on any error)."""
    cfg, _ = _load_cli_config(config)
    store = GraphStore(_db_path(db, cfg))
    try:
        result = run_evaluate(store, cfg)
    except EvaluateError as exc:
        raise _fail(str(exc)) from exc
    typer.echo(
        f"evaluate: {result.findings_stored} findings stored "
        f"({result.findings_dropped} dropped by validation), "
        f"policy pack {result.policy_pack_version}, opa {result.opa_path}"
    )


# -- report ---------------------------------------------------------------------


def _render(
    report_model: dict[str, Any],
    fmt: str,
    controls: list[dict[str, Any]] | None,
) -> str:
    if fmt == "md":
        return render_md(report_model, controls)
    if fmt == "json":
        return render_json(report_model)
    if controls is None:
        raise _fail("SARIF output needs controls.yaml (policy pack not found)")
    return render_sarif(report_model, controls)


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
    except ValueError:
        return False
    return True


@app.command()
def report(
    fmt: Annotated[
        str, typer.Option("--format", help="Output format: md, json or sarif.")
    ] = "md",
    profile: Annotated[
        str,
        typer.Option(
            "--profile",
            help="redacted (default, pseudonymized) or full (evidence store only).",
        ),
    ] = "redacted",
    out: Annotated[Path | None, typer.Option("--out", help="Output path.")] = None,
    config: ConfigOption = None,
    db: DbOption = None,
) -> None:
    """Render the posture report (redacted by default)."""
    if fmt not in REPORT_FORMATS:
        raise _fail(f"unknown format {fmt!r} (use md, json or sarif)", EXIT_CONFIG)
    if profile not in REPORT_PROFILES:
        raise _fail(f"unknown profile {profile!r} (use redacted or full)", EXIT_CONFIG)
    cfg, _ = _load_cli_config(config)
    store = GraphStore(_db_path(db, cfg))

    # Load the control pack up front: it drives SARIF rules AND the per-finding
    # trust label (computed from the decisive inputs' provenance, audit 0.1.5).
    controls: list[dict[str, Any]] | None
    try:
        controls = load_controls(find_policies_dir(cfg))
    except (EvaluateError, ReportError) as exc:
        if fmt == "sarif":
            raise _fail(f"SARIF needs the policy pack metadata: {exc}") from exc
        controls = None

    try:
        report_model = build_report(store, cfg, profile=profile, controls=controls)
    except ReportError as exc:
        raise _fail(str(exc)) from exc

    evidence_store = resolve_evidence_store(cfg)
    extension = {"md": "md", "json": "json", "sarif": "sarif"}[fmt]

    if profile == "full":
        # The full profile NEVER leaves the evidence store (GAP-GDPR-03).
        if evidence_store is None:
            raise _fail(
                "full profile requires an evidence store (set evidence_store "
                "in the config or AGENTSPM_EVIDENCE_STORE)"
            )
        target = (
            out
            if out is not None
            else evidence_store / "reports" / f"agentspm-report-full.{extension}"
        )
        if not _is_within(target, evidence_store):
            raise _fail(
                f"refusing to write a full-profile report outside the evidence "
                f"store ({evidence_store}); target was {target}"
            )
        rendered = _render(report_model, fmt, controls)
    else:
        target = out if out is not None else Path(f"agentspm-report.{extension}")
        key_path = resolve_pseudo_key_path(evidence_store)
        if key_path is None:
            raise _fail(
                "redacted profile needs the pseudonymization key: set "
                "AGENTSPM_PSEUDO_KEY_PATH or configure the evidence store "
                "(evidence_store / AGENTSPM_EVIDENCE_STORE)"
            )
        pseudo = Pseudonymizer(load_or_create_key(key_path))
        report_model = redact_structure(report_model, pseudo)
        rendered = _render(report_model, fmt, controls)
        try:
            assert_no_personal_identifiers(rendered)
        except RedactionError as exc:
            raise _fail(str(exc)) from exc
        # alias -> value mapping is personal data: evidence store only (RP-05).
        pseudo.write_mapping(key_path.parent)

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(rendered, encoding="utf-8")
    if profile == "full":
        target.parent.chmod(0o700)
        target.chmod(0o600)
    typer.echo(f"report written: {target} (format {fmt}, profile {profile})")


# -- export ---------------------------------------------------------------------


@app.command()
def export(
    encrypt: Annotated[
        list[str] | None,
        typer.Option(
            "--encrypt",
            help="age recipient as age:<recipient> (repeatable; >= 2 required).",
        ),
    ] = None,
    out: Annotated[
        Path | None, typer.Option("--out", help="Output path for the .tar.age snapshot.")
    ] = None,
    config: ConfigOption = None,
    db: DbOption = None,
) -> None:
    """Write an age-encrypted snapshot (database + reports) — >= 2 recipients."""
    cfg, _ = _load_cli_config(config)
    recipients: list[str] = []
    for entry in encrypt or []:
        if not entry.startswith("age:"):
            raise _fail(
                f"--encrypt expects age:<recipient>, got {entry!r}", EXIT_CONFIG
            )
        value = entry[len("age:") :]
        if value and value not in recipients:
            recipients.append(value)
    for value in age_recipients_from_config(cfg):
        if value not in recipients:
            recipients.append(value)
    if len(recipients) < MIN_AGE_RECIPIENTS:
        raise _fail(
            f"export refused: {len(recipients)} age recipient(s) provided, "
            f"at least {MIN_AGE_RECIPIENTS} required (a single lost key must "
            "not strand the evidence)"
        )

    age_path = resolve_age_path(dict(os.environ))
    if age_path is None:
        raise _fail(
            "age binary not found (ASSUM-08: the export uses the system age "
            "binary — install age or set AGENTSPM_AGE_PATH)"
        )

    database = _db_path(db, cfg)
    if not database.is_file():
        raise _fail(f"database not found: {database} — run `agentspm scan` first")
    evidence_store = resolve_evidence_store(cfg)
    if out is not None:
        target = out
    elif evidence_store is not None:
        target = evidence_store / "exports" / "agentspm-export.tar.age"
    else:
        raise _fail(
            "no --out given and no evidence store configured for the default "
            "export location"
        )

    members: list[tuple[Path, str]] = [(database, f"db/{database.name}")]
    freshness_path = _freshness_path(database)
    if freshness_path.is_file():
        members.append((freshness_path, f"db/{freshness_path.name}"))
    if evidence_store is not None:
        reports_dir = evidence_store / "reports"
        if reports_dir.is_dir():
            members.extend(
                (path, f"reports/{path.relative_to(reports_dir)}")
                for path in sorted(reports_dir.rglob("*"))
                if path.is_file()
            )

    target.parent.mkdir(parents=True, exist_ok=True)
    if evidence_store is not None and _is_within(target, evidence_store):
        target.parent.chmod(0o700)
    # audit 2A12: the snapshot tar is streamed straight into `age` via a pipe —
    # the plaintext never touches the disk, so a hard-killed process cannot
    # leave an unencrypted copy of the database behind.
    argv = [str(age_path)]
    for recipient in recipients:
        argv += ["-r", recipient]
    argv += ["-o", str(target)]
    proc = subprocess.Popen(  # no shell; plaintext goes through stdin only
        argv, stdin=subprocess.PIPE, stderr=subprocess.PIPE
    )
    stdin, stderr_pipe = proc.stdin, proc.stderr
    if stdin is None or stderr_pipe is None:  # pragma: no cover — PIPE guarantees
        proc.kill()
        proc.wait()
        raise _fail("age process pipes unavailable")
    try:
        try:
            with tarfile.open(mode="w|", fileobj=stdin) as archive:
                for source, arcname in members:
                    archive.add(source, arcname=arcname)
        finally:
            with contextlib.suppress(OSError):
                stdin.close()
    except BrokenPipeError:
        pass  # age exited early; the exit code below carries the reason
    except BaseException:
        proc.kill()
        proc.wait()
        target.unlink(missing_ok=True)  # never leave half-written ciphertext
        raise
    stderr_text = stderr_pipe.read().decode("utf-8", "replace")
    if proc.wait() != 0:
        target.unlink(missing_ok=True)  # never leave half-written ciphertext
        raise _fail(f"age encryption failed: {stderr_text.strip()}")
    target.chmod(0o600)
    typer.echo(
        f"export written: {target} ({len(members)} file(s), "
        f"{len(recipients)} age recipients)"
    )


# -- doctor ---------------------------------------------------------------------


# -- purge ----------------------------------------------------------------------


def _parse_older_than(value: str) -> int:
    """``90d`` / ``90`` -> days; anything else is a config error."""
    text = value.strip().lower()
    if text.endswith("d"):
        text = text[:-1]
    if not text.isdigit():
        raise _fail(
            f"invalid --older-than {value!r}: use a day count like 90 or 90d",
            EXIT_CONFIG,
        )
    return int(text)


@app.command()
def purge(
    older_than: Annotated[
        str | None,
        typer.Option(
            "--older-than",
            help="Age threshold in days (e.g. 90d). Default: retention.raw_days "
            "from the config (the same number the report header prints).",
        ),
    ] = None,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Count what would be deleted; delete nothing."),
    ] = False,
    config: ConfigOption = None,
    db: DbOption = None,
) -> None:
    """Enforce the declared retention: delete graph rows and full-profile
    reports older than the threshold (GAP-GDPR-08).

    Scope: the graph database and ``<evidence_store>/reports/``. NOT covered:
    redacted reports written outside the evidence store (the tool cannot know
    where they live) and the pseudonymization key/mapping (deleting the mapping
    would break linkability of reports still within retention). Rows without a
    parseable timestamp are never deleted. A real purge writes an enforcement
    marker into ``meta`` (key ``purge:last``).
    """
    from agentspm.purge import (
        purge_report_files,
        purge_store,
        write_purge_marker,
    )

    cfg, _ = _load_cli_config(config)
    retention = active_retention(cfg)
    days = _parse_older_than(older_than) if older_than is not None else retention["raw_days"]
    cutoff = datetime.now(tz=UTC) - timedelta(days=days)

    store = GraphStore(_db_path(db, cfg))
    result = purge_store(store, cutoff, dry_run=dry_run)
    result.report_files = purge_report_files(
        resolve_evidence_store(cfg), cutoff, dry_run=dry_run
    )

    verb = "would delete" if dry_run else "deleted"
    typer.echo(
        f"purge ({'dry run, ' if dry_run else ''}older than {days}d, "
        f"cutoff {result.cutoff}):"
    )
    typer.echo(
        f"  rows {verb}: assets={result.assets} contributions={result.contributions} "
        f"edges={result.edges} provenance={result.provenance} findings={result.findings}"
    )
    typer.echo(f"  report files {verb}: {len(result.report_files)}")
    for path in result.report_files:
        typer.echo(f"    {path}")
    if not dry_run:
        write_purge_marker(store, result)
        typer.echo("  enforcement marker written (meta key purge:last)")


@app.command()
def doctor(config: ConfigOption = None) -> None:
    """Preflight checks: OPA pin, capabilities, permissions, age, credentials."""
    cfg, config_path = _load_cli_config(config)
    # The shipped example is now named explicitly (no auto-discovery), but it is
    # still the shipped example — skip the 0600 permission warning on it.
    is_example = config_path is not None and (
        config_path.as_posix() == _EXAMPLE_CONFIG
    )
    results = run_doctor(cfg, config_path=config_path, config_is_example=is_example)
    for result in results:
        typer.echo(str(result))
    failures = [result for result in results if result.status == "fail"]
    if has_failures(results):
        typer.echo(
            f"doctor: {len(failures)} check(s) failed "
            f"({', '.join(result.name for result in failures)})",
            err=True,
        )
        raise typer.Exit(EXIT_ERROR)
    typer.echo("doctor: all checks passed")


if __name__ == "__main__":  # pragma: no cover
    app()
