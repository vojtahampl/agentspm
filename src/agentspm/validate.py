"""Two-stage document validation for the v0.1 contracts.

Behavior (binding, from the dev plan):

* An invalid document is **dropped** and logged with ``structlog`` warning
  carrying the collector, the ``raw_ref`` pointer, and the list of validation
  errors. A document is **never silently repaired** — no coercion, no default
  filling, no partial acceptance.
* Dropped documents are counted (total and per collector); the counters feed
  the coverage section of the report.
* INV-02: a *valid* document with null (unknown) attributes flows through —
  unknown data is the policy stage's business and yields ``unknown`` findings,
  never ``fail``. Validation drops are about malformed documents only.

Stages: JSON Schema 2020-12 first (authoritative contract, also gates
``x-<org>`` extension keys), then the hand-written Pydantic models
(:mod:`agentspm.models`) for typed access.

Note: ``format: date-time`` is an annotation at the JSON Schema stage (no
format checker dependency); timestamps are strictly enforced by the Pydantic
stage.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path
from typing import Any

import structlog
import yaml
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from agentspm.models import ASSET_ADAPTER, FINDING_ADAPTER, AssetDocument, Finding

log = structlog.get_logger(__name__)

SCHEMA_DIR_ENV = "AGENTSPM_SCHEMA_DIR"
ASSET_SCHEMA_FILENAME = "agentspm.schema.json"
FINDINGS_SCHEMA_FILENAME = "findings.schema.json"
_MAX_LOGGED_ERRORS = 20


def find_schema_dir() -> Path:
    """Locate the directory containing the v0.1 JSON Schemas.

    Resolution order: ``AGENTSPM_SCHEMA_DIR`` env var, the packaged copy
    (wheel ships ``agentspm/schema/v0.1``), then the repo checkout layout
    (``<repo>/schema/v0.1``).
    """
    candidates: list[Path] = []
    env = os.environ.get(SCHEMA_DIR_ENV)
    if env:
        candidates.append(Path(env))
    here = Path(__file__).resolve()
    candidates.append(here.parent / "schema" / "v0.1")  # packaged (wheel)
    candidates.append(here.parents[2] / "schema" / "v0.1")  # repo checkout (src layout)
    for candidate in candidates:
        if (candidate / ASSET_SCHEMA_FILENAME).is_file():
            return candidate
    raise FileNotFoundError(
        f"Cannot locate schema directory with {ASSET_SCHEMA_FILENAME}; "
        f"tried: {', '.join(str(c) for c in candidates)}"
    )


def load_schema(filename: str, schema_dir: Path | None = None) -> dict[str, Any]:
    directory = schema_dir if schema_dir is not None else find_schema_dir()
    with (directory / filename).open(encoding="utf-8") as handle:
        schema: dict[str, Any] = json.load(handle)
    return schema


def load_document(path: Path) -> Any:
    """Load one YAML (or JSON) document from disk, without any conversion."""
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def _format_schema_errors(validator: Draft202012Validator, document: object) -> list[str]:
    errors = []
    for error in validator.iter_errors(document):
        # Descend into composite (oneOf) errors so the log names the real cause
        # (e.g. a missing 'source') instead of only the oneOf wrapper message.
        leaves = error.context if error.context else [error]
        for leaf in leaves:
            location = "/".join(str(part) for part in leaf.absolute_path) or "<root>"
            errors.append(f"{location}: {leaf.message}")
    errors.sort()
    if len(errors) > _MAX_LOGGED_ERRORS:
        errors = [*errors[:_MAX_LOGGED_ERRORS], f"... {len(errors) - _MAX_LOGGED_ERRORS} more"]
    return errors


def _format_pydantic_errors(exc: ValidationError) -> list[str]:
    errors = []
    for item in exc.errors():
        location = "/".join(str(part) for part in item["loc"]) or "<root>"
        errors.append(f"{location}: {item['msg']}")
    return errors[:_MAX_LOGGED_ERRORS]


class DocumentValidator:
    """Validates asset documents and findings; drops and counts invalid ones.

    The drop counters are part of the report-coverage contract: the report must
    state how many documents were dropped (and per which collector) so that a
    'clean' report cannot hide discarded input.
    """

    def __init__(self, schema_dir: Path | None = None) -> None:
        directory = schema_dir if schema_dir is not None else find_schema_dir()
        self._asset_validator = Draft202012Validator(
            load_schema(ASSET_SCHEMA_FILENAME, directory)
        )
        self._finding_validator = Draft202012Validator(
            load_schema(FINDINGS_SCHEMA_FILENAME, directory)
        )
        self.dropped_total: int = 0
        self.dropped_by_collector: Counter[str] = Counter()

    def _drop(self, *, contract: str, collector: str, raw_ref: str, errors: list[str]) -> None:
        self.dropped_total += 1
        self.dropped_by_collector[collector] += 1
        log.warning(
            "invalid_document_dropped",
            contract=contract,
            collector=collector,
            raw_ref=raw_ref,
            error_count=len(errors),
            errors=errors,
        )

    def validate_asset(
        self, document: object, *, collector: str, raw_ref: str
    ) -> AssetDocument | None:
        """Validate one asset document; return the typed model or ``None`` (dropped)."""
        schema_errors = _format_schema_errors(self._asset_validator, document)
        if schema_errors:
            self._drop(
                contract="asset", collector=collector, raw_ref=raw_ref, errors=schema_errors
            )
            return None
        try:
            return ASSET_ADAPTER.validate_python(document)
        except ValidationError as exc:
            self._drop(
                contract="asset",
                collector=collector,
                raw_ref=raw_ref,
                errors=_format_pydantic_errors(exc),
            )
            return None

    def validate_finding(
        self, document: object, *, collector: str = "policy", raw_ref: str = "<findings>"
    ) -> Finding | None:
        """Validate one finding (policy -> reporter contract); drop semantics as above."""
        schema_errors = _format_schema_errors(self._finding_validator, document)
        if schema_errors:
            self._drop(
                contract="finding", collector=collector, raw_ref=raw_ref, errors=schema_errors
            )
            return None
        try:
            return FINDING_ADAPTER.validate_python(document)
        except ValidationError as exc:
            self._drop(
                contract="finding",
                collector=collector,
                raw_ref=raw_ref,
                errors=_format_pydantic_errors(exc),
            )
            return None

    def coverage_stats(self) -> dict[str, Any]:
        """Drop counters for the report-coverage section."""
        return {
            "dropped_total": self.dropped_total,
            "dropped_by_collector": dict(self.dropped_by_collector),
        }
