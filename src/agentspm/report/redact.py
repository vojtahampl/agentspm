"""Deterministic pseudonymization + log redaction (GAP-GDPR-03, SR-04).

Redaction contract (binding, from the dev plan and the F4 delta addendum):

* **Deterministic pseudonymization**: HMAC-SHA256 over the original value
  with a per-deployment key -> stable aliases (``user-<hex>`` for UPNs /
  e-mail addresses / person object ids, ``committer-<hex>`` for git
  identities). Two runs over the same data with the same key produce the
  same aliases (FR-10), so redacted reports stay diffable.
* **Key custody**: the key lives ONLY in the evidence store
  (``AGENTSPM_PSEUDO_KEY_PATH``, default ``<evidence_store>/pseudonymization.key``);
  it is generated on first use with mode 0600. The alias -> original mapping
  is itself personal data (RP-05): it is written ONLY next to the key (the
  evidence store), never into a report.
* **The redacted profile never contains a raw UPN / e-mail / person object
  id.** Structure-aware redaction handles the known person-bearing keys;
  a regex sweep over every remaining string value catches e-mail-shaped
  values anywhere; :func:`assert_no_personal_identifiers` is the final
  defense-in-depth gate over the rendered output.
* **Logs** (INV-03): :func:`redact_processor` is a structlog processor that
  scrubs e-mail/UPN-shaped values and secret-shaped tokens from every log
  event. Log scrubbing uses fixed placeholders (not aliases): logging must
  never need the pseudonymization key.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import re
import secrets
import sys
from collections.abc import Mapping, MutableMapping
from hashlib import sha256
from pathlib import Path
from typing import Any

import structlog

ENV_PSEUDO_KEY_PATH = "AGENTSPM_PSEUDO_KEY_PATH"
PSEUDO_KEY_FILENAME = "pseudonymization.key"
PSEUDO_MAP_FILENAME = "pseudonym-map.json"

_ALIAS_HEX_LEN = 10
_KEY_BYTES = 32

#: keys whose non-empty string value is a person identifier when it is
#: e-mail/UPN-shaped (team/role owner values stay readable).
_PERSON_KEYS = frozenset({"owner", "upn", "userprincipalname", "email", "mail"})
#: keys whose non-empty string value is always a git identity.
_COMMITTER_KEYS = frozenset(
    {"committer", "author", "committer_email", "author_email", "committer_identity"}
)
#: keys that carry a person/directory object id.
_OBJECT_ID_KEYS = frozenset({"object_id", "objectid"})
#: parent keys under which a generic "id" is a person object id (owner lists).
_PERSON_ID_PARENTS = frozenset({"owner", "owners"})

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

# Secret-shaped token patterns for the log filter. Literals are concatenated
# so the committed source never matches the pre-commit secret scan itself.
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"glpat-[A-Za-z0-9_\-]{10,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile("AGE-SECRET-" + "KEY-1[A-Z0-9]{10,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{8,}"),
    # JWS/JWT compact serialization (three base64url segments).
    re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}"),
    re.compile("-----BEGIN[A-Z ]*PRIVATE " + "KEY-----"),
    re.compile(r"(?i)(client_secret|password|api[_-]?key|secret)=[^\s&\"']+"),
)

_EMAIL_PLACEHOLDER = "[redacted:email]"
_SECRET_PLACEHOLDER = "[redacted:secret]"


class RedactionError(Exception):
    """A redacted output still carried a personal identifier (hard stop)."""


# -- key handling ---------------------------------------------------------------


def resolve_pseudo_key_path(
    evidence_store: Path | None, env: Mapping[str, str] | None = None
) -> Path | None:
    """Key location: env override first, else inside the evidence store."""
    environment = env if env is not None else os.environ
    override = environment.get(ENV_PSEUDO_KEY_PATH)
    if override:
        return Path(override)
    if evidence_store is not None:
        return evidence_store / PSEUDO_KEY_FILENAME
    return None


def load_or_create_key(path: Path) -> bytes:
    """Load the HMAC key; generate it on first use (0600, parent dir 0700)."""
    if path.is_file():
        key = bytes.fromhex(path.read_text(encoding="utf-8").strip())
        if len(key) < 16:
            raise RedactionError(f"pseudonymization key at {path} is too short")
        return key
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    key = secrets.token_bytes(_KEY_BYTES)
    path.write_text(key.hex() + "\n", encoding="utf-8")
    path.chmod(0o600)
    return key


class Pseudonymizer:
    """Deterministic HMAC-SHA256 aliasing; collects the alias -> value map."""

    def __init__(self, key: bytes) -> None:
        self._key = key
        #: alias -> original value; personal data, evidence store ONLY (RP-05).
        self.mapping: dict[str, str] = {}

    def alias(self, value: str, prefix: str = "user") -> str:
        digest = hmac.new(self._key, value.encode("utf-8"), sha256).hexdigest()
        alias = f"{prefix}-{digest[:_ALIAS_HEX_LEN]}"
        self.mapping[alias] = value
        return alias

    def redact_text(self, text: str, prefix: str = "user") -> str:
        """Replace every e-mail/UPN-shaped substring with its alias."""
        return EMAIL_RE.sub(lambda match: self.alias(match.group(0), prefix), text)

    def write_mapping(self, directory: Path) -> Path | None:
        """Merge the collected mapping into ``<directory>/pseudonym-map.json``.

        The mapping is personal data: it goes only next to the key (the
        evidence store path chosen by the operator) with mode 0600.
        """
        if not self.mapping:
            return None
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / PSEUDO_MAP_FILENAME
        existing: dict[str, str] = {}
        if path.is_file():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    existing = {str(k): str(v) for k, v in loaded.items()}
            except ValueError:
                existing = {}
        existing.update(self.mapping)
        path.write_text(
            json.dumps(existing, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        path.chmod(0o600)
        return path


# -- structure-aware redaction ----------------------------------------------------


def _redact_string(value: str, key: str, parent_key: str, pseudo: Pseudonymizer) -> str:
    lowered = key.lower()
    if not value:
        # "" is the known-absent convention — keep it (it is not personal data
        # and controls rely on the distinction between "" and null).
        return value
    if lowered in _COMMITTER_KEYS:
        return pseudo.alias(value, "committer")
    if lowered in _OBJECT_ID_KEYS:
        return pseudo.alias(value, "user")
    if lowered == "id" and parent_key.lower() in _PERSON_ID_PARENTS:
        return pseudo.alias(value, "user")
    if lowered in _PERSON_KEYS and "@" in value:
        return pseudo.alias(value, "user")
    # Sweep: e-mail-shaped substrings anywhere else (free-text evidence etc.).
    return pseudo.redact_text(value)


def redact_structure(
    value: Any, pseudo: Pseudonymizer, *, _key: str = "", _parent: str = ""
) -> Any:
    """Recursively pseudonymize person identifiers in a JSON-shaped structure."""
    if isinstance(value, Mapping):
        return {
            str(key): redact_structure(item, pseudo, _key=str(key), _parent=_key)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_structure(item, pseudo, _key=_key, _parent=_parent) for item in value]
    if isinstance(value, str):
        return _redact_string(value, _key, _parent, pseudo)
    return value


def assert_no_personal_identifiers(text: str) -> None:
    """Defense-in-depth gate: a redacted output must carry no e-mail/UPN."""
    match = EMAIL_RE.search(text)
    if match:
        raise RedactionError(
            "redacted output still contains an e-mail/UPN-shaped value; "
            "refusing to write it (GAP-GDPR-03)"
        )


# -- structlog redaction processor (INV-03) ----------------------------------------


def _scrub_text(text: str) -> str:
    scrubbed = EMAIL_RE.sub(_EMAIL_PLACEHOLDER, text)
    for pattern in _SECRET_PATTERNS:
        scrubbed = pattern.sub(_SECRET_PLACEHOLDER, scrubbed)
    return scrubbed


def _scrub_value(value: Any) -> Any:
    if isinstance(value, str):
        return _scrub_text(value)
    if isinstance(value, Mapping):
        return {key: _scrub_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub_value(item) for item in value]
    return value


def redact_processor(
    logger: object, method_name: str, event_dict: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    """structlog processor: no UPN/e-mail/secret-shaped value reaches a log."""
    for key in list(event_dict):
        event_dict[key] = _scrub_value(event_dict[key])
    return event_dict


class _StderrLogger:
    """Writes rendered log lines to the CURRENT ``sys.stderr``.

    Unlike ``PrintLoggerFactory(sys.stderr)`` this resolves the stream at call
    time, so a replaced/closed stderr (test runners, daemonization) never
    leaves structlog holding a dead file handle.
    """

    def msg(self, message: str) -> None:
        print(message, file=sys.stderr)

    debug = info = warning = error = critical = exception = fatal = msg


def configure_logging(level: int = logging.INFO) -> None:
    """CLI logging: structlog to stderr with the redaction processor FIRST."""
    structlog.configure(
        processors=[
            redact_processor,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.dev.ConsoleRenderer(colors=False),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level),
        logger_factory=lambda *args: _StderrLogger(),
        cache_logger_on_first_use=False,
    )


__all__ = [
    "EMAIL_RE",
    "ENV_PSEUDO_KEY_PATH",
    "PSEUDO_KEY_FILENAME",
    "PSEUDO_MAP_FILENAME",
    "Pseudonymizer",
    "RedactionError",
    "assert_no_personal_identifiers",
    "configure_logging",
    "load_or_create_key",
    "redact_processor",
    "redact_structure",
    "resolve_pseudo_key_path",
]
