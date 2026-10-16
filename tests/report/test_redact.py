"""Redaction unit tests (GAP-GDPR-03, INV-03): pseudonymization + log filter.

All identifiers are synthetic (example.* domains, documented GUID constants);
seeded secret-shaped strings are built by concatenation so this file never
matches the secret scans itself.
"""

from __future__ import annotations

import json
import stat
from pathlib import Path
from typing import Any

import pytest

from agentspm.report.redact import (
    PSEUDO_MAP_FILENAME,
    Pseudonymizer,
    RedactionError,
    assert_no_personal_identifiers,
    load_or_create_key,
    redact_processor,
    redact_structure,
    resolve_pseudo_key_path,
)

SYNTHETIC_OBJECT_ID = "33333333-3333-4333-8333-333333333333"


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_key_generated_on_first_use_with_0600(tmp_path: Path) -> None:
    key_path = tmp_path / "evidence" / "pseudonymization.key"
    key = load_or_create_key(key_path)
    assert len(key) == 32
    assert _mode(key_path) == 0o600
    assert _mode(key_path.parent) == 0o700
    # Second load returns the SAME key (no rotation on read).
    assert load_or_create_key(key_path) == key


def test_hmac_aliases_are_deterministic_across_runs(tmp_path: Path) -> None:
    key_path = tmp_path / "pseudonymization.key"
    first = Pseudonymizer(load_or_create_key(key_path))
    second = Pseudonymizer(load_or_create_key(key_path))
    alias_one = first.alias("alice.admin@example.com")
    alias_two = second.alias("alice.admin@example.com")
    assert alias_one == alias_two  # TC-12: 2 runs = same alias
    assert alias_one.startswith("user-")
    assert "alice" not in alias_one
    # A different key yields a different alias (the key is the secret).
    other = Pseudonymizer(load_or_create_key(tmp_path / "other.key"))
    assert other.alias("alice.admin@example.com") != alias_one


def test_structure_redaction_covers_person_keys_and_sweep() -> None:
    pseudo = Pseudonymizer(b"k" * 32)
    structure: dict[str, Any] = {
        "owner": "alice.admin@example.com",
        "team_owner": {"owner": "team-claims"},  # role name, not personal data
        "known_absent": {"owner": ""},
        "committer": "Synthetic Dev <dev@example.org>",
        "x-ms-entra": {
            "object_id": SYNTHETIC_OBJECT_ID,
            "owners": [{"id": SYNTHETIC_OBJECT_ID, "upn": "bob.ops@example.net"}],
        },
        "free_text": "contact carol.lee@example.com about this agent",
        "count": 3,
    }
    redacted = redact_structure(structure, pseudo)
    dumped = json.dumps(redacted)
    assert "@example" not in dumped
    assert SYNTHETIC_OBJECT_ID not in dumped
    assert redacted["owner"].startswith("user-")
    assert redacted["committer"].startswith("committer-")
    assert redacted["x-ms-entra"]["object_id"].startswith("user-")
    assert redacted["x-ms-entra"]["owners"][0]["id"].startswith("user-")
    assert redacted["x-ms-entra"]["owners"][0]["upn"].startswith("user-")
    # Sweep: the e-mail inside free text is aliased, the rest stays readable.
    assert redacted["free_text"].startswith("contact user-")
    assert redacted["free_text"].endswith(" about this agent")
    # Team/role owner names and the known-absent "" survive unchanged.
    assert redacted["team_owner"]["owner"] == "team-claims"
    assert redacted["known_absent"]["owner"] == ""
    assert redacted["count"] == 3
    # Every alias is recoverable from the mapping (evidence store only).
    assert set(pseudo.mapping.values()) >= {
        "alice.admin@example.com",
        "bob.ops@example.net",
        "carol.lee@example.com",
        SYNTHETIC_OBJECT_ID,
        "Synthetic Dev <dev@example.org>",
    }


def test_mapping_file_written_merged_and_0600(tmp_path: Path) -> None:
    pseudo = Pseudonymizer(b"k" * 32)
    alias = pseudo.alias("alice.admin@example.com")
    path = pseudo.write_mapping(tmp_path)
    assert path == tmp_path / PSEUDO_MAP_FILENAME
    assert path is not None and _mode(path) == 0o600
    # A later run merges instead of clobbering.
    second = Pseudonymizer(b"k" * 32)
    second.alias("bob.ops@example.net")
    second.write_mapping(tmp_path)
    merged = json.loads(path.read_text(encoding="utf-8"))
    assert merged[alias] == "alice.admin@example.com"
    assert len(merged) == 2


def test_empty_mapping_writes_nothing(tmp_path: Path) -> None:
    pseudo = Pseudonymizer(b"k" * 32)
    assert pseudo.write_mapping(tmp_path) is None
    assert not (tmp_path / PSEUDO_MAP_FILENAME).exists()


def test_resolve_key_path_env_override_and_evidence_default(tmp_path: Path) -> None:
    env = {"AGENTSPM_PSEUDO_KEY_PATH": str(tmp_path / "custom.key")}
    assert resolve_pseudo_key_path(None, env) == tmp_path / "custom.key"
    assert resolve_pseudo_key_path(tmp_path, {}) == tmp_path / "pseudonymization.key"
    assert resolve_pseudo_key_path(None, {}) is None


def test_redacted_output_gate_rejects_leftover_email() -> None:
    assert_no_personal_identifiers("all clean: user-0123456789")
    with pytest.raises(RedactionError):
        assert_no_personal_identifiers("leak: alice.admin@example.com")


def test_log_processor_scrubs_upn_and_secret_shapes() -> None:
    """INV-03 adversarial (TC-13 pattern): seeded identifiers never reach logs."""
    seeded_age_key_shape = "AGE-SECRET-" + "KEY-1" + "Q" * 20
    seeded_jwt = "eyJ" + "a" * 10 + "." + "b" * 10 + "." + "c" * 10
    event: dict[str, Any] = {
        "event": "owner alice.admin@example.com updated",
        "token": "Bearer abcdef123456",
        "identity": seeded_age_key_shape,
        "assertion": seeded_jwt,
        "nested": {"mail": "bob.ops@example.org", "items": ["carol@example.net"]},
        "count": 2,
    }
    scrubbed = redact_processor(None, "warning", event)
    dumped = json.dumps(scrubbed)
    assert "@example" not in dumped
    assert "Bearer abcdef" not in dumped
    assert seeded_age_key_shape not in dumped
    assert seeded_jwt not in dumped
    assert "[redacted:email]" in str(scrubbed["event"])
    assert scrubbed["count"] == 2


def test_log_processor_scrubs_token_assignments() -> None:
    seeded = "client_secret=" + "s3cr3tvalue123"
    scrubbed = redact_processor(None, "info", {"event": f"posting {seeded} now"})
    assert "s3cr3tvalue123" not in str(scrubbed["event"])
    assert "[redacted:secret]" in str(scrubbed["event"])
