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
    ENV_PSEUDO_MAP_MAX_ENTRIES,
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
        "team": "team-claims",  # role name under a NON-identity key: stays readable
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
    # Non-identity-key role names and the known-absent "" survive unchanged.
    assert redacted["team"] == "team-claims"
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


def test_netbios_and_bare_names_under_identity_keys_are_pseudonymized() -> None:
    """Finding #11: non-e-mail-shaped identifiers must not survive redaction.

    ``CONTOSO\\jnovak`` (down-level logon) and a bare name under an identity
    key carry no ``@``, so the e-mail-only redaction left them readable. They
    must now be pseudonymized — structurally (identity keys) and via the
    free-text sweep (DOMAIN\\user anywhere) — while "" stays untouched.
    """
    pseudo = Pseudonymizer(b"k" * 32)
    structure: dict[str, Any] = {
        "owner": "CONTOSO\\jnovak",  # domain\\user under an identity key
        "upn": "Jan Novak",  # bare personal name, not e-mail-shaped
        "mail": "",  # known-absent stays ""
        "x-ms-entra": {"owners": [{"id": "DOMAIN\\svc-bot"}]},
        "free_text": "escalate to CONTOSO\\jnovak before 9am",
        "note": "owned by the triage rota",  # plain text stays readable
    }
    redacted = redact_structure(structure, pseudo)
    dumped = json.dumps(redacted)

    assert "jnovak" not in dumped
    assert "svc-bot" not in dumped
    assert "Jan Novak" not in dumped
    assert redacted["owner"].startswith("user-")
    assert redacted["upn"].startswith("user-")
    assert redacted["x-ms-entra"]["owners"][0]["id"].startswith("user-")
    # Free-text sweep aliases the logon but leaves surrounding words readable.
    assert "CONTOSO\\jnovak" not in redacted["free_text"]
    assert redacted["free_text"].startswith("escalate to user-")
    assert redacted["free_text"].endswith(" before 9am")
    # The same value yields the same alias (HMAC determinism / linkability).
    assert redacted["owner"] == redacted["free_text"].split()[2]
    # "" and non-identifier free text are untouched.
    assert redacted["mail"] == ""
    assert redacted["note"] == "owned by the triage rota"
    # The final gate still passes over the rendered (alias-only) output.
    assert_no_personal_identifiers(dumped)
    # Every aliased identifier is recoverable from the evidence-store mapping.
    assert set(pseudo.mapping.values()) >= {
        "CONTOSO\\jnovak",
        "Jan Novak",
        "DOMAIN\\svc-bot",
    }


def test_log_processor_scrubs_netbios_logon() -> None:
    """Finding #11 (INV-03): a DOMAIN\\user logon never reaches a log line."""
    scrubbed = redact_processor(
        None, "warning", {"event": "login failed for CONTOSO\\jnovak"}
    )
    assert "CONTOSO\\jnovak" not in str(scrubbed["event"])
    assert "jnovak" not in str(scrubbed["event"])
    assert "[redacted:identity]" in str(scrubbed["event"])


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


def test_2a12_owner_subtree_aliases_every_string_team_key_stays_readable() -> None:
    """The redacted profile carries no identifier via the owner path (2A12).

    A nested owner object in free-form evidence carries person attributes
    under keys no allowlist anticipates (displayName here): everything below
    ``owner``/``owners`` is aliased. Team ownership belongs under ``team``,
    which stays readable — a team name is not personal data.
    """
    pseudo = Pseudonymizer(b"k" * 32)
    redacted = redact_structure(
        {
            "owner": {"id": SYNTHETIC_OBJECT_ID, "displayName": "Jan Novak"},
            "x-ms-entra": {"owners": [{"displayName": "Jana Nova"}]},
            "team": "platform-team",
        },
        pseudo,
    )
    assert redacted["owner"]["displayName"].startswith("user-")
    assert redacted["owner"]["id"].startswith("user-")
    assert redacted["x-ms-entra"]["owners"][0]["displayName"].startswith("user-")
    assert "Jan Novak" not in json.dumps(redacted)
    assert "Jana Nova" not in json.dumps(redacted)
    assert redacted["team"] == "platform-team"


def test_2a12_team_name_under_owner_key_is_aliased_not_readable() -> None:
    """A team name placed under the identity key still gets aliased (fail-closed):
    the reader cannot tell a team string from a person name, so the readable
    channel for team ownership is the ``team`` key, never ``owner``."""
    pseudo = Pseudonymizer(b"k" * 32)
    redacted = redact_structure({"owner": "team-claims"}, pseudo)
    assert redacted["owner"].startswith("user-")


def test_2a12_mapping_cap_evicts_only_aliases_not_seen_by_this_run(
    tmp_path: Path,
) -> None:
    """The map is bounded (audit 2A12): old aliases go first, never this run's."""
    first = Pseudonymizer(b"k" * 32)
    for index in range(4):
        first.alias(f"user{index}@example.com")
    first.write_mapping(tmp_path)

    second = Pseudonymizer(b"k" * 32)
    kept_alias = second.alias("fresh.person@example.net")
    path = second.write_mapping(tmp_path, max_entries=3)
    assert path is not None
    merged = json.loads(path.read_text(encoding="utf-8"))
    assert len(merged) == 3
    assert merged[kept_alias] == "fresh.person@example.net"
    # Deterministic eviction: sorted alias order over the not-seen-this-run set.
    survivors = set(merged) - {kept_alias}
    evictable = sorted(set(first.mapping))
    assert survivors == set(evictable[2:])


def test_2a12_mapping_cap_never_drops_the_current_run(tmp_path: Path) -> None:
    pseudo = Pseudonymizer(b"k" * 32)
    aliases = [pseudo.alias(f"person{index}@example.com") for index in range(5)]
    path = pseudo.write_mapping(tmp_path, max_entries=2)
    assert path is not None
    merged = json.loads(path.read_text(encoding="utf-8"))
    # Over the cap, but the map must still cover the report just written.
    assert set(merged) == set(aliases)


def test_2a12_mapping_cap_zero_disables_and_env_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = Pseudonymizer(b"k" * 32)
    for index in range(4):
        first.alias(f"user{index}@example.com")
    first.write_mapping(tmp_path, max_entries=0)  # 0 = unbounded
    merged = json.loads((tmp_path / PSEUDO_MAP_FILENAME).read_text(encoding="utf-8"))
    assert len(merged) == 4

    monkeypatch.setenv(ENV_PSEUDO_MAP_MAX_ENTRIES, "2")
    second = Pseudonymizer(b"k" * 32)
    second.alias("fresh.person@example.net")
    second.write_mapping(tmp_path)  # cap resolved from the environment
    merged = json.loads((tmp_path / PSEUDO_MAP_FILENAME).read_text(encoding="utf-8"))
    assert len(merged) == 2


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


def test_created_by_id_is_pseudonymized() -> None:
    """Audit A11: the Power Platform `created_by_id` (systemuser GUID of the
    person who created a discovered agent) is a personal identifier."""
    from agentspm.report.redact import Pseudonymizer, redact_structure

    pseudo = Pseudonymizer(b"k" * 32)
    out = redact_structure(
        {"x-discovery": {"created_by_id": "11111111-1111-4111-8111-111111111111"}},
        pseudo,
    )
    assert out["x-discovery"]["created_by_id"] != "11111111-1111-4111-8111-111111111111"
    assert out["x-discovery"]["created_by_id"].startswith("user-")
