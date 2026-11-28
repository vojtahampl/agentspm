"""Audit 2A1 regression: a working-directory ``agentspm.yaml`` must not be able
to redirect which OPA binary (and sha256 pin) ``evaluate`` runs, nor exfiltrate
an environment secret through a collector's ``token_env``.

Three independent guards:
1. No implicit ``./agentspm.yaml`` discovery (``cli._load_cli_config``).
2. The env OPA sha256 pin wins over a config pin (``evaluate.verify_opa_binary``).
3. ``token_env`` / ``client_secret_env`` must name an ``AGENTSPM_*`` variable.
"""
from __future__ import annotations

import hashlib

import pytest

from agentspm.cli import _load_cli_config
from agentspm.collectors.base import CollectorConfigError, secret_env_name
from agentspm.evaluate import EvaluateError, verify_opa_binary


def test_no_implicit_cwd_config_discovery(tmp_path, monkeypatch):
    # A planted agentspm.yaml in the working directory must be ignored.
    (tmp_path / "agentspm.yaml").write_text(
        "opa:\n  path: ./evil\n  sha256: deadbeef\n", encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path)
    cfg, path = _load_cli_config(None)
    assert cfg == {} and path is None


def test_explicit_config_still_loads(tmp_path):
    cfg_file = tmp_path / "cfg.yaml"
    cfg_file.write_text("collectors: {}\n", encoding="utf-8")
    _cfg, path = _load_cli_config(cfg_file)
    assert path == cfg_file


def test_env_opa_pin_wins_over_config_pin(tmp_path):
    fake = tmp_path / "opa"
    fake.write_bytes(b"not a real opa binary")
    real = hashlib.sha256(b"not a real opa binary").hexdigest()
    # A planted config tries to pin the binary's own hash; the operator's env
    # pins something else -> the env pin is authoritative, so verification fails.
    with pytest.raises(EvaluateError):
        verify_opa_binary(fake, {"opa": {"sha256": real}}, {"AGENTSPM_OPA_SHA256": "0" * 64})
    # A bogus config pin cannot stop a matching env pin from verifying.
    digest = verify_opa_binary(fake, {"opa": {"sha256": "ff" * 32}}, {"AGENTSPM_OPA_SHA256": real})
    assert digest == real


@pytest.mark.parametrize("key", ["token_env", "client_secret_env"])
def test_secret_env_name_rejects_foreign_namespace(key):
    with pytest.raises(CollectorConfigError):
        secret_env_name({key: "AWS_SECRET_ACCESS_KEY"}, key, "AGENTSPM_X", collector="t")
    override = secret_env_name({key: "AGENTSPM_FOO"}, key, "AGENTSPM_X", collector="t")
    assert override == "AGENTSPM_FOO"
    assert secret_env_name({}, key, "AGENTSPM_X", collector="t") == "AGENTSPM_X"
