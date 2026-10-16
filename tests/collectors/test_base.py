"""Shared HTTP client + configuration foundation (B7 base layer)."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import httpx
import pytest

from agentspm.collectors.base import (
    CollectorConfigError,
    CollectorError,
    HttpSettings,
    SharedHttpClient,
    expand_env,
    load_config,
    require_str,
    urn_name_segment,
)

from .conftest import RecordingTransport


def _client(
    transport: httpx.MockTransport,
    sleep: Callable[[float], None],
    *,
    max_attempts: int = 3,
) -> SharedHttpClient:
    settings = HttpSettings(
        timeout_seconds=5.0, max_attempts=max_attempts, backoff_base_seconds=0.5
    )
    return SharedHttpClient(
        settings, transport=transport, sleep=sleep, rng=lambda: 0.5
    )


def test_retry_after_is_honored_on_429(
    sleep_recorder: tuple[list[float], Callable[[float], None]],
) -> None:
    sleeps, sleep = sleep_recorder
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] < 3:
            return httpx.Response(429, headers={"Retry-After": "7"})
        return httpx.Response(200, json={"ok": True})

    transport = RecordingTransport(handler)
    response = _client(transport, sleep).get("https://graph.example.com/v1.0/x")
    assert response.status_code == 200
    assert sleeps == [7.0, 7.0]  # server-dictated delay, not the backoff curve


def test_exponential_backoff_with_jitter_on_503(
    sleep_recorder: tuple[list[float], Callable[[float], None]],
) -> None:
    sleeps, sleep = sleep_recorder
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] < 3:
            return httpx.Response(503)
        return httpx.Response(200, json={})

    response = _client(RecordingTransport(handler), sleep).get(
        "https://graph.example.com/v1.0/x"
    )
    assert response.status_code == 200
    # rng fixed at 0.5 -> jitter factor 1.0 -> pure exponential: 0.5, 1.0.
    assert sleeps == [0.5, 1.0]


def test_retry_budget_exhausted_returns_last_response(
    sleep_recorder: tuple[list[float], Callable[[float], None]],
) -> None:
    _sleeps, sleep = sleep_recorder
    transport = RecordingTransport(lambda request: httpx.Response(429))
    response = _client(transport, sleep).get("https://graph.example.com/v1.0/x")
    assert response.status_code == 429  # caller degrades to a partial collect
    assert len(transport.requests) == 3  # the full attempt budget was used


def test_transport_errors_retried_then_raised(
    sleep_recorder: tuple[list[float], Callable[[float], None]],
) -> None:
    sleeps, sleep = sleep_recorder

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("synthetic connection failure")

    with pytest.raises(CollectorError, match="transport error"):
        _client(RecordingTransport(handler), sleep).get("https://api.example.com/x")
    assert len(sleeps) == 2  # two backoffs before giving up (3 attempts)


def test_non_retryable_status_is_returned_immediately(
    sleep_recorder: tuple[list[float], Callable[[float], None]],
) -> None:
    sleeps, sleep = sleep_recorder
    transport = RecordingTransport(lambda request: httpx.Response(404))
    response = _client(transport, sleep).get("https://api.example.com/missing")
    assert response.status_code == 404
    assert len(transport.requests) == 1
    assert sleeps == []


def test_http_settings_from_env() -> None:
    env = {
        "AGENTSPM_HTTP_TIMEOUT": "12",
        "AGENTSPM_HTTP_MAX_ATTEMPTS": "6",
        "AGENTSPM_CA_BUNDLE": "/etc/pki/custom-ca.pem",
        "AGENTSPM_HTTPS_PROXY": "http://proxy.example.com:8080",
    }
    settings = HttpSettings.from_env(env)
    assert settings.timeout_seconds == 12.0
    assert settings.max_attempts == 6
    assert settings.ca_bundle == "/etc/pki/custom-ca.pem"
    assert settings.proxy == "http://proxy.example.com:8080"


def test_expand_env_resolves_placeholders_and_unset_to_none() -> None:
    env = {"AGENTSPM_TENANT_ID": "tenant-a"}
    value = expand_env(
        {"a": "${AGENTSPM_TENANT_ID}", "b": "${AGENTSPM_UNSET}", "c": ["${AGENTSPM_TENANT_ID}"]},
        env,
    )
    assert value == {"a": "tenant-a", "b": None, "c": ["tenant-a"]}


def test_load_config_expands_env(tmp_path: Path) -> None:
    config_path = tmp_path / "agentspm.yaml"
    config_path.write_text(
        "collectors:\n  entra:\n    tenant_id: ${AGENTSPM_TENANT_ID}\n",
        encoding="utf-8",
    )
    config = load_config(config_path, {"AGENTSPM_TENANT_ID": "tenant-b"})
    assert config["collectors"]["entra"]["tenant_id"] == "tenant-b"


def test_require_str_raises_readable_error() -> None:
    with pytest.raises(CollectorConfigError, match="tenant_id"):
        require_str({"tenant_id": None}, "tenant_id", collector="entra")


def test_urn_name_segment_sanitizes() -> None:
    assert urn_name_segment("Weird Name!") == "Weird-Name"
    assert urn_name_segment("ai/agents-monorepo") == "ai-agents-monorepo"
    assert urn_name_segment("---") == "x"
    assert urn_name_segment(".hidden") == "x.hidden"
