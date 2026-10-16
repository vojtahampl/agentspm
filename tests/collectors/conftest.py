"""Fixtures for the collector suite — 100% synthetic, zero network.

Every HTTP exchange goes through an ``httpx.MockTransport`` (or, for the
gateway collector, a transport bridging into the in-process FastAPI mock) —
no collector test can ever reach a real endpoint. All identifiers are the
documented synthetic constants or non-GUID synthetic strings (NFR-D1).
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from cryptography.x509.oid import NameOID

from agentspm.collectors.base import HttpSettings
from agentspm.graph.store import GraphStore

#: Documented synthetic constants (scripts/identifier_scan.py).
SYNTHETIC_TENANT_ID = "11111111-1111-4111-8111-111111111111"
SYNTHETIC_CLIENT_ID = "22222222-2222-4222-8222-222222222222"
SYNTHETIC_OBJECT_ID = "33333333-3333-4333-8333-333333333333"

#: Deterministic collect instant used across the collector tests.
FIXED_NOW = datetime(2026, 10, 16, 8, 0, 0, tzinfo=UTC)


def fixed_now() -> datetime:
    return FIXED_NOW


@pytest.fixture()
def store() -> GraphStore:
    return GraphStore()


@pytest.fixture()
def http_settings() -> HttpSettings:
    # Small, deterministic retry budget for tests; sleep is always injected.
    return HttpSettings(timeout_seconds=5.0, max_attempts=3, backoff_base_seconds=0.5)


@pytest.fixture()
def sleep_recorder() -> tuple[list[float], Callable[[float], None]]:
    calls: list[float] = []
    return calls, calls.append


@pytest.fixture(scope="session")
def client_cert_pem() -> bytes:
    """Self-signed synthetic certificate + key (in-memory; TEST ONLY)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "agentspm-collector-test")]
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2026, 1, 1, tzinfo=UTC))
        .not_valid_after(datetime(2027, 1, 1, tzinfo=UTC))
        .sign(key, hashes.SHA256())
    )
    return key.private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
    ) + certificate.public_bytes(Encoding.PEM)


class RecordingTransport(httpx.MockTransport):
    """MockTransport that records every request it handles."""

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response]) -> None:
        self.requests: list[httpx.Request] = []

        def recording_handler(request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            return handler(request)

        super().__init__(recording_handler)
