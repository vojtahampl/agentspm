"""Fixtures for the contract suite (AK-09, TC-22..29).

ASSUM-07 outcome: the **fallback (pytest + openapi-core)** is used instead of
schemathesis, deliberately:

* deterministic test content (no hypothesis-driven fuzz randomness inside an
  enforcing CI gate — consistent with the AK-08 determinism posture),
* openapi-core 0.23 has stable OpenAPI 3.1 support,
* a far smaller dependency tree for a security-reviewed repo.

Every exchanged request/response is still validated against
``contracts/gateway/v0.2/openapi.yaml`` (see ``openapi_adapter``), which is
the substance of TC-29.

All key material is generated in memory per test session (TEST ONLY,
synthetic; never written to disk — NFR-D1).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
import yaml
from openapi_core import Config, OpenAPI
from starlette.testclient import TestClient

from agentspm.mockgw import MockGatewaySettings, MockKeySet, create_app

from ..conftest import REPO_ROOT

BASE_URL = "https://gateway.example.com"
CONTRACT_PATH = REPO_ROOT / "contracts" / "gateway" / "v0.2" / "openapi.yaml"
#: Fixed, synthetic issue instant (deterministic approved-list iat).
FIXED_IAT = 1_760_000_000
SINCE_ALL = "2026-10-15T00:00:00Z"


@pytest.fixture(scope="session")
def keyset() -> MockKeySet:
    return MockKeySet.generate()


@pytest.fixture(scope="session")
def reader_headers(keyset: MockKeySet) -> dict[str, str]:
    return {"Authorization": f"Bearer {keyset.issue_auth_token()}"}


@pytest.fixture(scope="session")
def wrong_scope_headers(keyset: MockKeySet) -> dict[str, str]:
    token = keyset.issue_auth_token(scopes=("telemetry-writer",))
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="session")
def make_client(keyset: MockKeySet) -> Callable[..., TestClient]:
    def factory(settings: MockGatewaySettings | None = None) -> TestClient:
        cfg = settings if settings is not None else MockGatewaySettings(base_iat=FIXED_IAT)
        return TestClient(create_app(keyset, cfg), base_url=BASE_URL)

    return factory


@pytest.fixture()
def client(make_client: Callable[..., TestClient]) -> TestClient:
    return make_client()


@pytest.fixture(scope="session")
def openapi() -> OpenAPI:
    config = Config(
        extra_media_type_deserializers={
            "application/x-ndjson": lambda data: data.decode("utf-8"),
            "application/jose": lambda data: data.decode("utf-8"),
        },
    )
    return OpenAPI.from_file_path(str(CONTRACT_PATH), config=config)


@pytest.fixture(scope="session")
def contract_components() -> dict[str, Any]:
    """Raw component schemas from the contract (for per-line event validation)."""
    with CONTRACT_PATH.open(encoding="utf-8") as handle:
        spec = yaml.safe_load(handle)
    schemas: dict[str, Any] = spec["components"]["schemas"]
    return schemas
