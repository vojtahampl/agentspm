"""Mock posture gateway — TEST INFRASTRUCTURE ONLY.

Implements ``contracts/gateway/v0.1/openapi.yaml`` over synthetic fixtures so
the contract tests (and later the gateway collector) have a counterparty
inside this repo (ADR-0002, ASSUM-05). It is **not** part of the runtime
pipeline: FastAPI/uvicorn are dev-only dependencies and are intentionally
absent from the wheel's runtime dependency set. Importing this package in a
runtime-only install raises a clear error.

All key material is generated in memory at test time (``MockKeySet``);
nothing here is a real credential and no private key is ever written to the
repository (NFR-D1).
"""

from __future__ import annotations

try:  # pragma: no cover - import guard for runtime-only installs
    import fastapi  # noqa: F401
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "agentspm.mockgw is test infrastructure and requires the dev "
        "dependency group (fastapi); it is not part of the runtime pipeline"
    ) from exc

from agentspm.mockgw.keys import MockKeySet
from agentspm.mockgw.server import MockGatewaySettings, create_app

__all__ = ["MockGatewaySettings", "MockKeySet", "create_app"]
