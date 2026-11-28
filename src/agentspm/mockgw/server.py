"""FastAPI mock implementing the gateway contract — TEST INFRASTRUCTURE ONLY.

Faithful to ``contracts/gateway/v0.2/openapi.yaml`` over synthetic fixtures:
OIDC client-credentials auth (401/403 branches), cursor pagination with
strong ETag/304, hash-chained JSONL events, and the ES256-signed
approved-agents list with monotonic ``iat``.

Negative-path variants (null hash, broken link, truncated tail) are enabled
via :class:`MockGatewaySettings.tamper_mode` so negative contract tests can
exercise client-side rejection without a second contract.
"""

from __future__ import annotations

import base64
import binascii
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

import jwt
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse

from agentspm.canonical import canonical_json, sha256_hex
from agentspm.mockgw import fixtures
from agentspm.mockgw.keys import (
    AUTH_AUDIENCE,
    AUTH_ISSUER,
    POSTURE_READER_SCOPE,
    MockKeySet,
)

TamperMode = Literal["none", "null_hash", "broken_link", "truncated_tail"]


@dataclass
class MockGatewaySettings:
    """Behavioral switches for tests; defaults are fully contract-conforming."""

    tamper_mode: TamperMode = "none"
    #: Fixed issue time for the approved list (None -> wall clock).
    base_iat: int | None = None
    #: Approved-list lifetime; must stay within the 26 h contract bound.
    list_lifetime_seconds: int = 24 * 3600
    #: X-Posture-Chain-Epoch value (contract 0.2.0). Change it between requests
    #: to simulate a legitimate chain rebuild (retention purge / projection bump).
    chain_epoch: str = "2.0"
    #: Emit X-Posture-Events-Truncated: true (server window exceeded).
    events_truncated: bool = False
    #: Serve an EMPTY events batch regardless of `since` (simulates a gateway
    #: that dropped the tail of its chain — truncation hidden as "nothing new").
    events_empty: bool = False
    documents: list[dict[str, Any]] = field(default_factory=fixtures.inventory_documents)
    events: list[dict[str, Any]] = field(
        default_factory=lambda: fixtures.build_event_chain(fixtures.event_bodies())
    )


def _error(
    status: int, error: str, detail: str, headers: dict[str, str] | None = None
) -> HTTPException:
    return HTTPException(
        status_code=status, detail={"error": error, "detail": detail}, headers=headers
    )


def _encode_cursor(offset: int) -> str:
    return base64.urlsafe_b64encode(f"o:{offset}".encode()).decode()


def _decode_cursor(cursor: str) -> int:
    try:
        text = base64.urlsafe_b64decode(cursor.encode()).decode()
        prefix, _, value = text.partition(":")
        if prefix != "o":
            raise ValueError(text)
        return int(value)
    except (ValueError, UnicodeDecodeError, binascii.Error) as exc:
        raise _error(400, "bad_request", "undecodable pagination cursor") from exc


def create_app(
    keyset: MockKeySet, settings: MockGatewaySettings | None = None
) -> FastAPI:
    cfg = settings if settings is not None else MockGatewaySettings()
    app = FastAPI(title="agentspm mock posture gateway (TEST ONLY)", docs_url=None)
    state: dict[str, int] = {"last_iat": 0}
    auth_public_key = keyset.auth_private_key.public_key()
    documents = sorted(cfg.documents, key=lambda doc: str(doc["id"]))

    @app.exception_handler(HTTPException)
    async def _contract_error(_request: Request, exc: HTTPException) -> JSONResponse:
        body = (
            exc.detail
            if isinstance(exc.detail, dict)
            else {"error": "error", "detail": str(exc.detail)}
        )
        return JSONResponse(status_code=exc.status_code, content=body, headers=exc.headers)

    def require_posture_reader(request: Request) -> dict[str, Any]:
        header = request.headers.get("authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise _error(
                401,
                "unauthorized",
                "missing bearer token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        try:
            claims: dict[str, Any] = jwt.decode(
                token.strip(),
                auth_public_key,
                algorithms=["RS256"],
                audience=AUTH_AUDIENCE,
                issuer=AUTH_ISSUER,
            )
        except jwt.InvalidTokenError as exc:
            raise _error(
                401,
                "unauthorized",
                f"token verification failed: {exc}",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc
        scopes = set(str(claims.get("scp", "")).split())
        roles = claims.get("roles", [])
        if isinstance(roles, list):
            scopes.update(str(role) for role in roles)
        if POSTURE_READER_SCOPE not in scopes:
            raise _error(
                403, "forbidden", f"scope/role {POSTURE_READER_SCOPE!r} required"
            )
        return claims

    @app.get("/posture/inventory")
    def get_inventory(
        request: Request,
        cursor: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
        _claims: dict[str, Any] = Depends(require_posture_reader),
    ) -> Response:
        offset = _decode_cursor(cursor) if cursor else 0
        page = documents[offset : offset + limit]
        next_offset = offset + limit
        next_cursor = _encode_cursor(next_offset) if next_offset < len(documents) else None
        body = {"items": page, "next_cursor": next_cursor}
        etag = '"' + sha256_hex(canonical_json(body)) + '"'
        if request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers={"ETag": etag})
        return JSONResponse(content=body, headers={"ETag": etag})

    @app.get("/posture/events")
    def get_events(
        since: datetime,
        _claims: dict[str, Any] = Depends(require_posture_reader),
    ) -> PlainTextResponse:
        marker = since.strftime("%Y-%m-%dT%H:%M:%SZ")
        served = [] if cfg.events_empty else [
            dict(event) for event in cfg.events if str(event["time"]) > marker
        ]
        if cfg.tamper_mode == "null_hash" and len(served) > 1:
            served[1]["record_hash"] = None
        elif cfg.tamper_mode == "broken_link" and len(served) > 1:
            served[1]["prev_hash"] = sha256_hex(b"tampered-link")
        elif cfg.tamper_mode == "truncated_tail" and served:
            served = served[:-1]
        lines = "".join(canonical_json(event) + "\n" for event in served)
        headers = {"X-Posture-Chain-Epoch": cfg.chain_epoch}
        if cfg.events_truncated:
            headers["X-Posture-Events-Truncated"] = "true"
        return PlainTextResponse(
            content=lines, media_type="application/x-ndjson", headers=headers
        )

    @app.get("/posture/agents")
    def get_approved_agents(
        status: str,
        _claims: dict[str, Any] = Depends(require_posture_reader),
    ) -> PlainTextResponse:
        if status != "approved":
            raise _error(400, "bad_request", "only status=approved is exposed in v0.1")
        candidate = cfg.base_iat if cfg.base_iat is not None else int(time.time())
        # Monotonic iat per signing key: never re-issue an older instant.
        iat = max(candidate, state["last_iat"] + 1) if state["last_iat"] else candidate
        state["last_iat"] = iat
        payload = {
            "iat": iat,
            "exp": iat + cfg.list_lifetime_seconds,
            "scan_id": fixtures.SYNTHETIC_SCAN_ID,
            "policy_pack_version": fixtures.POLICY_PACK_VERSION,
            "graph_snapshot_hash": fixtures.graph_snapshot_hash(documents),
            "agents": sorted(
                str(doc["id"]) for doc in documents if doc["kind"] == "Agent"
            ),
        }
        token = keyset.sign_agents_list(payload)
        return PlainTextResponse(content=token, media_type="application/jose")

    return app
