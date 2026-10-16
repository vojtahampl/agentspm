"""401/403 branches for every endpoint (TC-22 auth part, AK-09).

401 = missing/malformed/unverifiable token; 403 = valid token without the
posture-reader scope/role. Both error bodies must conform to the contract.
"""

from __future__ import annotations

import pytest

from .conftest import SINCE_ALL
from .openapi_adapter import assert_response_conformant

ENDPOINTS = [
    ("/posture/inventory", {}),
    ("/posture/events", {"since": SINCE_ALL}),
    ("/posture/agents", {"status": "approved"}),
]


@pytest.mark.parametrize(("path", "params"), ENDPOINTS)
def test_missing_token_is_401(client, openapi, path, params):
    response = client.get(path, params=params)
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"
    assert response.json()["error"] == "unauthorized"
    assert_response_conformant(openapi, response)


@pytest.mark.parametrize(("path", "params"), ENDPOINTS)
def test_garbage_token_is_401(client, openapi, path, params):
    response = client.get(
        path, params=params, headers={"Authorization": "Bearer not.a.jws"}
    )
    assert response.status_code == 401
    assert response.json()["error"] == "unauthorized"
    assert_response_conformant(openapi, response)


@pytest.mark.parametrize(("path", "params"), ENDPOINTS)
def test_valid_token_without_scope_is_403(client, openapi, wrong_scope_headers, path, params):
    response = client.get(path, params=params, headers=wrong_scope_headers)
    assert response.status_code == 403
    assert response.json()["error"] == "forbidden"
    assert_response_conformant(openapi, response)


def test_roles_claim_grants_access(make_client, keyset, reader_headers):
    """App-role tokens (roles claim) are equivalent to the scp scope."""
    import time as _time

    import jwt as pyjwt

    from agentspm.mockgw.keys import AUTH_AUDIENCE, AUTH_ISSUER, AUTH_KID

    now = int(_time.time())
    token = pyjwt.encode(
        {
            "iss": AUTH_ISSUER,
            "aud": AUTH_AUDIENCE,
            "iat": now,
            "exp": now + 600,
            "roles": ["posture-reader"],
        },
        keyset.auth_private_key,
        algorithm="RS256",
        headers={"kid": AUTH_KID},
    )
    client = make_client()
    response = client.get(
        "/posture/inventory", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 200
