"""In-memory key material for the mock gateway — TEST ONLY, synthetic.

Keys are generated fresh for every test session and live only in process
memory; private keys are never serialized to disk and never enter the
repository (NFR-D1, SEC-D5). Two separate pairs model the two real-world
trust domains:

* **ES256** — signs the approved-agents list (JWS),
* **RS256** — signs the mock OIDC access tokens (client-credentials flow).
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa

JWS_KID = "mock-es256-signing"
AUTH_KID = "mock-rs256-auth"
AUTH_ISSUER = "https://login.example.com/mock"
AUTH_AUDIENCE = "api://agentspm-posture-gateway"
POSTURE_READER_SCOPE = "posture-reader"


@dataclass(frozen=True)
class MockKeySet:
    """TEST ONLY synthetic key set (in-memory, never persisted)."""

    jws_private_key: ec.EllipticCurvePrivateKey
    auth_private_key: rsa.RSAPrivateKey

    @classmethod
    def generate(cls) -> MockKeySet:
        return cls(
            jws_private_key=ec.generate_private_key(ec.SECP256R1()),
            auth_private_key=rsa.generate_private_key(
                public_exponent=65537, key_size=2048
            ),
        )

    def jws_public_jwks(self) -> dict[str, Any]:
        """Public JWKS for verifying the approved-agents list (ES256)."""
        jwk = json.loads(
            jwt.algorithms.ECAlgorithm.to_jwk(self.jws_private_key.public_key())
        )
        jwk.update({"kid": JWS_KID, "use": "sig", "alg": "ES256"})
        return {"keys": [jwk]}

    def auth_public_jwks(self) -> dict[str, Any]:
        """Public JWKS for verifying mock OIDC access tokens (RS256)."""
        jwk = json.loads(
            jwt.algorithms.RSAAlgorithm.to_jwk(self.auth_private_key.public_key())
        )
        jwk.update({"kid": AUTH_KID, "use": "sig", "alg": "RS256"})
        return {"keys": [jwk]}

    def sign_agents_list(
        self,
        payload: dict[str, Any],
        *,
        kid: str | None = JWS_KID,
        algorithm: str = "ES256",
    ) -> str:
        """Sign an approved-agents payload as compact JWS.

        ``kid``/``algorithm`` overrides exist so NEGATIVE contract tests can
        mint defective lists (unknown kid, wrong alg) against the same key.
        """
        headers: dict[str, Any] = {}
        if kid is not None:
            headers["kid"] = kid
        return jwt.encode(
            payload, self.jws_private_key, algorithm=algorithm, headers=headers
        )

    def issue_auth_token(
        self,
        *,
        scopes: tuple[str, ...] = (POSTURE_READER_SCOPE,),
        lifetime_seconds: int = 600,
        now: int | None = None,
    ) -> str:
        """Mint a mock OIDC client-credentials access token (RS256)."""
        issued = int(time.time()) if now is None else now
        claims = {
            "iss": AUTH_ISSUER,
            "aud": AUTH_AUDIENCE,
            "iat": issued,
            "exp": issued + lifetime_seconds,
            "scp": " ".join(scopes),
        }
        return jwt.encode(
            claims,
            self.auth_private_key,
            algorithm="RS256",
            headers={"kid": AUTH_KID},
        )
