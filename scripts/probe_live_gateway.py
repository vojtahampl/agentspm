"""Interop probe: the REAL collector against a LIVE gateway (closes ASSUM-05's gap).

Conformance of the in-repo mock is **not** proof of interoperability with a live
gateway. This probe runs the production collector code against a real instance and
reports what the gateway would actually contribute to the graph — including how many
documents the validator DROPS, which is the number that matters.

It earned its place on 2026-10-27: the first run against a freshly implemented
gateway feed dropped **23 of 25** documents. The OpenAPI contract pins only the
invariant spine (``id``, ``kind``, ``schema_version``, ``source``); the field set per
kind lives in ``schema/v0.1/agentspm.schema.json`` with ``additionalProperties: false``.
A gateway can therefore satisfy the OpenAPI contract and still produce an inventory
that is entirely discarded — and nothing in either repository's unit tests notices.

Usage::

    GW_BASE=http://127.0.0.1:8000 \
    GW_TOKEN=<posture-reader bearer> \
    GW_PUBKEY=/path/to/posture-signing.pub \
    [GW_KID=gw-posture-1] \
    python scripts/probe_live_gateway.py

Exit codes: ``0`` all three feeds usable · ``1`` a feed failed or documents were
dropped · ``2`` configuration missing. Dropped documents are a FAILURE, not a
warning: a feed whose content is discarded contributes nothing while looking healthy.
"""

from __future__ import annotations

import json
import os
import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))


def _require(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        print(f"ERROR: {name} is required", file=sys.stderr)
        raise SystemExit(2)
    return value


def main() -> int:
    import httpx
    import jwt as pyjwt
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    from agentspm.collectors.base import HttpSettings
    from agentspm.collectors.gateway import GatewayCollector, GatewaySettings
    from agentspm.gwverify import ApprovedListError, ApprovedListVerifier

    base = _require("GW_BASE").rstrip("/")
    token = _require("GW_TOKEN")
    pubkey_path = _require("GW_PUBKEY")
    kid = os.environ.get("GW_KID", "gw-posture-1")

    failures: list[str] = []

    # Small page size on purpose: a one-page inventory never exercises pagination.
    collector = GatewayCollector(
        GatewaySettings(base_url=base, page_limit=3),
        http_settings=HttpSettings(timeout_seconds=15, max_attempts=2),
        token_provider=lambda: token,
    )

    result = collector.collect()
    print(f"complete         : {result.complete}")
    print(f"documents        : {len(result.documents)}")
    print(f"  by kind        : {dict(Counter(d.kind for d in result.documents))}")
    print(f"dropped          : {result.dropped}")
    print(f"events           : {len(result.events)}")
    print(f"warnings         : {list(result.warnings) or 'none'}")

    if not result.complete:
        failures.append(f"collection incomplete: {result.reason}")
    if result.dropped:
        failures.append(
            f"{result.dropped} document(s) dropped by validation — the feed "
            "satisfies the OpenAPI contract but not the asset schema"
        )
    if result.warnings:
        failures.append("; ".join(result.warnings))

    # A second pass with the stored state must yield 304 — otherwise the ETag is
    # decorative and every run re-ingests the same snapshot.
    second = collector.collect(state=result.state)
    print(f"second run 304   : {second.unchanged}")
    if not second.unchanged:
        failures.append("ETag did not produce 304 on an unchanged snapshot")

    # Approved-agents list: verified with the SAME verifier production uses.
    public_key = load_pem_public_key(Path(pubkey_path).read_bytes())
    jwk = json.loads(pyjwt.algorithms.ECAlgorithm.to_jwk(public_key))
    jwk.update({"kid": kid, "alg": "ES256"})

    response = httpx.get(
        f"{base}/posture/agents",
        params={"status": "approved"},
        headers={"Authorization": f"Bearer {token}"},
        timeout=15,
    )
    if response.status_code != 200:
        failures.append(f"/posture/agents returned {response.status_code}")
    else:
        try:
            approved = ApprovedListVerifier({"keys": [jwk]}).verify_token(
                response.text.strip()
            )
            print(f"JWS verified     : yes (kid={approved.kid})")
            print(f"  scan_id        : {approved.scan_id}")
            print(f"  snapshot hash  : {approved.graph_snapshot_hash[:16]}…")
            print(f"  agents         : {list(approved.agents) or 'none attested'}")
        except ApprovedListError as exc:
            failures.append(f"approved-agents list rejected: {exc}")

    print()
    if failures:
        print("PROBE FAILED:", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1
    print("PROBE OK — all three feeds usable against the live gateway")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
