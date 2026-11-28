# Gateway contract changelog

The OpenAPI contract under `contracts/gateway/` is owned by agentspm
(ADR-0002) and versioned semantically. The gateway repository vendors a
pinned, sha256-verified copy; pin bumps happen only through reviewed PRs.

Versioning rules:

- **patch** — editorial clarifications, descriptions, examples;
- **minor** — backwards-compatible additions (new optional fields,
  new endpoints);
- **major** — anything a conforming client or server could break on.

## 0.2.0 — 2026-11-28

Backwards-compatible additions driven by the 2026-11-28 integration audit
(contract file moved to `contracts/gateway/v0.2/openapi.yaml`; 0.1.0 remains
valid for legacy producers — every addition is optional):

- `PostureEvent.attested` (optional boolean) — true only when the declaring
  client held a registration for the exact client-and-URN pair at declaration
  time. Consumers MUST NOT record attested provenance from events without
  `attested: true`; `agent_id` alone is an unverified caller claim.
- `GET /posture/events` response headers:
  - `X-Posture-Chain-Epoch` — opaque chain identity; a change means the
    producer legitimately rebuilt the chain (retention purge, projection
    version bump). Consumers MUST re-anchor from genesis instead of
    reporting tampering.
  - `X-Posture-Events-Truncated: true` — the stream is missing newer events
    (server-side window exceeded); consumers MUST surface a degradation
    warning.
- `since` description now documents the second-granularity boundary and the
  recommended client overlap (minus one second + record_hash dedup), closing
  the same-second permanent-desync scenario.

## 0.1.0 — 2026-10-16

Initial contract (`contracts/gateway/v0.1/openapi.yaml`):

- `GET /posture/inventory` — asset documents per
  `schema/v0.1/agentspm.schema.json`, cursor pagination, strong ETag + 304.
- `GET /posture/events?since=` — OCSF-style JSONL; `record_hash`/`prev_hash`
  REQUIRED and non-null (hash chain starts from a documented genesis
  constant, never null); clients reject null hashes and broken/truncated
  chains.
- `GET /posture/agents?status=approved` — compact JWS (ES256, `kid`);
  payload carries `iat`, `exp` (lifetime <= 26 h), `scan_id`,
  `policy_pack_version`, `graph_snapshot_hash`, `agents[]`; monotonic `iat`
  (RR-05); necessary-not-sufficient semantics.
- OIDC client-credentials security with the `posture-reader` scope;
  401/403 responses on every endpoint.
