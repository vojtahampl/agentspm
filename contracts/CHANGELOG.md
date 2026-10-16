# Gateway contract changelog

The OpenAPI contract under `contracts/gateway/` is owned by agentspm
(ADR-0002) and versioned semantically. The gateway repository vendors a
pinned, sha256-verified copy; pin bumps happen only through reviewed PRs.

Versioning rules:

- **patch** — editorial clarifications, descriptions, examples;
- **minor** — backwards-compatible additions (new optional fields,
  new endpoints);
- **major** — anything a conforming client or server could break on.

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
