# ADR-0002: Contract-first gateway integration (agentspm owns the contract)

- Status: accepted
- Date: 2026-10-16
- Deciders: architecture consensus (F1), F1v2 delta, F4 addendum

## Context

agentspm and the LLM governance gateway are two repositories. INV-09 requires
the blueprint to carry **no code or runtime dependency on the gateway**: this
repo's CI must pass without a gateway checkout and without network access to
it (AK-13). At the same time, the gateway acts as a collector source and as a
consumer of the approved-agents list, so a shared interface is unavoidable.

## Decision

- **agentspm owns the OpenAPI contract** (`contracts/gateway/v0.2/openapi.yaml`,
  arriving in B5): semantic versioning plus a changelog, covering
  `/posture/inventory`, `/posture/events`, `/posture/agents`.
- The **gateway vendors a pinned copy** of the contract: a vendor script copies
  it into the gateway repo together with a **sha256 pin** verified in the
  gateway CI; pin bumps happen only through reviewed PRs (mitigates T-14).
  The gateway-side mapper is a separate project with its own go/no-go — it is
  not part of this plan.
- The only contract counterparty inside this repo is the **FastAPI mock**
  (B5); contract tests prove conformance of the mock, not interoperability
  with a live gateway (ASSUM-05).
- In shared documents, invariants are prefixed `SPM-INV` (this repo) and
  `GW-INV` (gateway) to avoid name collisions.

## Consequences

- This repo's CI stays hermetic with respect to the gateway (INV-09, AK-13).
- Contract changes are visible, versioned, and reviewed in one place; the
  gateway can lag behind on a pinned version without breaking either side.
- Interoperability with the real gateway remains unproven until the separate
  mapper run — all claims must say "against synthetic fixtures / the mock"
  until then.
