# ADR-0001: Modular CLI pipeline with a SQLite store

- Status: accepted
- Date: 2026-10-16
- Deciders: architecture consensus (F1), dev plan (F2), implemented from B1

## Context

v0.1 must let a security team run a posture scan with zero infrastructure
(NFR-06): no long-running service, no queue, no scheduler, no auth server, no
UI, no HTTP API. Output must be deterministic, auditable evidence (NFR-04,
FR-10). The pipeline has to stay testable per stage and open for additional
collectors without touching the core (FR-D5).

## Decision

One CLI (`agentspm`, Typer) drives a linear, modular pipeline:

```
collect -> validate -> merge -> derive -> evaluate -> report
```

- **collect**: read-only collectors yield raw asset documents with provenance;
  a collector never merges.
- **validate**: two-stage contract validation (JSON Schema 2020-12, then
  Pydantic). An invalid document is dropped and logged — never silently
  repaired; drop counts feed report coverage.
- **merge**: snapshot-replace per collector; attested-source precedence for
  the attested-only attribute set (INV-08).
- **derive**: explicit stage for derived attributes (e.g. `last_seen` from
  events) before policy evaluation; new Agent nodes are never created from
  events.
- **evaluate**: pinned OPA binary (version + sha256 + capabilities) over the
  graph; tri-state pass/fail/unknown, unknown never scores as fail (INV-02).
- **report**: deterministic reporter (redacted profile is the default).

Storage is a single **SQLite** file via SQLModel (tables: assets, edges,
provenance, findings, meta). The file doubles as the evidence snapshot:
copyable, hashable, age-encryptable. The `meta` table persists run metadata
(scan_id, graph hash, versions, active retention) required by the
deterministic report header.

## Consequences

- A scan is reproducible and each stage is testable in isolation; stage
  boundaries are plain data (documents, graph rows, findings).
- No service surface exists to secure or operate; everything scheduled is the
  environment's job (cron/CronJob).
- SQLite limits concurrent writers — acceptable for a CLI run; PostgreSQL is
  the documented v0.2+ path if that assumption breaks.
- The CLI itself lands in B8; this ADR fixes the shape every earlier block
  builds toward.
