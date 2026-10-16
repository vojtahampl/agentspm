# agentspm

Agent Security Posture Management (Agent-SPM) blueprint for EU-regulated,
self-hosted environments: a vendor-neutral asset schema, an auditable OPA/Rego
policy pack, read-only collectors, and an evidence-grade reporter.

> **Status: private development.** v0.1 is under construction. All examples and
> fixtures are **synthetic only** (`example.com` / `contoso` domains, documented
> synthetic GUIDs). No production data, no real tenant identifiers, anywhere in
> this repository or its history.

## What it IS

- A **benchmark + schema + policy pack**, driven by a CLI pipeline:
  `collect -> validate -> merge -> derive -> evaluate -> report`.
- **Posture, not enforcement.** It finds, documents, and maps findings to EU
  frameworks (NIS2/ZoKB, DORA, AI Act, ISO 42001). Every framework mapping
  carries `status: verify` until a human with a compliance role confirms it.
- **Tri-state results**: `pass` / `fail` / `unknown`. `unknown` is never scored
  as `fail` — that is the difference between "we do not know" and "it is wrong".
- **Single-tenant, self-hosted, zero infrastructure**: a SQLite file is the
  evidence snapshot; no long-running service, no HTTP API, no UI.
- **Tenant-agnostic**: bring your own IdP tenant via environment variables
  (see `.env.example` and `deploy/agentspm.example.yaml`); no deployment is
  hard-wired to any specific organization.

## What it is NOT

- No runtime enforcement, guardrails, or DLP content inspection — an
  enforcement point (such as an LLM governance gateway) owns those; agentspm
  only reads its posture.
- No web UI, no SaaS, no multi-tenant mode.
- No model artifact scanning — existing tools are referenced by controls.
- No compliance verdicts. Reports are evidence for your own assessment, and
  self-audit output is an internal first pass, not independent validation.

## Scope vs. Microsoft Agent Governance Toolkit

Unlike the Microsoft Agent Governance Toolkit, which centers on agent discovery
and governance within the Microsoft ecosystem, agentspm is a vendor-neutral,
self-hosted Agent-SPM blueprint for EU-regulated environments — the full
comparison lands with the v0.1 documentation set.

## Repository layout (work in progress)

- `schema/v0.1/` — JSON Schema 2020-12 contracts: asset graph (8 node kinds,
  9 edge types, mandatory provenance) and the findings contract.
- `schema/examples/` — synthetic example documents.
- `policies/v0.1/` — OPA/Rego policy pack: 13 tri-state controls (`rego/`),
  `opa test` suites (`tests/`), shared synthetic fixtures (`fixtures/`),
  controls metadata with framework anchors (`controls.yaml`, all mappings
  `status: verify`), and a pinned OPA capabilities file without network
  builtins (`capabilities.json`).
- `docs/CONTROLS.md` — generated control reference (regenerate with
  `uv run python scripts/generate_controls_md.py`; CI fails on drift).
- `src/agentspm/` — Python package (models, validator; pipeline follows).
- `docs/adr/` — architecture decision records.
- `docs/RELEASE-GATE.md` — two-stage release gate (quality / publication).
- `scripts/` — CI and hook lints (identifier scan, language lint, policy lints).

## Development

```sh
uv sync                  # install (locked)
scripts/setup-hooks.sh   # MANDATORY: installs pre-commit/pre-push hooks (SEC-D5)
uv run pytest            # tests
uv run ruff check .      # lint
uv run mypy src/         # types
```
