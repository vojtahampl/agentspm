# Architecture — agentspm v0.1

Agent Security Posture Management as a **modular CLI pipeline with zero
infrastructure**: no long-running service, no HTTP API, no UI. One SQLite
file is the evidence snapshot. Posture, never enforcement (SPM-INV-01).

## Pipeline

```
   +----------------------+   read-only: entra | gitrepo | gateway | mock-gateway
   |      collectors      |   + experimental discovery: entra-agent-id | power-platform
   +----------+-----------+   (Collector protocol, FR-D5 — pluggable)
              | raw asset documents + provenance (+ chain-verified events)
              v
   +----------------------+
   |       validate       |   JSON Schema 2020-12, then Pydantic;
   +----------+-----------+   invalid document -> DROP + log, never repaired
              v
   +----------------------+
   |        merge         |   snapshot-replace per collector; attested-source
   +----------+-----------+   precedence for the attested-only set (SPM-INV-08)
              v
   +----------------------+
   |        derive        |   explicit stage: last_seen, routed_via confirmation,
   +----------+-----------+   shadow agents, classification propagation, closures
              v
   +----------------------+
   |       evaluate       |   pinned OPA (sha256-verified) + capabilities file
   +----------+-----------+   WITHOUT network builtins; tri-state findings
              v
   +----------------------+
   |        report        |   md | json | sarif; redacted profile is the DEFAULT;
   +----------------------+   header: graph hash, policy pack version, active
                              retention, coverage %, verify disclaimer
```

CLI: `agentspm scan | evaluate | report | export | purge | doctor`
(`src/agentspm/cli.py`). `export` produces an age-encrypted snapshot (≥ 2
recipients required); `purge` enforces the declared retention — it deletes
graph rows and full-profile reports older than the raw tier, sweeps orphaned
provenance/findings rows, and records every real run as an enforcement
marker (`meta` key `purge:last`; see `src/agentspm/purge.py`); `doctor` is
the deployment preflight.

## Components

| Component | Location | Responsibility |
|---|---|---|
| Collectors | `src/agentspm/collectors/` | read-only acquisition; shared httpx client (retries, Retry-After, proxy/CA); per-collector isolation — one failing collector degrades the run to *partial*, it never poisons the rest |
| Validator | `src/agentspm/validate.py`, `src/agentspm/models.py` | two-stage contract check; drop counters feed report coverage |
| Graph store | `src/agentspm/graph/store.py` | SQLite (SQLModel): assets, edges, provenance (per-attribute, pointer-only `raw_ref`), findings, meta, contributions |
| Merge | `src/agentspm/graph/merge.py` | snapshot-replace per collector after a *complete* collect only; URN-exact identity; suspected duplicates reported, never auto-merged; `ai_act` is human-declared only |
| Derive | `src/agentspm/graph/derive.py` | derived attributes in one explicit stage so Rego stays 1-hop; a new Agent never materializes from events (shadow agents are reported instead). Shadow observations age out after `derive.shadow_agent_max_age_days` (default 90; `0` disables) measured against the newest event time in the data — never the wall clock, so re-runs stay deterministic. The accumulator is capped at `derive.events_observed_max_agents` (default 1000); evictions are recorded under `events_observed_truncated` in the report coverage, never silent |
| Policy pack | `policies/v0.1/` | 13 tri-state Rego controls + `controls.yaml` (framework anchors, all `status: verify`) + pinned `capabilities.json` |
| Reporter | `src/agentspm/report/` | md/json/sarif renderers; `redact.py` deterministic pseudonymization; markdown escaping of all collected content (anti-injection, CWE-1236 analogue) |
| Gateway verify | `src/agentspm/gwverify.py` | JWS ES256 approved-list verifier (monotonic `iat`, fail-closed default), event hash-chain verification, tail-truncation detection |
| Mock gateway | `src/agentspm/mockgw/` | test-infrastructure contract counterpart (FastAPI, dev-dependencies only); also powers the no-network quickstart |

## Contracts

Three JSON Schema contracts plus one OpenAPI document; schemas ship inside
the wheel so validation works without a repo checkout.

| Contract | File | Between |
|---|---|---|
| Asset graph | `schema/v0.1/agentspm.schema.json` (`urn:agentspm:schema:asset:v0.1`) | collectors → validate/merge (8 node kinds, 9 edge types, mandatory provenance, optional declared-only `ai_act`) |
| Findings | `schema/v0.1/findings.schema.json` (`urn:agentspm:schema:findings:v0.1`) | policy pack → reporter |
| Controls metadata | `policies/v0.1/controls.yaml` | policy pack → generated `docs/CONTROLS.md` + report anchors |
| Gateway posture read | `contracts/gateway/v0.2/openapi.yaml` (semver + `contracts/CHANGELOG.md`) | gateway collector ↔ any conforming enforcement point; agentspm owns the contract, a gateway vendors it with a sha256 pin (ADR-0002) |

## Invariants (SPM-INV namespace)

Shared documents across the blueprint and gateway projects prefix invariants
to avoid collisions: `SPM-INV-*` below belongs to this repository; `GW-INV-*`
is the **foreign namespace of the gateway project** and is never defined
here.

| ID | Invariant | Where enforced |
|----|-----------|----------------|
| SPM-INV-01 | Posture ≠ enforcement: collectors are read-only, the tool never writes to target systems | Collector protocol; IdP app permissions (read-only by consent, not just by code); AK-05 no-write tests |
| SPM-INV-02 | `unknown` never scores as `fail`; coverage reported separately | Rego tri-state + `default_pass_lint`; reporter coverage section |
| SPM-INV-03 | No secrets or provider keys in graph, reports, logs, repo or config (secrets via env only) | collectors (metadata-only), structlog redact processor, pre-commit secret patterns |
| SPM-INV-04 | No LLM calls over collected content in v0.1 — collected data is data, never instructions | pipeline has no LLM dependency; markdown escaping guards the non-LLM injection remainder |
| SPM-INV-05 | Honest language: no output claims regulatory outcomes; `maps_to` stays `verify` until a human confirms | `scripts/language_lint.py` (CI + hooks); `docs/LANGUAGE.md` |
| SPM-INV-06 | Approved list is JWS-signed (ES256), time-boxed (exp ≤ 26 h) and necessary-not-sufficient for key issuance | contract + `gwverify.ApprovedListVerifier` + contract tests |
| SPM-INV-07 | Policy evaluation generates zero network traffic: pinned OPA + capabilities without network builtins | `policies/v0.1/capabilities.json`; evaluate always passes it; sha256 pin verified |
| SPM-INV-08 | Attested attributes come only from the gateway collector; declared data never overwrites them regardless of timestamps — for EVERY attribute, not an allowlist (audit 2A5). Cross-collector conflicts on the same URN attribute are persisted and listed in the report (`urn_conflicts`); gitrepo manifests may only declare URNs inside their configured namespace(s) (`gitrepo.urn_namespaces`, `urn_binding: warn\|enforce`) | `graph/merge.py` per-attribute precedence + conflict meta; `collectors/gitrepo.py` namespace binding; report shows pass (attested) vs pass (declared) |
| SPM-INV-09 | Blueprint repo has no code/runtime dependency on the gateway; only the versioned contract is shared | CI runs with no gateway checkout or network (AK-13); ADR-0002 |
| SPM-INV-10 | No live-tenant artifact in the repo, fixtures or CI logs — synthetic identifiers only | `scripts/identifier_scan.py` (pre-commit, CI worktree + full history) |
| SPM-INV-11 | Publication happens only through a green publication gate | `docs/RELEASE-GATE.md` section 2 + PT-1..3 |
| SPM-INV-12 | Collector identity: dedicated app registration, read-only application permissions only; `Directory.Read.All` and write scopes never; never shared with another service | tenant configuration (see `docs/INTEGRATION.md`); `doctor` configuration check (warns on `include_grants` without a recorded justification — it never inspects live token claims; verify granted roles in the Entra portal) |
| SPM-INV-13 | A machine-auth read surface on the gateway never shares auth dependencies with SSO/admin surfaces and returns only redacted projections | gateway-side condition (mapper go/no-go); recorded here because the contract consumer relies on it |

## Evidence & deployment in a regulated entity

### Prerequisites

- An **internal owner**: a named person accountable for the deployment, the
  evidence store and the retention decision (the same accountability the
  INV-001 control demands of agents applies to the tool itself).
- A host under your control: a bastion/admin workstation or hardened VM with
  an **encrypted volume** for the evidence store (the graph is a map of your
  agent estate — treat snapshots as sensitive, see `docs/THREAT-MODEL.md`
  T-02/T-09).
- Python 3.12 + the pinned OPA binary (sha256-verified by `evaluate`), or the
  container image built from `Containerfile`.
- Egress only to the sources you enable (Graph, your Git host, your gateway);
  corporate proxy and CA bundle are honored (`AGENTSPM_HTTPS_PROXY`,
  `AGENTSPM_CA_BUNDLE`). An offline wheelhouse install is tested in CI.

### Deployment modes

1. **Wheel on a bastion (primary).** `pip install` from an offline wheelhouse
   (`pip install --no-index --find-links <wheelhouse> agentspm`), run scans
   manually or from a host scheduler; evidence stays on the encrypted volume.
2. **Container (reference).** `Containerfile` builds a UBI9-minimal image
   with the wheel and the pinned OPA binary, running as a non-root user.
3. **Kubernetes CronJob (documented reference only).**
   `deploy/cronjob.example.yaml` shows the shape; the wheel-on-bastion mode
   remains the primary, recommended deployment. Note that a scheduled job
   concentrates collector credentials on the cluster — weigh T-09 before
   choosing it, and never schedule live IdP scans from shared CI
   infrastructure (SEC-D4).

### Verifying release artifacts (SBOM + cosign)

Every release ships: the wheel, a CycloneDX SBOM, a `SHA256SUMS` file and
**keyless** cosign signatures — one `.sigstore.json` bundle per artifact
(P4 decision, 2026-11-11). There is no public key to distribute: the signing
identity is the release workflow itself, certified by Fulcio and recorded in
the public Rekor transparency log. Verify before use:

```sh
sha256sum --check SHA256SUMS
cosign verify-blob \
  --bundle agentspm-<version>-py3-none-any.whl.sigstore.json \
  --certificate-identity-regexp \
    '^https://github.com/vojtahampl/agentspm/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  agentspm-<version>-py3-none-any.whl
```

What you are trusting: GitHub's OIDC issuer and the pinned workflow identity
(repo + workflow path), not a long-lived key that could leak. The bundle
embeds the certificate and the Rekor inclusion proof, so this verification
works **offline** — air-gapped consumers verify the downloaded bundle;
`SHA256SUMS` remains as the tool-free fallback. The SBOM is generated from
the locked dependency set — diff it between releases as part of your change
review.

Historical note: private-phase releases (before publication) were signed
key-based with `--tlog-upload=false`, deliberately keeping the project out
of the public transparency log until the publication decision.

### Exit / fork strategy

Adopting a small OSS tool in a regulated entity needs a documented way out:

- **Data is yours and portable:** evidence is a SQLite file plus JSON/MD/SARIF
  reports validating against the published schemas in `schema/v0.1/` — no
  proprietary store, no service dependency. `agentspm export` produces an
  age-encrypted archive of everything.
- **Fork is viable by construction:** Apache-2.0, no build secrets, CI runs
  on a plain runner, the policy pack is standard Rego evaluated by stock OPA.
  An internal fork keeps working with zero external services.
- **Contracts are versioned:** schema URN versions, the policy pack version
  and the gateway OpenAPI document (semver + changelog) let a fork pin what
  it consumes.
- **Replacement path:** findings are SARIF — any downstream triage tooling
  you wire up survives a later switch to another scanner.
