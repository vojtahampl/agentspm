# agentspm

**A read-only check of what you actually know about the AI agents your
organization runs — and what someone merely declared.** agentspm reads the
agent estate from sources you already have (your IdP, git manifests, an
enforcement point's posture feed) into one asset graph where every
attribute carries its provenance — `attested`, `declared`, or absent,
which is reported as *unknown*, never guessed. It evaluates that graph
against an auditable OPA/Rego policy pack (13 tri-state controls) and
renders evidence-grade reports whose findings map to EU frameworks
(NIS2/ZoKB, DORA, AI Act, GDPR, ISO 27001/42001 — every mapping
`status: verify` until a human with a compliance role confirms it).
Built for EU-regulated, self-hosted environments.

> **Status: public, v0.1 line (pre-1.0 — interfaces may still move).**
> Install: `pip install agentspm` · releases carry keyless Sigstore
> signatures (verification: `docs/ARCHITECTURE.md`). All examples, fixtures
> and demo output are **synthetic only** (`example.com` / `contoso` domains,
> documented synthetic GUIDs) — see the claims rule in `docs/LANGUAGE.md`.
> No production data and no real tenant identifiers exist anywhere in this
> repository or its history (enforced by `scripts/identifier_scan.py` in
> hooks and CI).

## The problem

Organizations are deploying AI agents faster than anyone writes down what
those agents ARE: which identities they run under, which credentials and
data stores they can reach, and which enforcement point governs them. When
an auditor (or an incident) asks, the answer today is tribal knowledge.
agentspm turns that question into a scanned, evidence-grade report — without
touching or enforcing anything.

Works best next to an enforcement point such as
[ai-governance-gateway](https://github.com/vojtahampl/ai-governance-gateway)
(same author): the gateway enforces and emits a signed posture feed; agentspm
reads it — together with your IdP — into one asset graph with provenance.
Each product stands alone; the pairing is a versioned, sha256-pinned HTTP
contract, not a dependency.

## What it is NOT

- **Posture, not enforcement.** It finds, documents and maps — it never
  blocks, prevents or mutates anything. Runtime guardrails, DLP inspection
  and routing belong to an enforcement point (such as an LLM governance
  gateway); agentspm only reads its posture.
- **Not an agent framework.** It does not build, host or orchestrate agents;
  it scans the estate of agents you already have.
- **Not legal advice and not a compliance verdict.** Reports are evidence for
  your own assessment; `unknown` is reported as `unknown`, never scored as
  `fail`; framework anchors stay `status: verify` until confirmed by a person
  with a compliance role.
- No web UI, no SaaS, no multi-tenant mode, no model artifact scanning.

## What agentspm does not see

The boundary of every claim in this README:

- **Agents without an identity.** An agent that produces no identity
  object and no registry row in any plane agentspm reads appears nowhere
  in the graph — and the report cannot show that gap, because coverage
  measures attributes of *known* assets, never completeness of the asset
  set (`docs/adr/ADR-0005-end-user-saas-agent-discovery-boundary.md`).
- **What data an agent reaches through connectors.** The collectors read
  identity and inventory objects under deliberately minimal scopes; they
  do not read connector configurations or API permission grants, so data
  access through SaaS connectors stays invisible to agentspm (a
  minimization decision, ADR-0007 §4 — not an accident). Note the
  boundary precisely: after publication, Copilot Studio does write
  first-party connector scopes onto the agent's Entra identity, readable
  in the admin center — but only for first-party/certified connectors;
  custom connectors, MCP servers and REST tools never appear there, and
  unpublished agents carry no scopes at all.
- **Shadow agents on workstations.** agentspm has no endpoint or network
  telemetry channel and will not grow one; that signal belongs to
  EDR/SSE-class products. If local shadow-agent discovery is your first
  requirement, start there.
- **Without an attested source, everything is `declared`.** A platform
  registry is the platform's own statement about itself; agentspm records
  it with `trust_class: declared`. Only an enforcement point that
  actually observed the traffic yields `attested` evidence — today the
  one implemented attested source is the gateway posture feed. If no
  enforcement point is in the loop, the report is an organized collection
  of declarations and says so.

## Deployment model and identity providers — read this before a POC

- **Self-hosted only.** There is no hosted or SaaS offering, and the tool
  phones home to no one: one CLI, one SQLite file, your infrastructure.
  That is a design decision for regulated environments, not a missing
  feature.
- **IdP coverage today — said out loud:** the only *implemented* identity
  collector is **Microsoft Entra ID** (read-only, attribute-whitelisted).
  The gateway posture collector is IdP-agnostic (versioned HTTP contract).
  Other IdPs (Okta, Keycloak, on-prem AD) are a documented extension point
  (`docs/INTEGRATION.md`, "adding a collector"), **not shipped code** —
  if your estate lives in a different IdP, budget for writing a collector
  before you expect identity posture results.
- **Discovery coverage today — said out loud:** the inventory is built from
  what is *declared* (git manifests, the `agentspm:agent` tag in Entra) and
  what is *attested* (enforcement-point posture events). agentspm does
  **not discover** agents that end users create in vendor SaaS planes
  (e.g. Copilot Studio, M365 Copilot agents): those traverse no governed
  route and carry no tag, so they never enter the graph — and report
  coverage cannot show that gap. An **experimental** `entra-agent-id`
  discovery collector exists (ADR-0006): it enumerates Entra Agent ID
  objects as *discovered* nodes, but it is **unverified against a live
  tenant** until the SPIKE-0001 checklist passes; discovered nodes enter
  policy evaluation like any other asset and can surface as `unknown`
  findings, but no control derives a pass or fail from a discovered node
  alone (dedicated discovered-node controls are deferred to v0.2,
  ADR-0006 §6), and it structurally cannot see agents created before the
  Agent ID model. A second **experimental** `power-platform` collector
  (ADR-0007) enumerates Copilot Studio agents per Dataverse environment —
  the purpose-built Power Platform inventory API is documented as
  delegated-only (service principals receive 403), so the collector reads
  the `bot` table per configured environment instead, and it is likewise
  **unverified against a live tenant** until SPIKE-0002 passes. If
  shadow-AI discovery is your first requirement, read
  `docs/adr/ADR-0005-end-user-saas-agent-discovery-boundary.md` and the
  two spike checklists (`docs/spikes/`) first, or start from your
  platform's own admin inventory.

## Support

Actively developed, **solo maintainer** — support is best-effort via GitHub
Issues; security reports go through the private channel in
[SECURITY.md](SECURITY.md) (acknowledgement target 72 h). There is no SLA
and no commercial support today. For procurement purposes this is
*internally supported OSS*: plan your own operational ownership, the same
way you would for any other tool you self-host.

## How this relates to other tools

<!-- Market facts in this section are as of 2026-11-29. Re-synchronize
     this table against the verified market map before each release. -->

Agent inventory is rapidly becoming a built-in platform feature; several
commercial and OSS tools cover adjacent ground. Factually, without
ranking:

| Tool / layer | What it does | When to use that instead of agentspm |
|---|---|---|
| Microsoft Agent 365 (with Defender and Purview) | the platform's own agent registry, inventory and posture control plane, including registry sync from other clouds | you hold the licensing for it and the platform's self-reported registry is acceptable evidence for your audits |
| Microsoft Entra Agent ID | the identity layer for agents (directory objects with an agent subtype) | not an alternative — it is the substrate agentspm's `entra-agent-id` collector reads; use the admin-center Agents view for ad-hoc browsing |
| Endpoint / network shadow-agent discovery (Defender, SSE-class products) | finds local agents and MCP servers through endpoint and network telemetry | your first requirement is shadow agents on workstations — agentspm has no endpoint or network channel (see above) |
| AWS Agent Registry + AgentCore Identity; Google agent registry/identity/gateway stack | platform-native registries and identity for agents on those clouds | your agents live mainly on AWS or Google runtimes (agentspm ships one experimental `gcp-vertex` collector — see CHANGELOG — and no AWS collector today) |
| Identity-governance suites (Okta ISPM, SailPoint) | agent discovery and risk inside the IGA/ISPM lifecycle you may already run | you want agents governed in the same place as human and service identities |
| Commercial AI-SPM (Zenity, Wiz, Palo Alto Prisma AIRS) | inventory, posture and runtime protection with vendor support | you need runtime protection, blocking, breadth of coverage and an SLA |
| OSS: Microsoft Agent Governance Toolkit | lifecycle governance and enforcement toolkit (policy engines, identity, sandboxing, audit) | you need enforcement and lifecycle governance in OSS — see below |
| OSS scanners (AgentDiscover, Warden, [agent-bom](https://github.com/koda-ai-studio/agent-bom), ai-agent-scanner) | discovery, posture scoring and supply-chain scanning CLIs with broader discovery surfaces | you want code/network/Kubernetes/workstation discovery layers or an SBOM-style supply-chain view |

agentspm's narrow job next to all of these: an **independent, read-only
reading** of the estate with per-attribute provenance (attested vs.
declared vs. unknown), evaluated by a **pinned, offline-reproducible**
policy pack, self-hosted with zero infrastructure. A platform registry is
input to that reading, not a substitute for it — and the reverse also
holds.

### Scope vs. microsoft/agent-governance-toolkit

The nearest OSS neighbor is the Microsoft Agent Governance Toolkit (MIT) — a
**broader governance toolkit**, enforcement-first and aimed at governing
agents through their lifecycle: discovery/AgentMesh, OPA/Cedar policy,
SPIFFE/DID identity, sandboxing, tamper-evident audit, mappings to EU AI
Act/NIST AI RMF/SOC 2.

agentspm is deliberately **narrow**: a posture/evidence scanner over the
**existing** estate — read-only collectors (Entra ID, Git hosting, gateway
posture API), an asset graph with per-attribute provenance and
attested-vs-declared precedence, tri-state controls, and an evidence report
whose anchors target the EU regulatory set including the Czech ZoKB — all
self-hosted with **zero infrastructure** (one CLI, one SQLite file, no
service). If you need lifecycle governance and enforcement, use a toolkit
like AGT at the enforcement layer; agentspm is the independent posture
reading and audit-evidence layer next to it.

## How it works

agentspm pulls your estate from **read-only** sources into an asset graph,
evaluates it against a pinned OPA policy pack, and renders an evidence-grade
report. Tri-state by design: `pass`, `fail`, and `unknown` (a coverage gap —
never counted as a failure).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/fig2-agentspm-dark.svg">
  <img alt="agentspm collect, evaluate and report flow" src="docs/img/fig2-agentspm-light.svg">
</picture>

### How it pairs with the gateway

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/fig3-pairing-dark.svg">
  <img alt="How the gateway and agentspm pair" src="docs/img/fig3-pairing-light.svg">
</picture>

*Each product stands alone (0 cross-imports); the only coupling is the
versioned, sha256-pinned posture feed.*

## Quickstart (synthetic, no network)

Runs the real pipeline against the built-in mock gateway — the output is
labeled *generated over synthetic fixtures*:

```sh
uv sync                  # install (locked); includes the dev group the mock needs
scripts/setup-hooks.sh   # MANDATORY for contributors: SEC-D5 pre-commit/pre-push hooks

# 1) OPA engine — the one external binary. Download the exact version this
#    repo pins (same version+sha256 the container build enforces):
curl -sLo "$HOME/.local/bin/opa" \
  "https://openpolicyagent.org/downloads/v1.21.4/opa_linux_amd64_static"
echo "2ab571f367f293bb19523b76f92f1945bbf245003392c7f392903f95c2b9b630  $HOME/.local/bin/opa" | sha256sum -c -
chmod +x "$HOME/.local/bin/opa"

# 2) evaluate refuses to run an unpinned OPA engine — pin the binary you trust:
export AGENTSPM_OPA_PATH="$HOME/.local/bin/opa"
export AGENTSPM_OPA_SHA256="$(sha256sum "$AGENTSPM_OPA_PATH" | cut -d' ' -f1)"

# 3) report pseudonymizes by default and needs a key location — point it at
#    a file; the key is auto-generated on first use (0600):
export AGENTSPM_PSEUDO_KEY_PATH="$PWD/.agentspm-pseudo.key"

uv run agentspm scan --collector mock-gateway   # collect -> validate -> merge -> derive
uv run agentspm evaluate                        # pinned OPA, 13 tri-state controls
uv run agentspm report --format md --out report.md   # redacted profile (default)
```

Not ready to run anything yet? The exact output of this quickstart is
committed as [docs/examples/sample-redacted-report.md](docs/examples/sample-redacted-report.md)
— synthetic fixtures, redacted profile, the real renderer.

Installed via `pip install agentspm` instead of a checkout? The schemas and
the policy pack ship in the wheel, so `evaluate` and `report` run as-is. The
**mock-gateway** collector additionally needs FastAPI (a test-only dependency
kept out of the runtime): `pip install agentspm[demo]`, then drop the `uv run`
prefix. Only the contributor hooks and the test suite are repo-only.

Also available: `--format json|sarif`, `agentspm export --encrypt
age:<recipient>` (requires ≥ 2 recipients), and `agentspm doctor` as the
deployment preflight. On this synthetic run `doctor` will **report failures**
(`age recipients`, and `opa sha256 pin` unless you exported the variable above)
and a warning for the unconfigured evidence store: the quickstart configures
neither, and both are export-side requirements. That is the preflight doing its
job, not a broken install — a green `doctor` is a property of a configured
deployment, not of a fresh clone. To scan your own tenant instead of the mock, follow
`docs/INTEGRATION.md`.

## Documentation

| Document | Content |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | pipeline, components, contracts, invariants, evidence & deployment in a regulated entity, exit/fork strategy |
| [docs/INTEGRATION.md](docs/INTEGRATION.md) | bring your own tenant/IdP: dedicated app registration, exact minimal scopes, doctor, manual-run rules, adding a collector |
| [docs/PRIVACY.md](docs/PRIVACY.md) | GDPR position: purpose, art. 6(1)(f)/recital 49 with LIA template, minimization, dual-tier retention, art. 30 record, DPIA screening |
| [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | threats T-01..T-17 with mitigations and status |
| [docs/CONTROLS.md](docs/CONTROLS.md) | generated control reference (13 controls, framework anchors, all `verify`) |
| [docs/LANGUAGE.md](docs/LANGUAGE.md) | honest-claims rules (lint-enforced) incl. the fail-closed qualification and the synthetic-fixtures claims rule |
| [docs/RELEASE-GATE.md](docs/RELEASE-GATE.md) | two-stage release gate: quality (binding even privately) and publication |
| [docs/GOVERNANCE.md](docs/GOVERNANCE.md) | schema-change process (ADR now, RFC from publication) |
| [docs/LAB-VERIFICATION.md](docs/LAB-VERIFICATION.md) | live-tenant verification runbook for the experimental discovery collectors (SPIKE-0001/0002) |
| [docs/spikes/](docs/spikes/) | read-surface checklists (SPIKE-0001/0002) and executed live-tenant measurements: identity lifecycle across planes (SPIKE-0003), egress identity on tool calls (SPIKE-0004) |
| [docs/adr/](docs/adr/) | architecture decision records |

## Repository layout

- `schema/v0.1/` — JSON Schema 2020-12 contracts (asset graph, findings);
  shipped inside the wheel. `schema/examples/` — synthetic examples.
- `policies/v0.1/` — OPA/Rego policy pack: 13 tri-state controls, `opa test`
  suites, synthetic fixtures, `controls.yaml` anchors, pinned
  `capabilities.json` without network builtins.
- `src/agentspm/` — collectors, validator, graph store/merge/derive,
  evaluate, reporter (+ redaction), CLI.
- `contracts/gateway/v0.2/` — the gateway posture-read OpenAPI contract
  (owned here, vendored by consumers with a sha256 pin).
- `deploy/` — example config + Kubernetes CronJob reference;
  `Containerfile` — UBI9-minimal image; `scripts/build_release.sh` — wheel +
  SBOM + checksums.
- `scripts/` — CI/hook lints (identifier scan, language lint, policy lints).

## Development

```sh
uv sync                  # install (locked)
scripts/setup-hooks.sh   # MANDATORY: installs pre-commit/pre-push hooks (SEC-D5)
uv run pytest            # tests
uv run ruff check .      # lint
uv run mypy src/         # types (strict)
```

## How this was built

The code in this repository was written by AI agents. The architecture,
the threat model, the invariants, the acceptance of every change and the
repeated independent audits are the maintainer's work — and the audit
findings, including the unpleasant ones, are recorded release by release
in [CHANGELOG.md](CHANGELOG.md). Treat the authorship as a supply-chain
fact like any other: the verifiable trust anchors are the test suite, the
pinned policy pack, the enforced repository invariants and the signed
releases — read those, not the author line.

## License

- **Code and the OPA policy pack:** [Apache-2.0](LICENSE).
- **Documentation and the compliance framework mappings** (`docs/`, the
  NIS2/DORA/ZoKB/AI Act anchor tables in `docs/CONTROLS.md`):
  [CC-BY-4.0](docs/LICENSE-CC-BY-4.0.txt). If you reuse the mappings,
  attribute "the agentspm maintainers" and keep the `status: verify`
  qualifiers — the attribution travels with the caveat, not instead of it.
  The mappings are a reading aid, not legal advice; `status: verify` means
  exactly that.

Confirmed at the publication gate (`docs/RELEASE-GATE.md`, item P8,
2026-11-11).
