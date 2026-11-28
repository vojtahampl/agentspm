# Threat model — agentspm v0.1

Threats T-01..T-10 come from the v0.1 security architecture review; T-11..T-17
were added by the follow-up (delta) review covering the private-phase setup,
the two-repository split and live-tenant integration. Status reflects this
repository at v0.1: **mitigated** (implemented + tested here), **bounded**
(reduced by design, residual risk documented), **external** (mitigation owned
by the deploying organization or the gateway project).

The posture data itself is the crown jewel to protect: a complete inventory
of agents, identities, credentials metadata and enforcement gaps is a
ready-made attack map.

## T-01..T-10 (initial review)

| ID | Threat (CWE) | Entry point | Mitigation | Status |
|----|--------------|-------------|------------|--------|
| T-01 | Compromise of collector credentials (CWE-522) | Entra/Git/gateway tokens | dedicated read-only identities; certificate client-credentials preferred; expiry ≤ 180 d (Git ≤ 90 d); secrets via env only; doctor expiry checks | bounded (credential custody is the operator's) |
| T-02 | Graph = attack map (CWE-200) | SQLite snapshot, evidence store | evidence store on an encrypted volume, 0600/0700 modes checked by doctor; redacted profile is the only default leaving the store; age-encrypted export (≥ 2 recipients) | bounded |
| T-03 | Injection through collected data | SKILL.md, .mcp.json, descriptions | collected data is data, never instructions (SPM-INV-04: no LLM calls in v0.1); `yaml.safe_load` only; 1 MiB / 200-file limits (CWE-400/776) | mitigated |
| T-04 | Forged/abused approved list (CWE-345/347) | /posture/agents → key issuance | JWS ES256, `exp` ≤ 26 h, `kid`, monotonic `iat` (replay/regression rejected, state survives restarts); necessary-not-sufficient (SPM-INV-06) | mitigated (spec + verifier + contract tests; live gateway side is external) |
| T-05 | Supply chain of the scanner (CWE-1357) | dependencies, image, policy bundle | locked dependencies (uv.lock), enforcing pip-audit/bandit in CI, pinned OPA (version + sha256), pinned capabilities, SBOM + cosign-signed releases | mitigated |
| T-06 | False confidence from `pass` | report, scoring | tri-state results; `unknown` reported separately with coverage %; pass (attested) vs pass (declared) distinguished; no score without coverage | mitigated |
| T-07 | Exfiltration/sabotage via the policy pack (CWE-829) | Rego `http.send`, third-party controls | OPA capabilities allowlist WITHOUT network builtins (SPM-INV-07); default-pass lint; deterministic builtins only | mitigated |
| T-08 | Leak through export channels (CWE-200/532/1236) | SARIF/MD to Git/ticketing, logs to SIEM | redacted profile pseudonymizes UPN/committer; full profile refuses to write outside the evidence store; markdown escaping of collected content; structlog redact processor | mitigated |
| T-09 | Scan-host compromise — credential concentration (CWE-522) | bastion / CronJob pod | encrypted volume + file modes; short-lived tokens; release signing key NOT on the scan host (CI environment secret); CronJob documented as reference only | bounded (host hardening is the operator's) |
| T-10 | Poisoned inputs → false pass / overwrite of attested attributes (CWE-345) | gitrepo content × merge | attested-source precedence (SPM-INV-08): declared data never overwrites gateway-attested attributes regardless of timestamps; merge tests cover the overwrite attempt | mitigated |

## T-11..T-17 (delta review)

| ID | Threat (CWE) | Entry point / vector | Mitigation | Status |
|----|--------------|----------------------|------------|--------|
| T-11 | Theft of the collector credential → tenant inventory enumeration (CWE-522) | Entra app registration of the collector | certificate > secret, expiry ≤ 180 d; read-only scopes only (SPM-INV-12); age/LUKS-protected key material; monitor the service principal's sign-in logs as the detection channel | bounded (tenant-side controls) |
| T-12 | NULL-insert / tail truncation of the audit chain → falsely "clean" posture (CWE-345) | gateway audit records | contract requires non-null `record_hash`/`prev_hash`; client verifier rejects null hashes and broken links, detects tail truncation against the stored tail, AND treats an empty batch while holding a tail (same epoch) as truncation (0.1.5); the one-second `since` overlap means an honest gateway never returns empty there. Residual: a producer that also changes the chain **epoch** has the consumer re-anchor from genesis — accepting a rewritten history, but only with a logged warning, never silently. `downgrade_to_declared` (SEC-D2) remains for gateways with known chain gaps | **bounded**: silent truncation is rejected; an epoch change accepts a rebuilt chain with a warning, not silently (consumer side; gateway fix external) |
| T-13 | Recon of DLP/policy configuration via a future read surface (CWE-200) | gateway mapper read API | redacted projections only (name/category/severity, never rule patterns); pseudonymize identities gateway-side | external (gateway project; recorded as SPM-INV-13) |
| T-14 | Forged vendored contract between the repositories (CWE-494/829) | gateway vendoring of `contracts/gateway/v0.2` | sha256 pin + CI verification on the consumer side; pin changes only through reviewed PRs; optional cosign signature of the contract tarball | external (consumer side), contract versioning here |
| T-15 | Exfiltration of the cosign private key from CI (CWE-522) | release workflow secrets | key stored as an **environment-scoped** secret used only by the release job; branch-restricted environment; offline age-encrypted backup; documented rotation plan (`docs/INTEGRATION.md` s.5) | mitigated |
| T-16 | Real identifiers of a live tenant in repo/CI logs (CWE-532) | collector runs, fixtures | prevention over cleanup: pre-commit identifier scan since the first commit, CI scans worktree **and full history across all refs**; live-run output goes only to the evidence store, never CI (SEC-D4); synthetic constants documented | mitigated |
| T-17 | Name squatting / typosquatting of `agentspm` during the private phase (CWE-1357 family) | public package registries | registry placeholder + 2FA on publishing accounts + pending-publisher setup; low disclosure value (name + category only) | bounded (operator action outside the repo) |

## Out of scope in v0.1

- Runtime enforcement and its bypasses — enforcement is owned by the
  enforcement point; this tool reads posture (SPM-INV-01).
- Model artifact scanning (existing tools are referenced by controls).
- The live gateway's internal audit-chain integrity (tracked as the O-02
  remediation on the gateway side; consumer-side defenses are T-12).
- LLM prompt injection against the pipeline — no LLM processes collected
  content in v0.1 (SPM-INV-04); the non-LLM injection remainder (reports,
  CSV) is covered under T-08.
- **Discovery of agents end users create in vendor SaaS planes** (e.g.
  Copilot Studio, M365 Copilot declarative agents). Such agents traverse no
  governed enforcement point (no events → no shadow-agent evidence) and
  carry no `agentspm:agent` tag, so neither v0.1 mechanism can see them;
  the inventory is declared + attested, never discovered. Report coverage
  cannot show this gap — it measures attributes of known assets, not
  completeness of the asset set. Boundary and discovery direction:
  ADR-0005; the compensating control today is the platform's own admin
  inventory. (Experimental discovery collectors exist — `entra-agent-id`,
  ADR-0006, and `power-platform`, ADR-0007 — but both stay out of scope of
  any posture claim until their live-tenant checklists pass: SPIKE-0001
  and SPIKE-0002.)
