# Changelog

All notable changes to agentspm are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[PEP 440](https://peps.python.org/pep-0440/) / semantic intent.

The release workflow refuses to cut a release whose version has no section
in this file — release notes are written before the tag, not after.

## [Unreleased]

Closes 2A12, the last open finding of the second clean-room audit (four
minor hardening items), and re-synchronizes the README market section with
the sources as verified on 2026-11-29.

### Added
- **SPIKE-0003 / SPIKE-0004 (`docs/spikes/`): two executed live-tenant
  spikes.** SPIKE-0003 measures the agent identity lifecycle across the
  identity, inventory and admin planes (create → converse → publish →
  delete, with the publish operation's own timestamps); it reports two
  pre-registered predictions as **refuted** — a deleted agent leaves no
  orphan identity (soft-deleted in 13 s, restorable from the directory
  recycle bin), and a configuration change neither creates an identity nor changes
  the agent's harness. SPIKE-0004 measures which identity reaches an
  external endpoint on a tool call, including an unauthenticated channel:
  with the tool bound to maker-provided credentials an anonymous visitor can
  cause outbound calls carrying the maker's delegated identity, while end-user
  credentials refuse to borrow it. Both documents pass
  `scripts/check_redaction.py`; both list their limits, including the one
  that forbids any claim about the token's `ipaddr`.
- **Inputs recorded for v0.2** (from SPIKE-0003): read
  `/directory/deletedItems` for agent identities and represent deletion
  explicitly, instead of letting a deleted agent's nodes vanish from the
  graph with no trace that the identity is still restorable.

### Fixed
- **2A12 — state-before-merge atomicity:** collector state (ETag / `since` /
  event tail) is persisted only after its batch landed in the store; a crash
  inside the merge no longer leaves a cursor pointing past data the store
  never saw.
- **2A12 — export plaintext:** the export tar is streamed straight into
  `age` via a pipe — the plaintext snapshot never touches the disk, and a
  failed encryption removes the partial ciphertext instead of leaving it.
- **2A12 — pseudonym map growth:** `pseudonym-map.json` is bounded (10 000
  entries by default, `AGENTSPM_PSEUDO_MAP_MAX_ENTRIES`, `0` disables);
  aliases not seen by the current run are evicted first and every eviction
  is logged — the current run's aliases are never dropped. Documented in
  PRIVACY.md §8.
- **2A12 — owner subtree redaction:** every non-empty string below an
  `owner`/`owners` key is pseudonymized at any depth (nested owner objects
  in evidence carried readable display names); team ownership stays
  readable under the non-identity `team` key.

### Documentation
- README: the connector blind-spot claim is now stated with its precise
  boundary (published Copilot Studio agents do carry first-party connector
  scopes on their Entra identity; custom connectors, MCP servers and REST
  tools never appear there) and the OSS table links agent-bom's canonical
  repository (`koda-ai-studio/agent-bom`).

## [0.1.9] - 2026-11-29

Follow-up completion of the second clean-room audit's high findings: the
sub-criteria the 0.1.7/0.1.8 fixes deferred (2A2 aging, 2A3 unchanged-scan
freshness, 2A5 URN binding + report-visible conflicts), plus pytest guards
for the 2A10/2A11 fixes that shipped without them. No schema change; the
gateway contract stays 0.2.0.

### Fixed
- **2A2 (follow-up):** the shadow-observation accumulator now has an explicit,
  configurable age-out rule (`derive.shadow_agent_max_age_days`, default 90;
  `0` disables) and a hard cap (`derive.events_observed_max_agents`, default
  1000). Both are computed from event timestamps in the data — never the wall
  clock — so repeated scans of an unchanged source keep the same `graph_hash`
  and shadow list; cap evictions are recorded under
  `events_observed_truncated` in the report coverage, never silent.
- **2A3 (follow-up):** a scan that comes back `unchanged` (inventory
  ETag/304) now refreshes the collector's `collected_at` — the source
  re-attested the snapshot as current, so freshness no longer rots while the
  data is verified-fresh. Timestamps stay outside the canonical graph hash.
- **2A5 (follow-up):** a gitrepo manifest may declare an agent URN only
  inside the configured namespace(s) (`gitrepo.urn_namespaces`, default = the
  collector's `org`; `urn_binding: warn|enforce`), and the same URN declared
  by two different repositories is flagged. Cross-collector conflicts on the
  same URN attribute are persisted (`urn_attribute_conflicts`) and listed in
  the report (md section, JSON model, SARIF run properties) instead of being
  a log line only. The gateway<->git join on same-namespace URN equality is
  untouched.

### Added
- **Regression guards for 2A10/2A11** (the 0.1.8 fixes shipped without
  pytest coverage): cross-origin `nextLink` refusal, the hard pagination cap
  on the shared Graph pager and the gcp-vertex pageToken loop, and the
  one-line readable error for a missing database directory.
- **Google Cloud Vertex AI discovery collector (`gcp-vertex`, EXPERIMENTAL —
  request-shape tested only, not verified against a live project).**
  Enumerates Vertex AI Agent Engine instances (`reasoningEngines.list`) as
  discovered Agent nodes, surfacing each engine's runtime identity
  (`spec.serviceAccount` / `spec.identityType` — shared service agent vs.
  dedicated Agent Identity). Read-only; `declared` trust (merge precedence
  only); `gcp-<engineId>` URNs never collide with declared agents. Auth is a
  short-lived OAuth token from `AGENTSPM_GCP_ACCESS_TOKEN` (the service-account
  JWT exchange is a follow-up). Tested at the request-shape level with a mock
  transport; **live acceptance against a real project is not yet verified**.
  (AWS Bedrock AgentCore discovery is the next plane — it needs SigV4 signing,
  tracked separately.)

## [0.1.8] - 2026-11-28

Medium and low findings from the second independent clean-room audit (2A6–2A11).
No schema change; gateway contract stays 0.2.0.

### Fixed
- **2A6:** after a chain-epoch re-anchor the gateway collector resets tail/since
  unconditionally, so an idle instance (retention cleared its chain) no longer
  deadlocks forever rejecting every batch as truncation.
- **2A7:** `policy_pack_hash` recurses into `rego/` subdirectories (OPA loads
  them) — a `.rego` dropped in `rego/<sub>/` can no longer execute without
  changing the pack hash in the report header.
- **2A8:** SARIF `trust_class` uses the finding-level label (decisive inputs'
  provenance), matching md/json — a machine consumer is no longer told a
  declared-decided finding is attested.
- **2A9:** `report` refuses findings whose `scan_id` differs from the header
  (a newer `scan` without a fresh `evaluate`) instead of stitching a new header
  onto stale findings.
- **2A10:** collectors follow an `@odata.nextLink` only on the same scheme+host
  as the first request and bound the page count — a tampered feed cannot
  redirect the bearer-token call elsewhere or loop forever.
- **2A11:** a missing database / evidence-store directory fails with a readable
  one-line error, not a sqlite traceback.

## [0.1.7] - 2026-11-28

Security and correctness fixes from a second, independent clean-room audit
(finding IDs 2A*). No schema change; gateway contract stays 0.2.0.

### Security
- **2A1 (HIGH): a working-directory `agentspm.yaml` can no longer hijack the
  run.** The implicit `./agentspm.yaml` (and example) discovery is removed —
  config comes from `--config` / `AGENTSPM_CONFIG` only. In CI over an untrusted
  checkout a planted config could otherwise redirect which OPA binary `evaluate`
  runs (and the sha256 it is pinned against) and exfiltrate an env secret via a
  collector's `token_env`. Defense in depth: the env `AGENTSPM_OPA_SHA256` pin
  now wins over a config pin, and `token_env` / `client_secret_env` must name an
  `AGENTSPM_*` variable.

### Fixed
- **2A2 (HIGH): shadow agents and event-derived edges no longer vanish on the
  next scan.** Event facts are accumulated per agent in meta and projected
  against the current inventory, instead of being recomputed from the current
  batch (events are read once). `graph_hash` is stable across unchanged scans.
- **2A3 (HIGH): a retention `purge` no longer strands the gateway inventory.**
  Purge now invalidates the state (ETag/since/tail) of every collector whose
  contributions it removed, so the next scan re-fetches instead of getting a
  304 and leaving an empty graph.
- **2A4 (HIGH): the gitrepo collector requests the GitHub raw media type** and
  refuses a JSON Contents envelope rather than parsing its base64 body as a
  manifest (which produced a nonsense asset).
- **2A5: attested beats declared for every attribute, not a fixed allowlist.**
  A declared manifest in any scanned repo can no longer override an attested
  `lifecycle`/`owner`; it may still fill an attribute the attested source left
  unset. Cross-collector value conflicts log `urn_attribute_conflict`.

## [0.1.6] - 2026-11-28

Follow-up hardening and publishability pass from the same independent audit. No
API or schema change; gateway contract stays 0.2.0. New config is opt-in and
defaults preserve 0.1.5 behavior.

### Added
- **Opt-in server-side agent-tag filter for the Entra collector (audit A12).**
  `collectors.entra.agent_tag_only: true` scopes the application and
  service-principal queries to objects carrying the `agentspm:agent` tag with a
  Graph `$filter=tags/any(...)` (an advanced query, so the collector sends
  `$count=true` and `ConsistencyLevel: eventual`) instead of pulling the whole
  directory — data minimization for deployments that only care about agents.
  Default stays `false` (full inventory). The request shape is covered by tests;
  live Graph acceptance follows Microsoft's advanced-query documentation.
- **`doctor` now reports the policy pack hash (audit A3).** The content hash the
  report header already carries is surfaced as a preflight check, so an operator
  confirms the deployed pack before a scan the same way the OPA sha256 pin is
  confirmed.
- **Dependabot** config for the `uv` and `github-actions` ecosystems (weekly,
  grouped) — dependency and pinned-action updates now arrive as reviewable PRs.

### Changed
- **Insecure-transport warning extended to every credential-bearing collector
  (audit A9).** The `http://`-on-a-non-loopback-host check that the gateway
  collector already made is now shared (`is_insecure_base_url`) and applied by
  the Entra, Entra Agent ID and Power Platform collectors to their configured
  `graph_base_url` / `authority` / `api_base_url`, so a cleartext credential
  endpoint warns at construction regardless of which collector is misconfigured.
- **Source comments and CI rationale translated to English (audit AD2)** and a
  maintainer first name removed from `docs/RELEASE-GATE.md` (audit AD1), for a
  consistently English, identity-clean public tree. Czech legal citations (ZoKB)
  and the Czech-overclaim detection patterns are domain content and stay.

## [0.1.5] - 2026-11-28

Pre-promotion hardening from an independent audit. No API or schema change;
gateway contract stays 0.2.0.

### Fixed
- **Trust label follows the decisive input, not the asset source.** The report
  now computes each finding's `attested`/`declared` label from the
  per-attribute provenance of the control's inputs (weakest class wins), so a
  `pass` whose deciding attribute (e.g. `owner`) was merged from a declared
  collector is no longer labelled attested just because the asset's latest
  contribution was attested. Cross-asset inputs are bounded out.
- **Empty event batch while holding a chain tail is treated as truncation.**
  The gateway collector no longer returns early on an empty batch: at the same
  chain epoch the one-second `since` overlap always re-serves the tail, so
  empty = the tail vanished (hidden truncation). A legitimate rebuild still
  shows up as an epoch change and re-anchors with a warning. Threat model T-12
  moves from *mitigated* to *bounded*.
- **Policy pack resolution no longer trusts the working directory.** A bare
  `./policies/v0.1` in the current directory is no longer a candidate (it let a
  hostile working directory swap the pack while the version string stayed the
  same); resolution is explicit env/config → packaged copy → repo checkout.
  The report header now carries a **content hash of the pack** (`policy pack
  hash`), so a swapped pack with the same version is visible.
- **Purge now erases bytes, not just rows.** Purge runs `PRAGMA secure_delete`
  and `VACUUM` so deleted content no longer lingers in the SQLite file that
  `export` bundles, and the orphan sweep now also removes derived edges
  (`delegates_to_closure`) whose endpoints were purged.
- **Redaction catches non-email identifiers.** `DOMAIN\user` logons, plain
  names under identity keys (`owner`, `upn`, …) and the Power Platform
  `created_by_id` are now pseudonymised in the redacted profile and scrubbed
  from logs, not just email-shaped values.
- **The graph database defaults into the evidence store.** With an evidence
  store configured, the default DB and its `*.freshness.json` live inside it
  (0700) at `0600` instead of the world-readable working directory; the
  pseudonymization key is created atomically (`O_CREAT|O_EXCL`, 0600) and a
  pre-existing key directory is warned about rather than silently re-chmodded.
- **doctor checks the graph database and masks proxy credentials.** An
  explicitly configured graph DB that is group/other-readable now fails doctor
  (it holds personal data); the DB file is created `0600`; and the proxy URL is
  printed with its password masked (`user:***@host`).
- **OPA pin-enforcement tests run in CI.** `test_cli.py` honours
  `AGENTSPM_OPA_PATH`/`OPA_BIN`, so the two pin tests execute instead of being
  skipped (previously 6 CLI tests skipped silently).

### Security
- **Every GitHub Actions `uses:` is pinned to a commit SHA** (not a moving
  tag), including the privileged release job (`id-token: write`) — matching the
  stated supply-chain policy that previously held for only two actions.
- The gateway collector warns (in logs and in `CollectResult.warnings`) when
  `base_url` is `http://` on a non-loopback host — the bearer token would
  travel unencrypted.

### Changed
- The mock-gateway quickstart fixtures include one owner-less prod agent that
  **fails** INV-001, so the demo shows the scanner catching a real governance
  gap, not only green/unknown results.

## [0.1.4] - 2026-11-28

Supersedes the prepared-but-unreleased 0.1.3 (its contents ship here) and
adds the gateway-integration fixes from the 2026-11-28 audit. Consumes
gateway contract **0.2.0**.

### Added
- Gateway event provenance now gates on attestation. The derive stage records
  `last_seen`, `uses_model` and routing evidence only from events the gateway
  attested (`attested: true`) and, for the edges, only for `decision="allow"`;
  a known-but-unattested declaration is recorded in `meta`
  (`unattested_declarations`) and surfaced in the report instead of being
  trusted. A caller-declared `X-Agent-Id` is a claim, not a measurement, so it
  can no longer forge another agent's posture (audit finding Z2).
- Gateway collector honours contract 0.2.0: it reads `X-Posture-Chain-Epoch`
  and, on an epoch change (a legitimate retention purge or projection bump on
  the gateway), re-anchors the event chain from genesis with a warning instead
  of rejecting every subsequent batch as tampering forever (audit Z1/N2). It
  also re-fetches `since` with a one-second overlap and dedups by
  `record_hash`, so an event written in the same second as the last read can
  no longer vanish and look like tail truncation (audit N1); and it turns the
  `X-Posture-Events-Truncated` header into a feed-degradation warning (N3).
- The report (MD) now has a **Collector warnings** section and an
  **Unattested agent declarations** section, so a tamper/degradation warning
  or an unverified declaration is visible in the human-read output, not only
  in JSON coverage and the logs (audit S7).
- The static-token auth downgrade is now recorded in `CollectResult.warnings`
  (hence in freshness and the report), not just in the logs (audit N8).

### Changed
- Gateway contract moved to `contracts/gateway/v0.2/openapi.yaml` (minor,
  backwards-compatible additions — see `contracts/CHANGELOG.md`): optional
  `PostureEvent.attested`, the two `/posture/events` response headers, and the
  documented `since` overlap guidance.
- Event-sourced `tool_id` now derives from the MCP server **name**, matching
  the inventory, so events and inventory can be joined on the same Tool URN
  (audit N5).

### Fixed
- Documentation corrected against the code (audit): `docs/ARCHITECTURE.md` now
  lists the `purge` CLI command and the two discovery collectors and no longer
  claims a doctor token-claims check; `docs/PRIVACY.md` no longer states the
  gitrepo collector reads committer/author identity (it reads tree + content
  only); README/CHANGELOG describe the real, safe handling of discovered nodes
  in policy evaluation.

### Added — discovery (prepared in 0.1.3)
- ADR-0005: the discovery boundary for end-user-created SaaS agents
  (Copilot Studio / M365 Copilot class). v0.1 inventory is declared +
  attested, never discovered; the ADR fixes the declared/attested/discovered
  vocabulary, ranks candidate discovery sources (Entra Agent ID spike first,
  then Power Platform / app-catalog enumeration) and names the v0.2 schema
  consequence for `trust_class`. README ("read this before a POC") and the
  threat model's out-of-scope list now state the boundary explicitly.
- SPIKE-0001 (`docs/spikes/`): the Entra Agent ID read-surface verification
  checklist from ADR-0005, now executable — the documentation gate passed
  on 2026-11-24: `agentIdentity` is a Graph **v1.0** resource with a
  dedicated app-only `AgentIdentity.Read.All` read scope and documented
  `$select` support. The checklist covers consent, projection, pagination,
  per-plane coverage (including the pre-Agent-ID legacy gap), owner
  attribution scope, and the pipeline/schema consequences.
- ADR-0006: discovered membership is a document-level concept, orthogonal
  to `trust_class` (which keeps its two values and its merge-precedence
  job). v0.2 gets a core `membership` field; until then discovery metadata
  travels in the `x-discovery` extension block, and discovered URNs use the
  `aid-<objectId>` namespace so URN-exact merge can never fold a discovered
  node into a declared one.
- **Experimental** `entra-agent-id` discovery collector
  (`src/agentspm/collectors/entra_agent_id.py`): enumerates Graph v1.0
  `agentIdentity` objects (`AgentIdentity.Read.All` application permission
  only) as *discovered* Agent nodes with an `x-discovery` block. Owner /
  sponsor expansion is deliberately absent pending SPIKE-0001 D-1.
  Discovered nodes enter policy evaluation and can surface as `unknown`
  findings; no control derives a pass or fail from a discovered node alone —
  dedicated discovered-node controls wait for v0.2 (sequencing in
  ADR-0006 §6) — and the collector is unverified against a live tenant
  until the spike passes.
  Synthetic-fixture test suite included; config example in
  `deploy/agentspm.example.yaml`.
- ADR-0007: the Power Platform discovery route. The purpose-built inventory
  API is documented delegated-only (app-only returns 403), so the collector
  reads each environment's Dataverse `bot` table instead; agent scope is
  Copilot Studio agents only (apps/flows are a non-goal); two consent modes
  with minimal consent (explicit environment list, per-environment
  application user) as the default — the tenant-wide admin management
  application cannot be scoped down and is an explicit, every-run-warned
  opt-in; attribution stays a pseudonymous `systemuser` GUID (no
  formatted-value annotations, no `systemuser` reads).
- SPIKE-0002 (`docs/spikes/`): the Power Platform read-surface verification
  checklist — the documentation gate passed on 2026-11-25 (environment
  list endpoint and SP registration routes, `bot`-table source confirmed by
  the first-party Copilot Studio Kit inventory reference, delegated-only
  inventory API recorded with a standing route-switch re-check). Covers the
  minimal read role, annotation absence on the wire, pagination, count
  parity against the admin center, and attribution semantics.
- **Experimental** `power-platform` discovery collector
  (`src/agentspm/collectors/power_platform.py`): enumerates Copilot Studio
  agents per Dataverse environment as *discovered* Agent nodes
  (`x-discovery` block, `pp-<environmentId>-<botId>` URN namespace). One
  token per audience, GET-only OData facade, `$select` minimization,
  all-or-nothing partial semantics per run (ADR-0007 §6). Unverified
  against a live tenant until SPIKE-0002 passes; discovered nodes enter
  policy evaluation and can surface as `unknown` findings, never a pass
  or fail on their own (dedicated controls deferred to v0.2, ADR-0006 §6).
  Synthetic-fixture test suite included; config example in
  `deploy/agentspm.example.yaml`.

## [0.1.3] - 2026-11-11

Follow-ups from the final adoption audit (external-evaluator perspective).

### Fixed
- Container build from a release tag now succeeds: the wheel's force-included
  `policies/` are copied in the builder stage. The v0.1.2 tag built the image
  without the policy pack and failed with `FileNotFoundError`.

### Added
- `agentspm[demo]` optional dependency: the **mock-gateway** collector runs the
  bundled FastAPI app in-process, so `scan --collector mock-gateway` works from
  a plain `pip install`. Previously FastAPI was dev-group-only and the pip
  quickstart exited 1 on its first collector command.
- `scripts/run-tests.sh`: reproduces the CI `test` job locally (uv-locked
  interpreter + sha256-pinned OPA) so the policy-control tests cannot silently
  skip.
- `CONTRIBUTING.md`.

### Changed
- `docs/INTEGRATION.md` section 4: adding a collector is a source-level
  extension registered at import time — there is no runtime plugin discovery.
  The guide no longer implies a config-only plugin, matching the registry.
- README pip note corrected: the mock collector needs `agentspm[demo]`, and the
  mock app ships in the wheel (it is not repo-only).


## [0.1.2] - 2026-11-11

Fixes from an independent adoption review (external-evaluator perspective).

### Added
- The wheel now ships the **policy pack** alongside the schemas — a pip-only
  install can run `evaluate` without a repository checkout (previously the
  PyPI channel dead-ended on the product's core feature). Guarded by tests
  that build the wheel and resolve the pack from a bare install.
- `[project.urls]` metadata: the PyPI page now links Homepage, Repository,
  Changelog and Security instead of being a dead end.
- Quickstart: exact OPA download step (pinned version + sha256, matching the
  container build) and the pseudonymization-key step the `report` command
  needs — the previous quickstart failed on its third command.
- Sample redacted report committed at `docs/examples/sample-redacted-report.md`.
- README: honest public status (replacing a stale "private development"
  note), a Problem section, and the pairing story with ai-governance-gateway.

### Changed
- INTEGRATION.md now states precisely what `doctor` checks about Graph scope
  (configuration-level warning), instead of implying a token-level roles
  inspection that does not exist.

## [0.1.1] - 2026-11-11

### Added
- PyPI distribution via Trusted Publishing: `pip install agentspm` now works.
  The release workflow's OIDC identity is the whole credential — no API
  token exists anywhere. Installable artifacts (wheel + sdist) go to PyPI;
  SBOM, SHA256SUMS and the Sigstore bundles stay on the GitHub Release.

### Changed
- Release gate: PT-1..PT-3 confirmed for v0.1.0 (consumer-side
  `cosign verify-blob` from an independent machine returned Verified OK).

## [0.1.0] - 2026-11-11

First public release line (v0.1 blueprint).

### Added
- Pipeline: `scan` (collect -> validate -> merge -> derive) -> `evaluate`
  (pinned OPA, fail-hard) -> `report` (redacted by default; full profile
  never leaves the evidence store), plus `export` (age-encrypted snapshot,
  >= 2 recipients), `doctor` (preflight checks) and `purge` (retention
  enforcement over graph rows and full-profile reports, with an enforcement
  marker in `meta`).
- Vendor-neutral asset schema (URN identities, `additionalProperties: false`),
  OPA policy pack with 13 tri-state controls (`unknown` != `fail`),
  per-attribute provenance with trust classes (attested/declared).
- Collectors: AI governance gateway (versioned contract, sha256-pinned),
  Microsoft Entra ID (read-only, attribute whitelist doubling as `$select`,
  `Directory.Read.All` forbidden).
- Evidence-grade reporting: deterministic graph hash, pseudonymized redacted
  profile as the only default leaving the evidence store, active retention
  printed in the report header.
- Release engineering: locked builds (uv), CycloneDX SBOM, SHA256SUMS,
  keyless cosign signatures (Sigstore bundles, offline-verifiable),
  offline install smoke test of the exact artifact.
- Compliance documentation: PRIVACY.md (art. 6(1)(f) LIA, art. 30 template,
  DPIA screening), THREAT-MODEL.md, CONTROLS.md with NIS2/DORA/ZoKB/AI Act
  anchors carrying `status: verify` until confirmed.

[Unreleased]: https://github.com/vojtahampl/agentspm/compare/v0.1.8...HEAD
[0.1.8]: https://github.com/vojtahampl/agentspm/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/vojtahampl/agentspm/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/vojtahampl/agentspm/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/vojtahampl/agentspm/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/vojtahampl/agentspm/compare/v0.1.2...v0.1.4
[0.1.3]: https://github.com/vojtahampl/agentspm/compare/v0.1.2...v0.1.4
[0.1.2]: https://github.com/vojtahampl/agentspm/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/vojtahampl/agentspm/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/vojtahampl/agentspm/releases/tag/v0.1.0
