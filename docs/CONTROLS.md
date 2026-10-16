# agentspm policy pack v0.1 — controls

> GENERATED FILE — do not edit by hand. Source of truth:
> `policies/v0.1/controls.yaml`; regenerate with
> `uv run python scripts/generate_controls_md.py`. CI fails when this file is
> out of date.

## How to read the framework mappings

- **Not a legal opinion.** The `maps_to` anchors are working references for
  the deploying organization's own assessment. Every mapping carries
  `status: verify` until a person with a compliance role confirms it and
  records `confirmed_by`, `confirmed_at` and `legal_version` (the consolidated
  legal text the confirmation was made against). Reports show the verify
  status with every finding.
- **Lex specialis (DORA vs NIS2).** For financial entities in scope of DORA,
  DORA takes precedence over NIS2 (NIS2 Art. 4; Directive (EU) 2022/2556):
  financial entities read the DORA anchors; the NIS2 anchors apply to other
  essential and important entities.
- **AI Act mappings are forward-looking.** Entries carry `role`
  (provider/deployer) and `applicability_date` 2027-12-02 (Annex III
  high-risk obligations). Their relevance is conditional on the
  human-declared `ai_act` classification of the subject — an `unclassified`
  subject implies no obligation.
- **ZoKB** (Czech transposition of NIS2) is referenced framework-level only:
  "zákon č. 264/2025 Sb. (rámcově)". Paragraph-level references are added
  only after confirmation by a compliance role.
- **Tri-state results.** Every control reports pass / fail / unknown per
  subject; `unknown` (see the per-control *unknown when* list) is never
  scored as fail and is reported separately as coverage.

Policy pack version: `0.1.0` — 13 controls.

## Summary

| ID | Title | Domain | Severity | Enforced by | NIS2 | DORA | ZoKB | AI Act | Other |
|---|---|---|---|---|---|---|---|---|---|
| INV-001 | Production agent has a named owner | inventory | high | — | Art. 21(2)(i) | — | — | — | A.4 |
| INV-002 | Agent artifact has a publisher and a signature | inventory | medium | — | Art. 21(2)(d); Art. 21(2)(e) | — | — | — | — |
| INV-003 | Stale agent is retired | inventory | low | — | — | — | — | — | A.5.9 |
| ID-001 | Agent runs under a workload identity, not a shared api-key | identity | high | llm-gateway | Art. 21(2)(i) | Art. 9(4)(c); Art. 9(4)(d); RTS (EU) 2024/1774 (identity and access management) | — | — | — |
| ID-002 | Write-capable agent has a human-in-the-loop control | identity | high | llm-gateway | — | Art. 9(4)(c) | — | Art. 14; Art. 26(2) | — |
| ID-003 | Consumer entitlements reviewed within the last 12 months | identity | medium | — | — | — | — | — | A.5.18 |
| ID-004 | Agent credentials are rotated | identity | medium | — | Art. 21(2)(i) | Art. 9(4)(d) | — | — | — |
| DATA-001 | Sensitive data reads go through a DLP profile | data | high | llm-gateway | — | — | — | Art. 10 | Art. 25; Art. 32 |
| DATA-002 | Personal data stays within EU/EEA model residency | data | high | llm-gateway | — | — | zákon č. 264/2025 Sb. (rámcově) | — | Chapter V |
| DATA-003 | Written datastores declare retention and a system of record | data | medium | — | — | — | — | — | Art. 5(1)(e); A.7 |
| EGRESS-001 | Production agents are routed via a governed enforcement point | runtime | high | llm-gateway | Art. 21(2)(a); Art. 21(2)(i) | — | — | Art. 12 | — |
| EGRESS-002 | Agent activity is logged to an audit sink | runtime | medium | llm-gateway | — | Art. 10; RTS (EU) 2024/1774, Art. 12 | zákon č. 264/2025 Sb. (rámcově) | Art. 12; Art. 26(6) | — |
| SC-001 | Tools come from an allowlisted registry and are signed | supply-chain | high | mcp-gateway | Art. 21(2)(d) | — | — | — | A.10 |

## INV-001 — Production agent has a named owner

- **Domain:** inventory
- **Severity:** high
- **Detect:** posture
- **Enforced by:** — (posture only)
- **Inputs:** Agent.lifecycle, Agent.owner
- **Policy:** `rego/inv_001.rego` (tests: `tests/inv_001_test.rego`, fixtures: `fixtures/inv_001.yaml`)

Every agent in production must have a named owner. A finding is "fail" only when the collector positively reported that no owner is assigned; an uncollected owner reports "unknown". The owner-is-active-in-IdP correlation is a derive-stage concern and is out of scope for v0.1.

**Unknown when (never scored as fail):**

- Agent.lifecycle is null: cannot decide whether the agent is in production
- Agent.owner is null: ownership was not collected

**Framework mappings (status: verify — see disclaimer above):**

| Framework | Reference | Role | Applies from | Status | Note |
|---|---|---|---|---|---|
| NIS2 | Art. 21(2)(i) | — | — | verify | asset management (asset ownership); remapped from Art. 21(2)(a) per the NIS2/DORA compliance assessment (GAP-NIS-02) |
| ISO-42001 | A.4 | — | — | verify | domain-level reference; sub-control refinement is deferred to v0.2 |

**Remediation:** Assign a named owner (team or role) to the agent in the source of record (IdP object or agent registration) and re-scan.

## INV-002 — Agent artifact has a publisher and a signature

- **Domain:** inventory
- **Severity:** medium
- **Detect:** posture
- **Enforced by:** — (posture only)
- **Inputs:** Agent.publisher, Agent.publisher.signature
- **Policy:** `rego/inv_002.rego` (tests: `tests/inv_002_test.rego`, fixtures: `fixtures/inv_002.yaml`)

Agent artifacts (image/skill) must carry publisher provenance and an artifact signature. "Fail" requires a positively absent signature; a missing publisher block is indistinguishable from "not collected" and reports "unknown". The earlier AI Act Art. 12 mapping was removed per the AI Act assessment (artifact signing is not record-keeping).

**Unknown when (never scored as fail):**

- Agent.publisher is null: publisher provenance was not collected
- Agent.publisher.signature is null: artifact signature was not collected

**Framework mappings (status: verify — see disclaimer above):**

| Framework | Reference | Role | Applies from | Status | Note |
|---|---|---|---|---|---|
| NIS2 | Art. 21(2)(d) | — | — | verify | supply chain security — third-party publishers |
| NIS2 | Art. 21(2)(e) | — | — | verify | secure development — internally developed artifacts (added per the NIS2/DORA compliance assessment) |

**Remediation:** Publish the agent artifact from a tracked repository and sign it (e.g. cosign); record publisher type, repo, commit and signature.

## INV-003 — Stale agent is retired

- **Domain:** inventory
- **Severity:** low
- **Detect:** posture
- **Enforced by:** — (posture only)
- **Inputs:** Agent.last_seen, Agent.lifecycle
- **Policy:** `rego/inv_003.rego` (tests: `tests/inv_003_test.rego`, fixtures: `fixtures/inv_003.yaml`)

An agent not seen for more than 90 days must have lifecycle "retired". Staleness is measured against the deterministic scan reference clock (data.scan.evaluated_at), never against wall-clock time inside the policy engine.

**Unknown when (never scored as fail):**

- Agent.lifecycle is null: cannot decide whether the agent is retired
- Agent.last_seen is null: activity was not collected
- scan reference clock (data.scan.evaluated_at) is missing

**Framework mappings (status: verify — see disclaimer above):**

| Framework | Reference | Role | Applies from | Status | Note |
|---|---|---|---|---|---|
| ISO-27001 | A.5.9 | — | — | verify | inventory of information and other associated assets |

**Remediation:** Retire the agent (lifecycle: retired) and revoke its identity and credentials, or document why it must stay registered while inactive.

## ID-001 — Agent runs under a workload identity, not a shared api-key

- **Domain:** identity
- **Severity:** high
- **Detect:** posture
- **Enforced by:** llm-gateway
- **Inputs:** Agent.edges.runs_as, Identity.type
- **Policy:** `rego/id_001.rego` (tests: `tests/id_001_test.rego`, fixtures: `fixtures/id_001.yaml`)

An agent must run under a dedicated workload identity (service principal, workload identity, Entra Agent ID) instead of a shared api-key. "Fail" requires the bound identity to be known with type api-key; an unknown binding or identity type reports "unknown".

**Unknown when (never scored as fail):**

- Agent.edges.runs_as is null: identity binding was not collected
- referenced identity is not in the asset graph
- Identity.type is null: identity type was not collected

**Framework mappings (status: verify — see disclaimer above):**

| Framework | Reference | Role | Applies from | Status | Note |
|---|---|---|---|---|---|
| NIS2 | Art. 21(2)(i) | — | — | verify | — |
| DORA | Art. 9(4)(c) | — | — | verify | sub-paragraph precision per the NIS2/DORA compliance assessment (GAP-DORA-02) |
| DORA | Art. 9(4)(d) | — | — | verify | — |
| DORA | RTS (EU) 2024/1774 (identity and access management) | — | — | verify | supporting reference |

**Remediation:** Move the agent to a dedicated workload identity with its own credential boundary (gateway key custody); retire the shared api-key.

## ID-002 — Write-capable agent has a human-in-the-loop control

- **Domain:** identity
- **Severity:** high
- **Detect:** posture
- **Enforced by:** llm-gateway
- **Inputs:** Agent.edges.invokes, Agent.controls.human_in_loop
- **Policy:** `rego/id_002.rego` (tests: `tests/id_002_test.rego`, fixtures: `fixtures/id_002.yaml`)

An agent that invokes tools with write scopes must declare a human-in-the-loop control. v0.1 heuristic: a write scope is any invoked scope string containing "write" (case-insensitive). "Fail" requires a known write scope plus a positively absent human_in_loop control.

**Unknown when (never scored as fail):**

- Agent.edges.invokes is null: tool invocations were not collected
- an invoked tool has no collected scopes
- Agent.controls.human_in_loop is null: oversight control was not collected

**Framework mappings (status: verify — see disclaimer above):**

| Framework | Reference | Role | Applies from | Status | Note |
|---|---|---|---|---|---|
| DORA | Art. 9(4)(c) | — | — | verify | related, not a direct anchor — human-in-the-loop has no direct DORA anchor; Art. 9(4)(c) covers control of write access (per the NIS2/DORA compliance assessment) |
| AI-Act | Art. 14 | provider | 2027-12-02 | verify | human oversight as a provider design obligation; conditional on the declared ai_act risk classification (high-risk) |
| AI-Act | Art. 26(2) | deployer | 2027-12-02 | verify | deployer assignment of human oversight; conditional on the declared ai_act risk classification (high-risk) |

**Remediation:** Declare and enforce a human-in-the-loop control for write actions (e.g. gateway policy "write-actions"), or remove write scopes from the agent's tool grants.

## ID-003 — Consumer entitlements reviewed within the last 12 months

- **Domain:** identity
- **Severity:** medium
- **Detect:** posture
- **Enforced by:** — (posture only)
- **Inputs:** Consumer.entitlement_review_at
- **Policy:** `rego/id_003.rego` (tests: `tests/id_003_test.rego`, fixtures: `fixtures/id_003.yaml`)

Every consumer (user group, agent, service) of an agent must have an entitlement review not older than 365 days, measured against the scan reference clock.

**Unknown when (never scored as fail):**

- Consumer.entitlement_review_at is null: review date was not collected
- scan reference clock (data.scan.evaluated_at) is missing

**Framework mappings (status: verify — see disclaimer above):**

| Framework | Reference | Role | Applies from | Status | Note |
|---|---|---|---|---|---|
| ISO-27001 | A.5.18 | — | — | verify | access rights review |

**Remediation:** Run an entitlement review for the consumer group and record entitlement_review_at in the source of record.

## ID-004 — Agent credentials are rotated

- **Domain:** identity
- **Severity:** medium
- **Detect:** posture
- **Enforced by:** — (posture only)
- **Inputs:** Identity.rotation_days, Identity.credential_type
- **Policy:** `rego/id_004.rego` (tests: `tests/id_004_test.rego`, fixtures: `fixtures/id_004.yaml`)

Identity credentials must be rotated: rotation_days (days since the credential was last rotated or issued) must not exceed 180. The threshold follows the SEC-D3 integration guidance (credential expiry of at most 180 days). Added to v0.1 per the security review (SR-09).

**Unknown when (never scored as fail):**

- Identity.rotation_days is null: credential age was not collected

**Framework mappings (status: verify — see disclaimer above):**

| Framework | Reference | Role | Applies from | Status | Note |
|---|---|---|---|---|---|
| NIS2 | Art. 21(2)(i) | — | — | verify | — |
| DORA | Art. 9(4)(d) | — | — | verify | rotation and protection of authentication means |

**Remediation:** Rotate the identity credential (prefer certificates over client secrets) and set an expiry of at most 180 days.

## DATA-001 — Sensitive data reads go through a DLP profile

- **Domain:** data
- **Severity:** high
- **Detect:** posture
- **Enforced by:** llm-gateway
- **Inputs:** Agent.edges.reads, DataStore.classification, Agent.controls.dlp_profile
- **Policy:** `rego/data_001.rego` (tests: `tests/data_001_test.rego`, fixtures: `fixtures/data_001.yaml`)

An agent that reads a DataStore classified personal or special must have a DLP profile attached at the enforcement point. "Fail" requires a known sensitive read plus a positively absent dlp_profile. Agents known to read only non-sensitive stores produce no finding.

**Unknown when (never scored as fail):**

- Agent.edges.reads is null: read edges were not collected
- a read datastore is missing from the graph or has null classification
- Agent.controls.dlp_profile is null: DLP posture was not collected

**Framework mappings (status: verify — see disclaimer above):**

| Framework | Reference | Role | Applies from | Status | Note |
|---|---|---|---|---|---|
| GDPR | Art. 25 | — | — | verify | primary anchor per the AI Act assessment |
| GDPR | Art. 32 | — | — | verify | primary anchor per the AI Act assessment |
| AI-Act | Art. 10 | provider | 2027-12-02 | verify | conditional — Art. 10 governs training/validation/testing data of a high-risk system, not runtime reads; conditional on the declared ai_act risk classification |

**Remediation:** Attach a DLP profile to the agent at the enforcement point, or remove the agent's read access to the sensitive datastore.

## DATA-002 — Personal data stays within EU/EEA model residency

- **Domain:** data
- **Severity:** high
- **Detect:** posture
- **Enforced by:** llm-gateway
- **Inputs:** Agent.edges.reads, DataStore.classification, Agent.edges.uses_model, Model.data_residency
- **Policy:** `rego/data_002.rego` (tests: `tests/data_002_test.rego`, fixtures: `fixtures/data_002.yaml`)

An agent that reads personal or special data must only use models with a declared EU/EEA data residency. The decisive attribute is Model.data_residency ("EU"/"EEA" count as inside; any other known value, including a positively absent commitment, counts as outside). Cloud region names are never mapped to jurisdictions — that would be a guess.

**Unknown when (never scored as fail):**

- Agent.edges.reads is null: read edges were not collected
- a read datastore is missing from the graph or has null classification
- Agent.edges.uses_model is null: model usage was not collected
- a used model is missing from the graph or has null data_residency

**Framework mappings (status: verify — see disclaimer above):**

| Framework | Reference | Role | Applies from | Status | Note |
|---|---|---|---|---|---|
| GDPR | Chapter V | — | — | verify | transfers of personal data to third countries |
| ZoKB | zákon č. 264/2025 Sb. (rámcově) | — | — | verify | framework-level reference to the Czech transposition of NIS2 (Act No. 264/2025 Coll.); paragraph-level references only after confirmation by a compliance role (GAP-NIS-01) |

**Remediation:** Route the agent to a model deployment with a declared EU/EEA data residency, or remove personal/special datastores from its read set.

## DATA-003 — Written datastores declare retention and a system of record

- **Domain:** data
- **Severity:** medium
- **Detect:** posture
- **Enforced by:** — (posture only)
- **Inputs:** DataStore.retention, DataStore.system_of_record, Agent.edges.writes
- **Policy:** `rego/data_003.rego` (tests: `tests/data_003_test.rego`, fixtures: `fixtures/data_003.yaml`)

Every DataStore written to by an agent or tool must declare a retention policy and a system of record. Either attribute positively known to be absent is a provable violation, even while the other one is still unknown.

**Unknown when (never scored as fail):**

- DataStore.retention is null: retention policy was not collected
- DataStore.system_of_record is null: system of record was not collected

**Framework mappings (status: verify — see disclaimer above):**

| Framework | Reference | Role | Applies from | Status | Note |
|---|---|---|---|---|---|
| GDPR | Art. 5(1)(e) | — | — | verify | storage limitation |
| ISO-42001 | A.7 | — | — | verify | domain-level reference; sub-control refinement is deferred to v0.2 |

**Remediation:** Declare retention and the system of record for the written datastore in its source of record.

## EGRESS-001 — Production agents are routed via a governed enforcement point

- **Domain:** runtime
- **Severity:** high
- **Detect:** posture
- **Enforced by:** llm-gateway
- **Inputs:** Agent.lifecycle, Agent.edges.routed_via, EnforcementPoint.status
- **Policy:** `rego/egress_001.rego` (tests: `tests/egress_001_test.rego`, fixtures: `fixtures/egress_001.yaml`)

Every production agent must be routed via an enforcement point (LLM gateway) in status "active". "Fail" requires a known route to an enforcement point known not to be active; an unknown route reports "unknown" (shadow traffic confirmation comes from gateway events in the derive stage; the policy stays 1-hop).

**Unknown when (never scored as fail):**

- Agent.lifecycle is null: cannot decide whether the agent is in production
- Agent.edges.routed_via is null: routing was not attested or declared
- referenced enforcement point is not in the asset graph
- EnforcementPoint.status is null: enforcement state was not collected

**Framework mappings (status: verify — see disclaimer above):**

| Framework | Reference | Role | Applies from | Status | Note |
|---|---|---|---|---|---|
| NIS2 | Art. 21(2)(a) | — | — | verify | remapped from Art. 21(2)(e) per the NIS2/DORA compliance assessment (GAP-NIS-03): runtime routing is not acquisition/development |
| NIS2 | Art. 21(2)(i) | — | — | verify | — |
| AI-Act | Art. 12 | provider | 2027-12-02 | verify | indirect (instrumental): without a governed route, logging capability cannot be evidenced; conditional on the declared ai_act risk classification |

**Remediation:** Register the agent at the gateway (see the /posture/agents contract) so its traffic is routed via an active enforcement point, or set its lifecycle to dev/test.

## EGRESS-002 — Agent activity is logged to an audit sink

- **Domain:** runtime
- **Severity:** medium
- **Detect:** posture
- **Enforced by:** llm-gateway
- **Inputs:** Agent.controls.audit_sink
- **Policy:** `rego/egress_002.rego` (tests: `tests/egress_002_test.rego`, fixtures: `fixtures/egress_002.yaml`)

Every agent must have an audit sink for its activity records. "Fail" when the sink is positively absent, or — with a configured data.config.audit_sink_allowlist — when the known sink is not on the allowlist ("sink outside the SIEM"). Without that deployment configuration, v0.1 evaluates sink presence only.

**Unknown when (never scored as fail):**

- Agent.controls.audit_sink is null: audit posture was not collected

**Framework mappings (status: verify — see disclaimer above):**

| Framework | Reference | Role | Applies from | Status | Note |
|---|---|---|---|---|---|
| DORA | Art. 10 | — | — | verify | detection — anchor corrected per the NIS2/DORA compliance assessment (GAP-DORA-01) |
| DORA | RTS (EU) 2024/1774, Art. 12 | — | — | verify | logging requirements (GAP-DORA-01) |
| ZoKB | zákon č. 264/2025 Sb. (rámcově) | — | — | verify | framework-level reference to the Czech transposition of NIS2 (Act No. 264/2025 Coll.); paragraph-level references only after confirmation by a compliance role (GAP-NIS-01) |
| AI-Act | Art. 12 | provider | 2027-12-02 | verify | record-keeping capability; conditional on the declared ai_act risk classification |
| AI-Act | Art. 26(6) | deployer | 2027-12-02 | verify | deployer log retention; conditional on the declared ai_act risk classification |

**Remediation:** Attach the agent's activity records to the organization's audit sink (SIEM) via the enforcement point audit chain.

## SC-001 — Tools come from an allowlisted registry and are signed

- **Domain:** supply-chain
- **Severity:** high
- **Detect:** posture
- **Enforced by:** mcp-gateway
- **Inputs:** Tool.registry, Tool.signature
- **Policy:** `rego/sc_001.rego` (tests: `tests/sc_001_test.rego`, fixtures: `fixtures/sc_001.yaml`)

Tools and MCP servers must originate from a registry on the deployment allowlist (data.config.registry_allowlist) and carry a signature. "Fail" when the tool is positively not from any registry, from a registry off the allowlist, or positively unsigned. Without a configured allowlist the registry origin reports "unknown". agentspm itself must satisfy this control for its own supply chain (NFR-09).

**Unknown when (never scored as fail):**

- Tool.registry is null: registry origin was not collected
- Tool.signature is null: signature was not collected
- data.config.registry_allowlist is not configured: registry origin cannot be judged

**Framework mappings (status: verify — see disclaimer above):**

| Framework | Reference | Role | Applies from | Status | Note |
|---|---|---|---|---|---|
| NIS2 | Art. 21(2)(d) | — | — | verify | supply chain security — strongest mapping of the pack |
| ISO-42001 | A.10 | — | — | verify | domain-level reference; sub-control refinement is deferred to v0.2 |

**Remediation:** Move the tool to an allowlisted registry and sign it (e.g. cosign), or add the registry to the reviewed deployment allowlist.
