# ADR-0006: Discovered membership — orthogonal to trust_class

- Status: accepted
- Date: 2026-11-24
- Deciders: architecture decision
- Follows: ADR-0005 (the discovery boundary); SPIKE-0001 (read surface
  verified in documentation)

## Context

ADR-0005 §5 deferred one schema decision: `source.trust_class` is
`attested | declared` (schema v0.1), and discovery needs "either a third
trust class or a separate membership field on the document". The Entra
Agent ID read surface is now documented in Graph v1.0 (SPIKE-0001), so a
discovery collector can be built against the documented contract — which
forces the decision.

The two candidate shapes answer different questions:

- `trust_class` exists for **merge precedence**: how much an *attribute
  value* is trusted when collectors disagree (`graph/merge.py`,
  SPM-INV-08 — attested beats declared regardless of recency).
- Membership answers **how the asset entered the inventory**: did someone
  in the organization vouch for it (declared), did a governed enforcement
  point observe it (attested evidence), or did a platform enumeration
  surface it without anyone declaring it (discovered)?

A discovered agent's attributes are read from the same Graph API, with the
same fidelity, as a declared-tagged agent's attributes. Trust in the
*values* is identical; what differs is that *nobody declared the asset*.

## Decision

1. **Membership is a document-level concept, not a trust class.**
   `trust_class` keeps exactly its two values and its single job (merge
   precedence). A third `discovered` trust class is rejected: it would make
   merge precedence encode inventory semantics, and every consumer of
   provenance rows would need to learn that one enum member means something
   categorically different from the other two.
2. **v0.2 core contract** (when the schema version is next revved): an
   optional asset-envelope field `membership` with values
   `declared | discovered`, default `declared`. Taken here so the v0.2
   schema work inherits a decision, not a question.
3. **Interim v0.1 carrier: the `x-discovery` extension block.** The v0.1
   contract stays untouched (no schema or model change, no version bump).
   The discovery collector emits documents that are fully valid v0.1 assets
   and carries discovery metadata under `x-discovery` — the same reserved-
   extension mechanism `x-derived` (derive stage) and `x-entra` (Entra
   collector) already use. Keys: `membership`, `plane`, `object_id`,
   `app_id`, `agent_tagged`, `created_at`, `created_by_app_id`,
   `blueprint_app_id`, `account_enabled`. `source.trust_class` on these
   documents is `declared` — correct for merge precedence (platform
   metadata is not enforcement-attested) and, per (1), saying nothing about
   membership.
4. **URN namespace separation instead of merge policy.** Discovered agents
   get URNs `agentspm:agent:<org>:aid-<objectId>`; declared agents use
   `agentspm:agent:<org>:<appId>`. Identity in merge is URN-exact, so a
   discovered node can never silently merge into a declared one — the
   ADR-0005 "never auto-merge" rule holds structurally, not by
   configuration. A declared and a discovered node describing the same
   underlying agent surface through the existing suspected-duplicates
   report; `x-discovery.app_id` and `agent_tagged` give the reconciling
   human (or a later derive step) a deterministic join key.
5. **Owner attribution is deliberately absent in v1 of the collector.**
   SPIKE-0001 D-1 has not answered whether app-only `AgentIdentity.Read.All`
   covers `/owners` and `/sponsors`. Until it does, the collector does not
   request them and the documents omit `owner` entirely (null semantics:
   unknown, never a guess — the ownership control then reports `unknown`).
   Widening consent is a decision, not a default.
6. **Sequencing of the posture output.** The "discovered and not declared"
   control (ADR-0005 §4) lands **after** SPIKE-0001 passes against a live
   tenant, together with its derive-stage support and report section — a
   policy-pack change reviewed on observed data, not on an assumption about
   what the enumeration returns. Until then the collector is shipped as
   experimental: documents enter the graph, nothing scores them, and the
   README states both facts.

## Consequences

- Zero v0.1 contract changes: existing consumers, fixtures and the wheel's
  shipped schemas are untouched. The cost is that discovery metadata lives
  in an extension block until v0.2 — accepted, because the alternative is
  a schema version bump driven by a collector that has not yet passed its
  live-tenant spike.
- The v0.2 migration is mechanical and lossless: `x-discovery.membership`
  lifts into the core `membership` field; the rest of the block stays
  extension data.
- Reports and policies ignore discovered nodes until (6) — they appear in
  asset counts and the suspected-duplicates list only. This understates
  posture findings temporarily; it never overstates them.
- If SPIKE-0001 returns no-go (end-user Copilot Studio agents do not
  surface as `agentIdentity` objects), the collector remains correct for
  the planes that do emit Agent IDs, and the Power Platform route of
  ADR-0005 moves up unchanged by this decision.
