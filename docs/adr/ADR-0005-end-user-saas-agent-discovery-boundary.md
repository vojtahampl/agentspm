# ADR-0005: End-user-created SaaS agents — the discovery boundary

- Status: accepted
- Date: 2026-11-24
- Deciders: architecture decision

## Context

The agent channel this project was least honest about is the one growing
fastest: platform licensing (Microsoft 365 Copilot, Copilot Studio and
equivalents) lets **end users create agents in the vendor's SaaS plane**,
outside IT change management. The creator holds a legitimate license; the
agent is real, reads organizational data, and nobody declared it anywhere.

What v0.1 detection actually reaches — measured in code, not assumed:

1. **Shadow agents derive from enforcement-point events only**
   (`src/agentspm/graph/derive.py`, consumed alongside EGRESS-001): an event
   whose `agent_id` is not in the inventory is recorded as a shadow agent in
   `meta`. An agent that never routes through a governed enforcement point
   emits no events, so this mechanism never sees it.
2. **The Entra collector creates `Agent` nodes from the explicit
   `agentspm:agent` tag only** (ASSUM-02, `src/agentspm/collectors/entra.py`).
   It inventories what someone deliberately marked; it discovers nothing.
   A SaaS-plane agent carries no tag and is not guaranteed to surface as an
   application or service principal readable under `Application.Read.All`
   at all.

A user-created SaaS agent therefore misses both mechanisms **structurally**,
not by misconfiguration: it calls vendor-hosted models directly (no gateway
events) and was never declared (no tag, no git manifest). Worse, the gap is
invisible in every number the tool prints — report coverage measures
attributes of *known* assets, never completeness of the asset *set*.

## Decision

1. **Name the boundary wherever a consumer could be misled.** README (the
   "read this before a POC" section) and the threat model's out-of-scope
   list state that the v0.1 inventory is **declared + attested, never
   discovered**. An organization whose first requirement is shadow-AI
   discovery is told so before a POC, not after.
2. **Fix the vocabulary now, before any code exists.** Inventory membership
   has three classes: *declared* (git manifests, the `agentspm:agent` tag),
   *attested* (enforcement-point-confirmed), and — future — *discovered*
   (enumerated from a platform the organization operates in). Event-derived
   shadow agents are **evidence**, kept in `meta` and never materialized as
   nodes; a discovery collector would produce **nodes**. These are two
   different mechanisms and must not be conflated. A discovered node never
   auto-merges into declared inventory — the merge policy already holds that
   suspected duplicates are reported, never auto-merged.
3. **Discovery is a collector-shaped problem** (Collector protocol, FR-D5).
   Candidate sources, in preference order:
   1. **Entra Agent ID** — revisit ASSUM-02 once the platform exposes a
      documented, stable read surface for agent identity objects. Preferred
      because the collector shell, certificate auth and the attribute-
      whitelist discipline already exist; the blocker is a documented API
      under a minimal read scope, not code on our side. First step is a
      **spike with a written verification checklist** (documented object
      shape; smallest sufficient Graph scope; whether `ATTR_WHITELIST`-style
      `$select` projection is honored), not an implementation.
   2. **Power Platform / Copilot Studio admin enumeration** — agents per
      environment. A separate consent plane from Graph: new dedicated
      credential, new minimization review, new synthetic fixtures.
   3. **Organization app catalog enumeration for declarative agents** —
      same cost profile as (2).
4. **Posture semantics once a discovery collector exists:** "discovered and
   not declared" is itself a finding — a new control in the `inventory`
   domain (severity high), subject = the discovered node. Tri-state
   discipline holds: a discovery plane that was not collected yields
   `unknown`, never `pass`. EGRESS-001 then reports such agents' routing
   honestly as ungoverned or unknown.
5. **Schema consequence, named now:** `source.trust_class` is
   `attested | declared` (schema v0.1). Discovery needs either a third
   trust class or a separate membership field on the document — a v0.2
   schema decision taken deliberately, not shoehorned into current
   provenance semantics.
6. **Permanent non-goal: posture, not enforcement** (SPM-INV-01). The tool
   will not block agent creation, revoke maker licenses or gate platform
   environments; those controls belong to the platform's own admin plane.
   The contribution here is visibility and attribution — which agents exist,
   who owns them, what they reach, and whether any governed route covers
   them.

## Consequences

- **Honesty cost paid immediately:** the README tells POC prospects that
  shadow-AI discovery is absent today, in the same "said out loud" pattern
  as the IdP coverage bullet. Prospects who need it first are pointed at
  their platform's native admin inventory as the compensating control —
  a reference, not an integration.
- **Estate completeness stays unmeasurable from inside the tool.** Even
  with discovery collectors, the honest claim is per-plane ("these planes
  were enumerated at this time"), never a percentage of "all agents in the
  organization". Reports must not present discovery output as exhaustive.
- **Each non-Graph discovery source is a new consent plane:** its own
  credential custody (T-01/T-11 apply unchanged), its own attribute
  whitelist and persisted-keys review, its own synthetic fixtures. Budget
  per source; none of it is a config flag away.
- **No new code in this phase.** The deliverable of this ADR is the
  declared boundary and the direction; the Entra Agent ID spike checklist
  is the first implementation-adjacent step and happens only when the read
  surface is documented.
