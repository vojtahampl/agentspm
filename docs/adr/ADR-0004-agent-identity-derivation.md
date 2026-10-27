# ADR-0004: Deriving agent identity at the gateway boundary

- Status: accepted
- Date: 2026-10-18
- Deciders: architecture decision (step 1 of gateway integration), gateway owner

## Context

The gateway contract (ADR-0002) carries `agent_id` on posture events and
`agentspm:agent:*` URNs in the approved-agents list, but it does not say where a
gateway gets them. A gateway authenticates **API-key clients, not agents**: one
application can host several agents, and one agent can hold several keys. Mapping
`client_id` onto an `Agent` node one-to-one would mint duplicate agents and make
reconciliation produce nonsense. The reference gateway additionally carries a
request-scoped `use_case` label, which is tempting to reuse as identity because it
is already there.

## Decision

1. **A client is not an agent.** A gateway client maps to two kinds that already
   exist in the schema, never to `Agent`: `agentspm:identity:<ns>:<client>`
   (`kind: Identity`, `type: api-key`) for the credential, and
   `agentspm:consumer:<ns>:<client>` (`kind: Consumer`, `type: service`) for the
   entitlement holder. ID-001 then works exactly as written — an `Agent` whose
   `edges.runs_as` resolves to an `api-key` identity is a FAIL.
2. **The agent URN is declared by the caller, never derived.** It travels in an
   `X-Agent-Id` request header, validated against the schema URN pattern. Deriving
   it from `client_id` or `use_case` would be inference reported as measurement —
   the failure mode this project exists to detect.
3. **Trust class follows what the gateway can verify** (`Source.trust_class`):
   `attested` only when the header value is in the set registered server-side for
   that client; `declared` when the header is present but unregistered — recorded,
   not trusted. An absent header yields a **null `agent_id`**, which the contract
   already permits and which EGRESS-001 consumes as ungoverned routing. No gateway
   ever invents a URN, and no `Agent` node is created from events.
4. **Registration is many-to-many** (`client_id` x `agent_urn`), so both real shapes
   are representable. The reconciliation key is the **agent URN**, not the client.
5. **`use_case` keeps its meaning** — a request-scoped label feeding transparency
   decisions. It is not identity and must not be overloaded into one.
6. **A gateway emits only edges it measures**: `runs_as`, `routed_via`, `uses_model`,
   `last_seen`. It leaves `owner`, `team`, `lifecycle` and `publisher` unset, so
   INV-001 and INV-002 report `unknown` instead of passing on a default.
7. **One direction only.** The gateway exposes posture feeds; it never consumes a
   posture verdict. Posture finds, documents and maps — it never enforces.

## Consequences

- **Contract conformance gains a floor instead of a prerequisite.** A gateway that
  knows nothing about agents is still conformant: every event carries
  `agent_id: null` and posture reports `unknown` rather than inventing inventory.
  Agent identity is an enrichment, not an entry condition.
- **The reference gateway will fail ID-001 on its first collection**, and report
  INV-001/INV-002 as `unknown`. That is the intended demonstration that posture does
  not spare the stack it ships with.
- **`X-Agent-Id` is attacker-controlled on the API-key path**, which is precisely why
  the header alone never yields `attested`. A declared-but-unregistered URN is a
  signal in its own right and warrants its own posture event, so the mismatch is
  visible rather than silently downgraded.
- **Cost on the gateway side:** an admin-provisioned registration surface
  (`client_id` x `agent_urn`) must exist before any agent identity can be `attested`.
  Until it does, every agent is `declared` at best — which is the honest state, not a
  gap to paper over.
- Neutrality is unaffected: every clause above is expressed in terms of the
  `EnforcementPoint` kind and the contract, so any gateway implementing the contract
  can satisfy it.

## Measured outcome (2026-10-27, reference gateway)

The decision above was implemented in the reference gateway and the whole
pipeline was run against the live instance (`scripts/probe_live_gateway.py`,
then `scan` -> `evaluate` -> `report`). Two consequences need correcting against
what actually happened:

1. **"The reference gateway will fail ID-001 on its first collection" did NOT
   materialise — and for the right reason.** ID-001 needs an `Agent` whose
   `edges.runs_as` resolves to an api-key identity. The gateway creates no
   `Agent` at all, so the rule has no subject and produces nothing. The intended
   demonstration therefore has to come from somewhere else: the live run reported
   11 findings, all of the `unknown_if` kind (ID-003 entitlement review date not
   collected, ID-004 credential age not collected, SC-001 tool registry and
   signature not collected). Posture reports `unknown` instead of passing on a
   default, which is the behaviour the decision aimed for; "fails ID-001" was the
   wrong prediction of how it would show.
2. **The gateway can emit almost no edges, and that follows from the schema, not
   from laziness.** `edges` exists on `Agent` and `Tool` only. With no `Agent`,
   the gateway's sole edge is `Tool.edges.routed_via`, so the client -> model
   relationship it does observe has nowhere to go in v0.1. The first
   implementation tried `Consumer.edges` and the collector correctly dropped
   those documents. If that relationship matters for posture, it needs a schema
   decision, not a gateway change.
