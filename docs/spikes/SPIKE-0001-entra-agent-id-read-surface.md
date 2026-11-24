# SPIKE-0001: Entra Agent ID read surface — verification checklist

- Status: ready to execute (documentation gate passed)
- Date: 2026-11-24
- Parent decision: ADR-0005 (end-user SaaS agent discovery boundary)
- Revisits: ASSUM-02 (Entra collector inventories the `agentspm:agent` tag
  only; discovery was blocked on a documented read surface)

## Why now

ADR-0005 made the Entra Agent ID route the preferred discovery source but
gated any work on "a documented, stable read surface for agent identity
objects". That gate is now passed — verified against Microsoft Learn on
**2026-11-24**:

- `agentIdentity` is a **Graph v1.0** resource type (not beta-only): a
  specialized service principal subtype (`servicePrincipalType:
  "ServiceIdentity"`, `@odata.type: #microsoft.graph.agentIdentity`),
  inheriting from `servicePrincipal`.
- List endpoint: `GET /v1.0/servicePrincipals/microsoft.graph.agentIdentity`
  — returns agent identities only, never other service principal kinds.
- Least-privileged permission for **application** (app-only) scenarios:
  **`AgentIdentity.Read.All`** — a dedicated read scope, no
  `Directory.Read.All` required for the list itself. This fits SPM-INV-12
  as-is.
- The list supports `$select`, `$filter`, `$orderby`, `$top`, `$count`,
  `$search` (the latter requiring `ConsistencyLevel: eventual`). Default
  **and maximum page size is 100**.
- Documented default properties: `id`, `displayName`, `createdDateTime`,
  `createdByAppId`, `agentIdentityBlueprintId`, `accountEnabled`,
  `disabledByMicrosoftStatus`, `servicePrincipalType`, `tags`;
  `managerApplications` returned only on `$select`. Relationships include
  `owners`, `sponsors` (the accountable human), `memberOf`,
  `appRoleAssignments`, `oauth2PermissionGrants`.
- The admin center has a first-party inventory view (**Entra ID → Agents →
  Agent identities**) — useful as the count oracle for completeness checks
  below, and it remains the compensating control named in ADR-0005.

Documentation references (retrieved 2026-11-24):

- https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0
- https://learn.microsoft.com/en-us/graph/api/resources/agentidentity?view=graph-rest-1.0
- https://learn.microsoft.com/en-us/entra/agent-id/manage-agent-identities-admin
- https://learn.microsoft.com/en-us/entra/agent-id/faq

## Known risks the checklist must resolve

1. **Legacy representation gap.** Agents created by Copilot Studio / AI
   Foundry *before* the Agent ID model are plain service principals, not
   `agentIdentity` objects. The cast enumeration will not return them. Any
   discovery claim must therefore be scoped per-plane and per-era, never
   "all agents in the tenant" (consistent with ADR-0005's per-plane honesty
   rule).
2. **Coverage is asserted, not yet observed.** Docs imply Microsoft-owned
   platforms (Copilot Studio, Foundry) create agent identities for new
   agents, but whether an *end-user-created* Copilot Studio agent in an
   ordinary licensed tenant reliably produces an `agentIdentity` object —
   and how quickly — must be observed live.
3. **Relationship reads may need more than the dedicated scope.** The
   permission table covers the list/get calls; whether app-only
   `AgentIdentity.Read.All` also suffices to read `/owners` and `/sponsors`
   is unverified. If owner expansion demands a directory-wide scope, that
   collides with SPM-INV-12 and becomes a deliberate trade-off, not a
   default.
4. **Open type.** The resource is an open type — responses may carry
   undocumented properties. The attribute whitelist must be the only thing
   persisted (existing `ATTR_WHITELIST` discipline).

## Checklist

Execute in a test tenant. Record results inline; every item needs an
observed result, not an assumption. No live-tenant identifiers leave the
tenant (SPM-INV-10) — fixtures are rewritten synthetic shapes.

### A. Consent and authentication

- [ ] A-1 Dedicated app registration; grant **application**
      `AgentIdentity.Read.All` only; admin consent. Record the exact
      consent screen wording.
- [ ] A-2 Token acquired via the existing certificate client-credentials
      flow (RFC 7523 assertion) carries the scope in `roles`; `doctor`
      token-claims check extended to assert this scope and **no** broader
      directory scope.
- [ ] A-3 Confirm no write scope is requested or granted anywhere
      (SPM-INV-01/12).

### B. The list call itself

- [ ] B-1 `GET /v1.0/servicePrincipals/microsoft.graph.agentIdentity`
      returns 200 app-only (docs note some agent-identity create sequences
      behave worse app-only; confirm the *read* path is clean).
- [ ] B-2 `$select` projection honored: request exactly the proposed
      whitelist (`id`, `displayName`, `createdDateTime`, `createdByAppId`,
      `agentIdentityBlueprintId`, `accountEnabled`, `servicePrincipalType`,
      `tags`) and confirm the response contains those fields only.
- [ ] B-3 Pagination: force >100 objects (or verify against a tenant that
      has them); follow `@odata.nextLink` to exhaustion; final count equals
      the admin center **Agent identities** blade count at the same time.
- [ ] B-4 Throttling: confirm 429 handling via the shared httpx client's
      Retry-After path.
- [ ] B-5 Record whether delta query is supported on the cast (expected:
      no). Snapshot-replace semantics cover us either way; note it for the
      report's freshness wording.

### C. Coverage per plane (the question that decides scope of claims)

- [ ] C-1 As an ordinary licensed end user, create a Copilot Studio agent.
      Does an `agentIdentity` appear? Within what delay? What are its
      `createdByAppId` / blueprint values?
- [ ] C-2 Same question for an M365 Copilot declarative agent.
- [ ] C-3 Same question for an AI Foundry agent (if the tenant has Foundry).
- [ ] C-4 Inventory of **pre-Agent-ID** agents in the tenant: how many
      Copilot Studio agents exist in the Power Platform admin view that do
      *not* appear in the cast enumeration? This number scopes the honest
      per-plane claim ("Agent-ID-emitting planes from date X onward").
- [ ] C-5 Build the `createdByAppId` → plane mapping table (well-known
      first-party app IDs) from observed objects; this becomes the
      collector's plane classifier.

### D. Attribution (owner/creator — the governance payload)

- [ ] D-1 Does app-only `AgentIdentity.Read.All` suffice for
      `GET .../{id}/owners` and `/sponsors`? Record the minimal working
      scope set. If a directory-wide scope is required: STOP and decide
      deliberately (ship v1 without owner expansion vs. accept the scope) —
      do not silently widen consent.
- [ ] D-2 Do owners/sponsors actually resolve to the *creating end user*
      for a Copilot-Studio-created agent, or to a platform principal?
      (Docs: sponsor auto-transfers to the manager when the sponsor leaves
      — good lifecycle signal if populated.)
- [ ] D-3 Can the blueprint (`agentIdentityBlueprintId`) be resolved to a
      readable display name under the same scope, for human-readable plane
      labels?

### E. Pipeline consequences

- [ ] E-1 Persisted-keys review for the new document shape; whitelist only
      (open-type extras dropped). No PII beyond what the governance payload
      needs; `displayName` and owner identifiers go through the existing
      report redaction profile.
- [ ] E-2 Synthetic fixtures written from the observed (sanitized) shape;
      contract tests against them.
- [ ] E-3 Tri-state wiring: scope missing / call failing ⇒ the discovery
      plane evaluates `unknown`, never `pass` (SPM-INV-02); one failing
      collector degrades the run to *partial* as today.
- [ ] E-4 Discovered objects become **nodes with a `discovered` membership
      class** — requires the v0.2 schema decision from ADR-0005 §5
      (`trust_class` extension or separate membership field) *before* the
      collector merges anything. No shoehorning into `declared`.
- [ ] E-5 New control drafted: "discovered and not declared" (`inventory`
      domain, severity high, subject = discovered node), tri-state, with
      the per-plane coverage statement in the report header.

## Go / no-go

**Go** for a discovery collector implementation when A, B and C-1 pass and
D-1 has a decided answer (even if that answer is "no owner expansion in
v1"). **No-go / park** if C-1 shows end-user Copilot Studio agents do not
reliably surface as `agentIdentity` objects — then the Power Platform
admin-API route (ADR-0005 candidate 2, separate consent plane) moves up,
and this spike's findings are recorded as the reason.
