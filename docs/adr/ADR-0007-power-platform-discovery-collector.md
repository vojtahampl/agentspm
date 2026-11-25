# ADR-0007: Power Platform discovery — route, consent modes, agent scope

- Status: accepted
- Date: 2026-11-25
- Deciders: architecture decision
- Follows: ADR-0005 (discovery boundary; Power Platform is candidate 2),
  ADR-0006 (discovered membership and the `x-discovery` carrier);
  SPIKE-0002 (read surface verified in documentation)

## Context

ADR-0005 ranked "Power Platform / Copilot Studio admin enumeration" as the
second discovery source and priced it honestly: a separate consent plane
with its own credential custody, minimization review and fixtures. The
read-surface research (SPIKE-0002, documentation gate 2026-11-25) found
**three** candidate routes whose consent costs differ sharply:

1. **Power Platform inventory API**
   (`POST /resourcequery/resources/query`, resource type
   `microsoft.copilotstudio/agents`) — a purpose-built, tenant-wide agent
   inventory. Documented constraint: **delegated user authentication
   only**; app-only requests (service principal or managed identity)
   return HTTP 403. Our collectors are headless app-only by design, so
   this route is unusable today.
2. **Environment list + per-environment Dataverse reads.** Environment
   management on `api.powerplatform.com` is documented as supporting
   service principals, and Copilot Studio agents are rows in each
   environment's Dataverse **`bot` table** — the same source the
   first-party Copilot Studio Kit agent inventory reads. Dataverse read
   access is granted **per environment** through an application user with
   a security role.
3. **Admin management application registration**
   (`PUT …/adminApplications/{clientId}` on the BAP admin surface) — the
   documented way to give a service principal tenant-wide admin API
   access. The documentation is explicit that such an application is
   treated like a user holding the **Power Platform Administrator** role
   and that *granular roles and permissions can't be assigned to limit
   its capabilities*.

## Decision

1. **Route: environment list + per-environment Dataverse `bot` reads**
   (route 2). The inventory API (route 1) is recorded as the preferred
   successor: the collector switches to it if and when app-only calls are
   supported — SPIKE-0002 carries a standing re-check item. Until then
   every claim stays per-plane and per-environment, never "all agents in
   the tenant" (ADR-0005 honesty rule).
2. **Agent scope: Copilot Studio agents only.** A discovered Agent node is
   a row of the `bot` table. Canvas apps and cloud flows are applications
   and automations, not agents — inventorying them is a **non-goal**
   (agent posture, not a general low-code CMDB). Power Automate "agent
   flows" are noted as agent-shaped but are reachable only through the
   delegated-only inventory API today; they are revisited together with
   the route-1 switch.
3. **Two consent modes; minimal consent is the default.**
   - *Explicit environments* (default): the config lists
     `{environment_id, url}` pairs. The credential needs only a
     per-environment **application user** carrying a read-only security
     role on the `bot` table (provisioning route:
     `pac admin create-service-principal --environment`, then replace the
     default role with the minimal read role — SPIKE-0002 item A-2). No
     tenant-wide registration exists anywhere in this mode. Coverage
     equals the configured environments and the report says so.
   - *Tenant enumeration* (`enumerate_environments: true`): requires
     registering the client as a Power Platform **admin management
     application** — a credential the platform treats as Power Platform
     Administrator and cannot scope down. That collides with the
     SPM-INV-12 least-scope discipline, so it is an explicit opt-in, and
     the collector emits a warning on **every run** while the mode is
     active (the same every-run-visibility pattern as the gateway static
     bearer). INV-01 still holds at the client level — the collector can
     express GET requests only — but the *credential* is write-capable;
     the trade-off is named, not hidden.
   - Configuring both modes at once is a configuration error: the
     operator must pick one consent story, not stack them.
4. **Attribution: pseudonymous ids only, no annotations.** The collector
   persists `_createdby_value` (a Dataverse `systemuser` GUID) as the
   creator reference. It never sends
   `Prefer: odata.include-annotations` (formatted-value annotations carry
   display names) and never reads the `systemuser` table. Resolving the
   GUID to an accountable human is deliberately left `unknown` until
   SPIKE-0002 item D-1 prices that expansion — widening what is read is a
   decision, not a default (the exact posture ADR-0006's collector took
   for owner expansion).
5. **URNs and the `x-discovery` block.** Discovered agents get URNs
   `agentspm:agent:<org>:pp-<environmentId>-<botId>` — the ADR-0006 §4
   namespace separation holds structurally (URN-exact merge can never
   fold a discovered node into a declared one). The ADR-0006 §3 carrier
   is unchanged: documents are valid v0.1 assets,
   `source.trust_class: declared` (merge precedence only), discovery
   metadata under `x-discovery`. Each discovery plane defines its own key
   set for the block; for this plane the keys are: `membership`, `plane`,
   `object_id`, `environment_id`, `created_at`, `modified_at`,
   `published_at`, `created_by_id`, `is_managed`, `authentication_mode`.
6. **Failure semantics: all-or-nothing per run.** A configured
   environment that cannot be read (missing application user, 401/403,
   transport failure) degrades the **whole** collect to partial — the
   previous snapshot stays in place and the reason names the failing
   environment. Merging the environments that did succeed would claim
   more freshness than the run earned; per-environment partial merges are
   rejected until the merge layer can represent them honestly.

## Consequences

- A new consent plane with its own credential variables
  (`AGENTSPM_POWERPLATFORM_*`) — never shared with the Graph
  posture-reader registration (ADR-0005 consequence, unchanged).
- The collector ships **experimental**, exactly like `entra-agent-id`:
  synthetic-fixture tests only, no control scores discovered nodes, no
  posture claim built on its output until the SPIKE-0002 live checklist
  passes. README and the threat model state this out loud.
- The minimal-consent mode cannot *discover environments* — an
  environment nobody configured stays invisible. That boundary is the
  price of refusing the un-scopeable admin credential by default, and the
  report's per-plane coverage statement must carry it.
- The pre-Agent-ID visibility gap of `entra-agent-id` and this collector
  are complementary: Entra Agent ID sees agents that emit agent
  identities, this plane sees Copilot Studio agents in readable
  environments. Overlap between the two is expected and safe — URN
  namespaces (`aid-` vs `pp-`) keep the nodes separate, and the ADR-0005
  "never auto-merge" rule continues to hold structurally.
