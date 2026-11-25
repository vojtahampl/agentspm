# SPIKE-0002: Power Platform read surface — verification checklist

- Status: ready to execute (documentation gate passed)
- Date: 2026-11-25
- Parent decisions: ADR-0005 (discovery boundary, candidate 2),
  ADR-0007 (route, consent modes, agent scope)

## Why now

ADR-0005 priced Power Platform / Copilot Studio enumeration as "a separate
consent plane from Graph: new dedicated credential, new minimization
review, new synthetic fixtures". The documentation gate for that plane is
now passed — verified against Microsoft Learn on **2026-11-25**:

- **Copilot Studio agents are Dataverse rows.** Each agent is a row in
  the environment's **`bot`** table (components in `botcomponent`); the
  first-party Copilot Studio Kit agent inventory is built from exactly
  these tables plus the admin environment list. Documented columns used
  by the kit include `botid`, `name`, `createdon`, `modifiedon`,
  `createdby`, `publishedby`, the published timestamp, `ismanaged`,
  `authenticationmode` and the `configuration` JSON.
- **Environment list:**
  `GET https://api.powerplatform.com/environmentmanagement/environments?api-version=2024-10-01`
  supports `$select`/`$filter`/`$top`/`$skip` and pages via
  `@odata.nextlink` (documented in that lowercase spelling). Response
  fields include `id`, `displayName`, `type` (SKU), `state`, `url` (the
  Dataverse instance URL, shape `https://<org>.crm<N>.dynamics.com`),
  `dataverseId`, `createdDateTime`. OAuth resource is
  `https://api.powerplatform.com`, scope `.default`.
- **Service principal support is documented for environment management**
  ("environment management, tenant settings, and Power Apps
  management"), with a hard constraint: a service principal cannot
  register itself — a human administrator registers it, either
  tenant-wide as an **admin management application**
  (`PUT https://api.bap.microsoft.com/providers/Microsoft.BusinessAppPlatform/adminApplications/{clientId}?api-version=2020-10-01`)
  or per environment (`pac admin create-service-principal
  --environment <id>`, which creates the application user in that one
  environment). The admin management registration is documented as
  equivalent to the Power Platform Administrator role and **cannot be
  scoped down** ("granular roles and permissions can't be assigned") —
  the ADR-0007 consent-mode split exists because of this sentence.
- **The purpose-built inventory API is delegated-only.**
  `POST {PowerPlatformAPI}/resourcequery/resources/query?api-version=2024-10-01`
  queries `PowerPlatformResources` (KQL-translated clauses) and covers
  resource type `microsoft.copilotstudio/agents` (also
  `microsoft.powerautomate/agentflows`). Documented: "The API doesn't
  support app-only authentication through a service principal or managed
  identity. Requests that use these identities return HTTP 403
  Forbidden." This is the preferred successor route and the reason it is
  not the implemented route (ADR-0007 §1).
- The Power Platform admin center inventory pages (Manage → Inventory;
  Manage → Copilot Studio) are the first-party count oracle for the
  completeness checks below, and the compensating control named in
  ADR-0005 for organizations that need discovery before this collector
  leaves experimental status.

Documentation references (retrieved 2026-11-25):

- https://learn.microsoft.com/en-us/power-platform/admin/powerplatform-api-create-service-principal
- https://learn.microsoft.com/en-us/rest/api/power-platform/environmentmanagement/environments/list-environments-for-user
- https://learn.microsoft.com/en-us/power-platform/admin/inventory-api
- https://learn.microsoft.com/en-us/microsoft-copilot-studio/guidance/kit-agent-inventory-data-source
- https://learn.microsoft.com/en-us/power-platform/developer/cli/reference/admin

## Known risks the checklist must resolve

1. **The minimal read role is undocumented.** `pac admin
   create-service-principal` assigns a default role; the smallest
   security role that still reads `bot` rows (table-level Read, 
   organization scope) has to be constructed and observed, not assumed.
   If nothing below System Administrator works, that is a deliberate
   trade-off decision, not a silent widening.
2. **Environment listing app-only without the admin registration.** The
   documented operation is "list environments **for user**". Whether a
   service principal that is only an application user in N environments
   gets exactly those N back (and nothing tenant-wide) is unverified —
   the explicit-environments mode does not call this endpoint at all,
   but the boundary should be observed once and recorded.
3. **Column availability and enum semantics.** `publishedon` and
   `authenticationmode` values (integer enum) must be read from a live
   `bot` row; the collector persists raw values and the report layer
   needs the observed value→label mapping before it may display them.
4. **Formatted-value annotations.** Dataverse adds display names only
   under `Prefer: odata.include-annotations`; the collector never sends
   it. Confirm on the wire that responses without the header carry GUIDs
   only — the minimization claim rests on it.
5. **Agent coverage of the `bot` table.** Classic chatbots, Copilot
   Studio agents and M365-surfaced declarative agents may not all
   materialize as `bot` rows in the maker's environment. The per-plane
   claim must be scoped to what the table is observed to contain.

## Checklist

Execute in a test tenant. Record results inline; every item needs an
observed result, not an assumption. No live-tenant identifiers leave the
tenant (SPM-INV-10) — fixtures are rewritten synthetic shapes.

### A. Consent and provisioning (the minimal-consent mode)

- [ ] A-1 Dedicated app registration (no Graph permissions at all);
      certificate credential via the existing client-credentials flow.
- [ ] A-2 `pac admin create-service-principal --environment <id>` against
      the test environment; record the default role it assigns. Replace
      it with a custom security role carrying table-level **Read** on
      `bot` (organization scope) and nothing else; record whether the
      `bots` listing still returns 200.
- [ ] A-3 Confirm no write surface: the application user holds no create/
      write/delete privilege on any table (SPM-INV-01 at the credential
      level — achievable in THIS mode, unlike enumeration mode).

### B. Dataverse reads (per environment)

- [ ] B-1 `GET {url}/api/data/v9.2/bots?$select=botid,name,createdon,modifiedon,publishedon,ismanaged,authenticationmode,_createdby_value`
      returns 200 app-only with the A-2 minimal role; response carries
      exactly the selected fields (plus OData boilerplate), no
      formatted-value annotations (risk 4).
- [ ] B-2 Column check: `publishedon` exists and is null for a
      never-published agent; record observed `authenticationmode` values
      against their admin-center labels (risk 3).
- [ ] B-3 Pagination: verify `@odata.nextLink` appears past the server
      page size and follows to exhaustion; confirm the collector's
      no-`$top` stance is correct (Dataverse `$top` caps the total
      result set — passing it would truncate, not page).
- [ ] B-4 Throttling: Dataverse 429 honors the shared client's
      Retry-After path (the service protection limits document the
      header).
- [ ] B-5 Count parity: `bots` row count equals the Copilot Studio agent
      count shown for that environment in the admin center at the same
      time (risk 5 — record any class of agent visible in one but not
      the other).

### C. Environment listing (enumeration mode only)

- [ ] C-1 Without admin registration: call the environment list as the
      A-1 service principal; record what comes back (expected: only
      environments where it is an application user — risk 2).
- [ ] C-2 With admin management registration (test tenant only): the
      list returns all environments; `$select` projection honored;
      `@odata.nextlink` spelling confirmed on the wire.
- [ ] C-3 Record the consent/registration wording an admin sees for the
      BAP `adminApplications` PUT, for the deployment docs.

### D. Attribution (the governance payload)

- [ ] D-1 Does `_createdby_value` for an end-user-created agent point at
      the creating user's `systemuser` row (not a platform principal)?
      Decide the expansion question deliberately: resolving GUID → UPN
      needs `systemuser` Read — price it against GAP-GDPR-02 or ship
      without resolution (GUID stays pseudonymous; owner stays absent =
      unknown).
- [ ] D-2 For an agent imported via solution (`ismanaged: true`), record
      who `createdby` points at — the importing admin, not the maker, is
      the expected distortion; the report wording must not call this
      field "owner".

### E. Pipeline consequences

- [ ] E-1 Persisted-keys review against observed live shapes; rewrite
      fixtures if the wire shape differs from the synthetic assumption.
- [ ] E-2 Tri-state wiring: an unreadable configured environment degrades
      the run to partial (ADR-0007 §6) — observe that the report shows
      staleness, not a silently smaller inventory.
- [ ] E-3 The "discovered and not declared" control (SPIKE-0001 E-5) must
      score nodes from BOTH discovery planes identically — one control,
      two planes, per-plane coverage lines in the report header.

### F. Standing re-check (route switch)

- [ ] F-1 Re-read the inventory API authentication section: if app-only
      is supported, open the route-switch work item (ADR-0007 §1) — the
      resourcequery route replaces B entirely and C becomes obsolete.

## Go / no-go

**Go** for leaving experimental status when A, B-1..B-3 and D-1 pass with
the minimal role (A-2) — even if D-1's answer is "no resolution in v1".
**No-go / park** if B-1 cannot return 200 under any role below System
Administrator: then the plane's consent cost is re-priced in a follow-up
ADR and the admin-center inventory remains the named compensating
control.
