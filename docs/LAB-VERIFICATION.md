# Lab verification runbook — entra-agent-id and power-platform collectors

- Status: first live run executed 2026-11-29. **Correction from that run:** the
  Copilot Studio agents created below came up on the **Microsoft Copilot
  harness**, not the standard harness (verified via the Power Platform admin
  centre's Harness column). On that harness the Entra Agent ID is provisioned at
  first publish, exactly as Microsoft documents — so the "standard harness /
  provisioned at creation" expectations for agent A in the matrix below were the
  wrong assumption going in. To exercise the standard harness, create the agent
  via the rule-based "Standard" tile (switch experiences), not the default one.
- Executes: SPIKE-0001 (Entra Agent ID read surface) and SPIKE-0002
  (Power Platform read surface)
- Date prepared: 2026-11-29

This is the operator runbook for the live spike run: provision minimal
credentials, create four known test agents, run the real pipeline with an
explicit `--config`, and fill in the *measured* column of the matrix below.
The run decides the go / no-go of both spikes and therefore whether the two
discovery collectors may leave experimental status.

## Ground rules

1. **Test tenant only.** No production tenant, no production data.
2. **Nothing tenant-identifying leaves the tenant** (SPM-INV-10): every
   artifact that is shared outside the lab must pass
   `scripts/check_redaction.py` first (step 7).
3. **Read-only throughout**: the credentials below carry read permissions
   only; nothing in this runbook creates, changes or deletes anything in
   the tenant except the four deliberately created test agents.
4. **Explicit `--config` on every command.** agentspm reads no implicit
   `./agentspm.yaml` (audit 2A1); every command below names the lab config.
5. **Record observations, not assumptions** — a cell in the measured
   column is either an observed value or stays empty.

## Step 1 — App registrations (minimal consent)

Two **separate** dedicated app registrations — the consent planes must not
share a credential (ADR-0007 consequences).

### 1a. `agentspm-lab-agentid-reader` (entra-agent-id collector)

Per the collector contract (`src/agentspm/collectors/entra_agent_id.py`,
SPIKE-0001 A-1):

1. New app registration in the lab tenant; no redirect URIs.
2. API permissions: **Microsoft Graph → Application permissions →
   `AgentIdentity.Read.All`** — and **nothing else**. No
   `Directory.Read.All`, no `Application.Read.All` (SPM-INV-12).
3. Grant admin consent. **Record the exact consent screen wording**
   (SPIKE-0001 A-1) — redact tenant names before sharing.
4. Credential: a certificate (client-credentials flow, RFC 7523 assertion)
   is the SEC-D3 preference; a client secret works as fallback and the
   collector logs a warning on every run.
5. Verify in the token (SPIKE-0001 A-2/A-3): `roles` contains
   `AgentIdentity.Read.All` and no broader directory scope; no write scope
   anywhere.

### 1b. `agentspm-lab-powerplatform-reader` (power-platform collector)

Per the collector contract (`src/agentspm/collectors/power_platform.py`,
ADR-0007 §3, SPIKE-0002 A-1/A-2):

1. New app registration; **no Graph API permissions at all**.
2. Certificate credential (same preference as above).
3. Provision a per-environment application user in the ONE lab
   environment:
   `pac admin create-service-principal --environment <environment-id>`.
   **Record the default security role it assigns** (SPIKE-0002 A-2).
4. Replace the default role with a custom security role carrying
   **table-level Read on `bot` (organization scope) and nothing else**;
   record whether the `bots` read still returns 200 (SPIKE-0002 A-2).
5. Confirm the application user holds no create/write/delete privilege on
   any table (SPIKE-0002 A-3).
6. Do **NOT** register the client as a Power Platform admin management
   application — the lab uses the explicit-environments mode (minimal
   consent). Tenant-wide enumeration (SPIKE-0002 C-2) is a separate,
   optional observation and requires an un-scopeable admin credential;
   if you run it, do it last and deregister afterwards.

## Step 2 — Create the four test agents

| Agent | Where created | How |
|---|---|---|
| **A** | Copilot Studio, **standard harness** | Create a minimal agent in the lab environment; do **not** publish it. |
| **B** | Copilot Studio, **"Microsoft Copilot" harness** | Create an agent on that harness and save it as a **draft only** — never publish. |
| **C** | **Agent Builder** in M365 Copilot | Create a declarative agent as an ordinary licensed end user. |
| **D** | **Own script with an app registration** | Create a plain app registration (no Agent ID involved) and a small script that calls a model API with its client credentials. Do **not** tag it `agentspm:agent`. |

Record for each agent: creation time (UTC), the environment it lives in,
and — where the portal shows one — the identity object id
(Copilot Studio: **Settings → Advanced → Metadata → Entra Agent ID**).
Keep these ids in a lab-only mapping file; they never leave the tenant
unredacted.

## Step 3 — Lab configuration

Work in a dedicated directory, e.g. `~/agentspm-lab/`, with a `0700`
evidence store. Environment (values are placeholders — `<...>` means the
lab value):

```sh
export AGENTSPM_TENANT_ID=<lab-tenant-guid>
export AGENTSPM_ORG=contoso-lab            # URN org segment: a neutral label, never the real org name
export AGENTSPM_AGENTID_CLIENT_ID=<client-guid-1a>
export AGENTSPM_AGENTID_CLIENT_CERT_PATH=<path-to-pem-1a>
export AGENTSPM_POWERPLATFORM_CLIENT_ID=<client-guid-1b>
export AGENTSPM_POWERPLATFORM_CLIENT_CERT_PATH=<path-to-pem-1b>
export AGENTSPM_POWERPLATFORM_ENV_ID=<environment-id>
export AGENTSPM_POWERPLATFORM_ENV_URL=https://<org>.crm<N>.dynamics.com
export AGENTSPM_EVIDENCE_STORE=$HOME/agentspm-lab/evidence   # mkdir -m 700
export AGENTSPM_DB=$AGENTSPM_EVIDENCE_STORE/graph.sqlite
export AGENTSPM_OPA_PATH=$HOME/.local/bin/opa                # pinned binary, see README quickstart
export AGENTSPM_OPA_SHA256=$(sha256sum "$AGENTSPM_OPA_PATH" | cut -d' ' -f1)
export AGENTSPM_PSEUDO_KEY_PATH=$AGENTSPM_EVIDENCE_STORE/.agentspm-pseudo.key
```

If you use client secrets instead of certificates, export
`AGENTSPM_AGENTID_CLIENT_SECRET` / `AGENTSPM_POWERPLATFORM_CLIENT_SECRET`
(custom `client_secret_env` names must keep the `AGENTSPM_` prefix —
audit 2A1).

`~/agentspm-lab/lab.yaml` — only the two discovery collectors enabled:

```yaml
collectors:
  entra-agent-id:
    enabled: true
    tenant_id: ${AGENTSPM_TENANT_ID}
    client_id: ${AGENTSPM_AGENTID_CLIENT_ID}
    client_certificate_path: ${AGENTSPM_AGENTID_CLIENT_CERT_PATH}
    org: ${AGENTSPM_ORG}
  power-platform:
    enabled: true
    tenant_id: ${AGENTSPM_TENANT_ID}
    client_id: ${AGENTSPM_POWERPLATFORM_CLIENT_ID}
    client_certificate_path: ${AGENTSPM_POWERPLATFORM_CLIENT_CERT_PATH}
    org: ${AGENTSPM_ORG}
    environments:
      - environment_id: ${AGENTSPM_POWERPLATFORM_ENV_ID}
        url: ${AGENTSPM_POWERPLATFORM_ENV_URL}
evidence_store: ${AGENTSPM_EVIDENCE_STORE}
database: ${AGENTSPM_DB}
opa:
  sha256: ${AGENTSPM_OPA_SHA256}
```

## Step 4 — Run the pipeline

From the repo checkout (`uv sync` done, OPA pinned per the README
quickstart). Every command names the config explicitly:

```sh
LAB=$HOME/agentspm-lab
mkdir -p "$LAB/out"

uv run agentspm doctor   --config "$LAB/lab.yaml"
uv run agentspm scan     --config "$LAB/lab.yaml"
uv run agentspm evaluate --config "$LAB/lab.yaml"
uv run agentspm report   --config "$LAB/lab.yaml" --format md   --out "$LAB/out/report.md"
uv run agentspm report   --config "$LAB/lab.yaml" --format json --out "$LAB/out/report.json"
```

Notes:

- `scan` also writes `graph.freshness.json` next to the database (0600,
  inside the evidence store with the layout above).
- Expected on the very first scan: the entra-agent-id collector may warn
  `zero agentIdentity objects returned` until agent A's identity is
  provisioned; re-scan and record the delay (SPIKE-0001 C-1).
- The report is the **redacted** profile by default (pseudonymized person
  identifiers). It still contains object-id GUIDs inside URNs and the
  environment id — step 7 handles those.

## Step 5 — Build the matrix

```sh
python3 scripts/lab_matrix.py "$LAB/out/report.json" \
  --out-md "$LAB/out/matrix.md" --out-csv "$LAB/out/matrix.csv"
```

The matrix shows one row per finding subject with its discovery plane
(`aid-` = entra-agent-id, `pp-` = power-platform) and per-control results,
plus a collectors table.

## Step 6 — Fill in "measured"

Using the matrix, the portals (Entra admin center → Agents → Agent
identities; Power Platform admin center inventory — the first-party count
oracles of both spikes) and the raw report, fill the **measured** rows of
the matrix in the next section and note every deviation from *expected*.
Also fill the SPIKE checklist results (last section).

## Step 7 — Redact, verify, return

1. Map every real GUID to either a documented synthetic constant
   (tenant id → `11111111-1111-4111-8111-111111111111`, client ids →
   `22222222-2222-4222-8222-222222222222`) or an agent label
   (`agent-a` … `agent-d`, environment → `lab-env`). Keep the mapping in
   the lab only.
2. Replace every tenant domain — the `*.onmicrosoft.com` default domain,
   any custom domain, the Dataverse host — with `example.com`.
3. Verify (the gate fails on anything missed):

```sh
python3 scripts/check_redaction.py \
  "$LAB/out/report.md" "$LAB/out/report.json" \
  "$LAB/out/matrix.md" "$LAB/out/matrix.csv" \
  --tenant-domain <your-custom-tenant-domain>
```

**Return (for F4 / README update):** the redacted `report.md` +
`report.json`, `matrix.md` + `matrix.csv` with the measured column filled,
the completed matrix and SPIKE checklists from this document, the recorded
consent screen wording (redacted), observed collector warnings, and the
creation→visibility delay per agent.

## Expected vs. measured

Column legend: **AID** = returned by
`GET /v1.0/servicePrincipals/microsoft.graph.agentIdentity`; **classic
SP** = a traditional app registration / plain service principal exists for
the agent; **bot row** = row in the lab environment's Dataverse `bot`
table; **owner** = an accountable human is visible (platform portal /
agentspm output); **connector data access** = what data the agent reaches
through connectors is visible; **agentspm** = expected node(s), trust
class and findings.

Sources: [S1] Microsoft Learn, *App registration, agent identities, and
authentication* (`learn.microsoft.com/microsoft-copilot-studio/govern-agents-identities-overview`,
retrieved 2026-11-29) · [S2] `docs/spikes/SPIKE-0001-entra-agent-id-read-surface.md`
· [S3] `docs/spikes/SPIKE-0002-power-platform-read-surface.md`
· [S4] `docs/adr/ADR-0005-end-user-saas-agent-discovery-boundary.md`
· [S5] `docs/adr/ADR-0006-discovered-membership.md`
· [S6] `docs/adr/ADR-0007-power-platform-discovery-collector.md`
· [S7] collector docstrings (`src/agentspm/collectors/entra_agent_id.py`,
`src/agentspm/collectors/power_platform.py`)
· [S8] README, *Discovery coverage today*.

| Agent | Where created | Entra: `agentIdentity`? | Entra: classic SP? | Power Platform: `bot` row? | Owner visible? | Connector data access visible? | agentspm: asset / trust_class / findings |
|---|---|---|---|---|---|---|---|
| **A** expected | Copilot Studio, standard harness, unpublished | **yes** — provisioned at creation [S1] | no separate classic app registration (post-May-2026 agents get Agent IDs) [S1] | **yes** — Copilot Studio agents are `bot` rows; `publishedon` null while unpublished [S3] | portal: maker added as *sponsor* on the Agent ID [S1] · agentspm: **no** — `/owners`,`/sponsors` not requested (D-1 open) [S7][S2]; PP creator stays a pseudonymous GUID [S6] | **no** — connector scopes attach only at publish [S1]; agentspm reads no API permissions either way [S7] | `aid-<objectId>` AND `pp-<envId>-<botId>` nodes; `trust_class: declared` (merge precedence only), membership `discovered` in `x-discovery`; no control derives pass/fail from a discovered node alone — findings `unknown` at most [S5][S6]; the two nodes never merge (URN namespaces) [S5] |
| **A** measured | | | | | | | |
| **B** expected | Copilot Studio, "Microsoft Copilot" harness, draft only | **no** — not provisioned on draft save; first publication only [S1] | no [S1] | **yes** expected — the draft exists in the environment; `publishedon` null (observation point B-2) [S3] | as A | **no** (as A) [S1][S7] | only the `pp-…` node expected, **no** `aid-` node — the key asymmetry to confirm [S1][S5] |
| **B** measured | | | | | | | |
| **C** expected | Agent Builder in M365 Copilot | **no** — Agent Builder agents currently don't use app registration IDs or Agent IDs [S1] | no [S1] | **unknown** — M365-surfaced declarative agents may not materialize as `bot` rows (SPIKE-0002 risk 5); observe [S3] | not expected anywhere agentspm reads | no | expected **invisible to both collectors** — the documented blind spot [S8][S4]; if a `pp-` node appears, record it as a coverage gain |
| **C** measured | | | | | | | |
| **D** expected | own script with app registration | **no** — a plain app registration is not an `agentIdentity`; the OData cast returns agent identities only [S2][S7] | **yes** — by construction (app registration + service principal) | **no** — not a Copilot Studio agent [S6] | portal: app registration owner · agentspm: no (untagged) | no (direct API calls; only a governed enforcement point could attest them [S4]) | **invisible to both discovery collectors**; visible to the `entra` inventory collector only if deliberately tagged `agentspm:agent` [S4]; if routed through a governed gateway it appears as event-derived shadow-agent *evidence*, not a node [S4] |
| **D** measured | | | | | | | |

## SPIKE open items — checklist for this run

All items of both spikes are **open** as of 2026-11-29 (no live run has
happened). This table maps them to the runbook steps; record each result
inline in the spike documents.

| Item | What to observe | Covered by |
|---|---|---|
| SPIKE-0001 A-1 | dedicated registration, `AgentIdentity.Read.All` only, consent wording | step 1a |
| SPIKE-0001 A-2 | token `roles` carries the scope, nothing broader | step 1a·5 |
| SPIKE-0001 A-3 | no write scope anywhere | step 1a·5 |
| SPIKE-0001 B-1 | the cast list returns 200 app-only | step 4 (scan) |
| SPIKE-0001 B-2 | `$select` projection honored (whitelist fields only) | step 4 + raw log |
| SPIKE-0001 B-3 | pagination >100 objects to exhaustion; count = admin blade | optional (needs >100 agents; may stay open) |
| SPIKE-0001 B-4 | 429 Retry-After path | optional (hard to force; may stay open) |
| SPIKE-0001 B-5 | delta query supported on the cast? (expected: no) | optional, one probe call |
| SPIKE-0001 C-1 | agent A surfaces as `agentIdentity`; delay; `createdByAppId`/blueprint values | steps 2+4, matrix row A |
| SPIKE-0001 C-2 | same for an M365 Copilot declarative agent | matrix row C |
| SPIKE-0001 C-3 | same for AI Foundry | only if the tenant has Foundry; else open |
| SPIKE-0001 C-4 | count of pre-Agent-ID agents invisible to the cast | portals comparison, step 6 |
| SPIKE-0001 C-5 | `createdByAppId` → plane mapping table | step 6 |
| **SPIKE-0001 D-1** | **does app-only `AgentIdentity.Read.All` suffice for `/owners` and `/sponsors`?** Record the minimal working scope set; if a directory-wide scope is required, STOP and decide deliberately (ship without owner expansion vs. accept the scope) — go/no-go explicitly depends on D-1 having a *decided* answer | one manual Graph probe after step 4 (the collector itself never requests these) |
| SPIKE-0001 D-2 | do owners/sponsors resolve to the creating end user? | same probe |
| SPIKE-0001 D-3 | blueprint id resolvable to a display name under the same scope? | same probe |
| SPIKE-0001 E-1..E-5 | persisted-keys review, fixtures from observed shapes, tri-state wiring, membership class, discovered-not-declared control | after the run (code work gated on results) |
| SPIKE-0002 A-1 | registration without Graph permissions, certificate flow | step 1b |
| SPIKE-0002 A-2 | default role of `pac admin create-service-principal`; minimal read-only role on `bot` still returns 200 | step 1b·3–4 |
| SPIKE-0002 A-3 | no write surface on the application user | step 1b·5 |
| SPIKE-0002 B-1 | `bots` `$select` read returns 200 app-only, selected fields only, no annotations | step 4 (scan) |
| SPIKE-0002 B-2 | `publishedon` null for never-published; `authenticationmode` value→label map | matrix rows A/B + admin center |
| SPIKE-0002 B-3 | `@odata.nextLink` pagination past server page size; no-`$top` stance correct | step 4 (needs enough rows; else probe) |
| SPIKE-0002 B-4 | Dataverse 429 Retry-After | optional; may stay open |
| SPIKE-0002 B-5 | `bots` count = admin center Copilot Studio count; classes visible in one but not the other | step 6 |
| SPIKE-0002 C-1 | environment list app-only WITHOUT admin registration: what comes back? | one probe with the 1b credential |
| SPIKE-0002 C-2 | enumeration mode with admin registration (optional, deregister after) | optional |
| SPIKE-0002 C-3 | admin consent/registration wording for the BAP PUT | only if C-2 is run |
| **SPIKE-0002 D-1** | **does `_createdby_value` point at the creating user's `systemuser` row?** Decide the expansion question deliberately: GUID→UPN resolution needs `systemuser` Read — price it against GAP-GDPR-02 or ship without resolution | step 6, compare GUID against the known maker in the admin portal (inside the lab only) |
| SPIKE-0002 D-2 | for a solution-imported agent (`ismanaged: true`), who does `createdby` point at? | optional (needs an imported agent) |
| SPIKE-0002 E-1..E-3 | fixtures from observed shapes; partial-run semantics; one control across both planes | after the run |
| SPIKE-0002 F-1 | re-read the inventory API auth section (route switch if app-only appears) | step 6, one documentation check |

**Go / no-go reminders** — SPIKE-0001: go when A, B and C-1 pass and D-1
has a *decided* answer. SPIKE-0002: go when A, B-1..B-3 and D-1 pass with
the minimal role. Anything else: the collectors stay experimental and the
spike documents record why.
