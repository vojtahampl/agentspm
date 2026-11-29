# Privacy documentation (GDPR) — agentspm v0.1

> **Not legal advice.** This document is working material for the deploying
> organization's own data-protection assessment (GAP-GDPR-01). It describes
> what personal data the tool touches, why that processing is defensible, and
> which decisions remain with the deploying organization and its DPO/legal
> counsel. Framework mappings elsewhere in this repository carry
> `status: verify` for the same reason — see `docs/CONTROLS.md`.

## 1. Roles and scope

agentspm is **self-hosted and single-tenant**. The organization (or
individual operator) that runs it is the **controller** of any personal data
it processes. The open-source project is **not a processor** — no data ever
flows to the project or to any third party by design. Where reports are
pushed into existing systems (Git, ticketing, SIEM), those systems stay under
the organization's existing controller/processor arrangements; agentspm only
adds content to channels the organization already governs.

## 2. Purpose of processing

Maintaining the **security posture of the operator's own environment**:
inventorying AI agents, their identities, credentials, data access and
enforcement-point routing; evaluating that inventory against a documented
policy pack; and keeping evidence of the result. The tool monitors **agents
and applications, not the behavior of people**. Human identifiers appear only
where accountability requires them (who owns an agent). The gitrepo
collector reads manifest paths and content only — it never requests commit
or author metadata, so it does not record who committed a manifest.

## 3. Categories of data

| Data | Source | Why it is needed |
|------|--------|------------------|
| Owner UPN + object id (work identifiers) | Entra ID collector (owner expansion of app registrations / service principals) | INV-001: a production agent must have a named, accountable owner |
| Manifest paths and declared manifest content (identifiers only as declared in the manifest itself) | gitrepo collector (tree + raw-content reads — no commit or author metadata) | provenance of declared configuration |
| Pseudonymous identity ids in gateway events | gateway collector (chain-verified events) | linking observed runtime activity to inventoried identities |
| Credential **metadata** (type, key id, validity window — never values) | Entra ID collector | ID-004 rotation check |
| Pseudonymous creator reference (`systemuser` GUID, never a name — formatted-value annotations are not requested) | power-platform collector (experimental discovery, ADR-0007) | attribution of a discovered, undeclared agent to an accountable person once SPIKE-0002 D-1 decides the resolution cost |

The gitrepo collector reads only the Git hosts' tree and raw-content APIs —
manifest paths and the manifests' declared content. It collects **no
committer or author identity**: commit metadata is never requested. The
redaction layer's handling of committer/author keys (`committer-…` aliases,
`src/agentspm/report/redact.py`) is defense-in-depth for future sources,
not a data category collected today.

No special categories (art. 9) are collected by the tool itself. The
`classification: special` label on data assets is a human-declared tag about
*datastores agents touch*, not data the tool reads.

## 4. Legal basis — art. 6(1)(f) with recital 49

The defensible basis for this processing is **legitimate interest**
(art. 6(1)(f) GDPR). Recital 49 explicitly recognizes processing personal
data "to the extent strictly necessary and proportionate for the purposes of
ensuring network and information security" as a legitimate interest of the
controller. Document that reliance in a short **legitimate interests
assessment (LIA)** before the first live collector run.

### LIA guidance

Answer three questions and keep the answers with your art. 30 record:
purpose (is this really network/information security of your own
environment?), necessity (is each collected attribute needed for that
purpose, and is there no less intrusive alternative?), balancing (whose data,
in what context, with what safeguards and reasonable expectations?).

### Filled 3-line LIA template — operator-owned tenant pattern

For the common pattern where the operator administers their own tenant and
scans their own estate, the LIA can be as short as:

1. **Purpose:** security posture of the operator's own IdP tenant and agent
   estate — inventory, owner accountability, credential hygiene (network and
   information security, recital 49).
2. **Necessity:** owner accountability requires the owner's work identifiers
   (UPN, object id); collection is limited to a hard attribute whitelist, raw
   directory responses are never persisted, and no less intrusive attribute
   identifies an accountable owner.
3. **Balancing:** data subjects are members of the operator's own tenant,
   identified in a work context by work identifiers only; every export that
   leaves the evidence store is pseudonymized; the impact is minimal and
   within reasonable expectations of tenant members — the interest is not
   overridden by the data subjects' rights.

If the tenant is **not** administered by the operator (no authority to grant
tenant-wide admin consent), stop: a live collector run needs the tenant
owner's written authorization first. The admin-consent requirement is
self-enforcing — without it the collector cannot obtain a token.

## 5. Transparency — art. 14 note for tenants with other members

When the scanned tenant contains identities other than the operator's own
(members or guests, even unused accounts), those people are data subjects who
did not provide their data to you directly. Art. 14 applies: provide the
usual transparency information (purpose, legal basis, categories, retention,
rights) through the channel your organization already uses for workplace
processing notices (privacy notice, intranet, employment documentation). For
a personal tenant with dormant member accounts the practical step is the
same: record in the LIA that members exist and that hard minimization (see
below) is a condition of every live run.

## 6. Data minimization

- **Attribute whitelist.** The Entra collector persists only whitelisted
  attributes (`ATTR_WHITELIST` in `src/agentspm/collectors/entra.py`), which
  doubles as the Graph `$select` projection — unselected fields never leave
  the API, and tests assert "persisted ⊆ whitelist" including canary fields.
- **Owner data is UPN + object id only.** Never display names, photos,
  phone numbers, group memberships.
- **Raw responses are never persisted.** `raw_ref` is a resource-path
  pointer (e.g. a Graph URL path), never a payload.
- **Scope floor, not fallback.** `Application.Read.All` (plus
  `DelegatedPermissionGrant.Read.All` only when consent grants are in scope)
  is the ceiling; `Directory.Read.All` is prohibited (INV-12) because it
  opens users/groups/devices — personal data the purpose does not need. If
  owner expansion ever became unavailable under the minimal scope, the
  collector reports owner data as `unknown` rather than widening scope.
- **Pseudonymization in every redacted export.** The redacted profile is the
  only default; UPNs leave the evidence store only as deterministic aliases
  (`user-…`). The redaction layer also carries `committer-…` aliases as
  defense-in-depth for future sources, though no current collector emits
  committer identity. See `src/agentspm/report/redact.py`.
- **No identifiers in logs.** A structlog processor strips e-mail-shaped and
  secret-shaped values from log output (INV-03).

## 7. Retention — dual-tier

| Tier | Content | Built-in default | Regulated-entity profile |
|------|---------|------------------|--------------------------|
| raw | SQLite snapshot + full reports (evidence store only) | 90 days | 90 days (keep short — this tier holds real identifiers) |
| redacted | pseudonymized reports and exports | 90 days | deliberately set ≥ your audit cycle (e.g. 1095 days) — a decision the organization records, the tool never makes it for you |

The **active retention is printed in every report header**, so evidence and
its retention commitment travel together. Configure in
`deploy/agentspm.example.yaml` (`retention:`).

**Enforcement is a command, not a promise:** `agentspm purge` deletes graph
rows and full-profile reports older than the configured `retention.raw_days`
(or an explicit `--older-than`), supports `--dry-run`, and records every real
run as an enforcement marker in the database (`meta` key `purge:last`) — so
an audit can show *when* retention was enforced, not merely that a policy
existed. Schedule it (cron/systemd timer) at the cadence your retention
record declares. Out of scope, by design: redacted reports you copied
outside the evidence store, and the pseudonymization key/mapping (deleting
the mapping would break linkability of reports still within retention — see
section 8).

### Evidence vs. erasure

Pseudonymization is what keeps the storage-limitation and erasure story
workable: channels that are practically immutable (Git history, ticketing
systems, SIEM) only ever receive aliases, so honoring an erasure request is
an evidence-store operation — delete or expire the raw tier and the
alias-to-identity mapping, and the aliases in immutable channels no longer
refer to an identifiable person by any means reasonably likely to be used.
Document this reasoning in your own records; it is the designed behavior,
not an afterthought.

## 8. Pseudonymization key and mapping are personal data (RP-05)

The HMAC key and the alias→identity mapping
(`pseudonym-map.json`) **can re-identify every alias** and are therefore
themselves personal data under art. 4(5). They live exclusively in the
evidence store (file mode 0600, encrypted volume recommended), are never
exported, never committed, and are covered by the raw retention tier. Treat
a leak of the key+mapping as a personal-data incident (section 11).

The mapping file is **bounded** (data-minimization, art. 5(1)(c)): it keeps at
most 10 000 alias→value pairs (`AGENTSPM_PSEUDO_MAP_MAX_ENTRIES`; `0` disables
the cap). Above the cap, aliases not seen by the current scan are evicted
first and the eviction is logged; aliases are deterministic, so a pair
reappears whenever the value is observed again. The current scan's aliases are
never evicted — the map always covers the report just written.

## 9. Record of processing activities — art. 30 template

Copy into the organization's processing register and adapt:

| Field | Template value |
|-------|----------------|
| Controller | *your organization / operator* |
| Purpose | Security posture management of the organization's own AI-agent estate (network and information security) |
| Legal basis | Art. 6(1)(f) — legitimate interest per recital 49 (LIA on file, dated) |
| Categories of data subjects | Tenant members and guests who own agent-related app registrations |
| Categories of personal data | Work identifiers: UPN, directory object id; pseudonymous identity references in runtime events. (The gitrepo collector reads manifest paths and content only — no commit/author metadata — so no committer identity is processed.) |
| Recipients | None outside the organization. Internally: security team (evidence store); pseudonymized reports to Git/ticketing/SIEM channels the organization operates |
| Transfers to third countries | None by the tool itself; report channels follow the organization's existing arrangements |
| Retention | Raw tier: *90 days (default)*; redacted tier: *configured value*; both printed in report headers |
| Technical and organizational measures | Attribute whitelist + `$select` minimization; raw responses never persisted; deterministic pseudonymization of all exports; key + mapping confined to evidence store (0600, encrypted volume); read-only collector permissions enforced in the IdP; secrets only via environment; structlog identifier filter |

## 10. DPIA screening — art. 35

Run this screening checklist and file the result:

- [ ] Systematic and extensive **evaluation of personal aspects** of natural
      persons (profiling)? — *No: the tool evaluates agents and applications;
      people appear only as accountable owners.*
- [ ] Large-scale processing of **special categories**? — *No: no art. 9
      data is collected.*
- [ ] Systematic **monitoring of a publicly accessible area**? — *No.*
- [ ] Large scale? — *Typically no: owners of agent-related app
      registrations, not the directory population.*
- [ ] New technology creating high risk for data subjects? — *Posture
      scanning of machine assets with minimized human identifiers — low.*

**Conclusion for the typical deployment: a DPIA is usually not required** —
the scope is small, the environment is under the operator's own
administration, and the tool monitors agents/applications rather than
people's behavior. The screening itself should still be performed and kept
on file by every deploying organization; an organization whose deployment
deviates from these assumptions (e.g. very large estates, enriched owner
data) must make its own call.

## 11. Personal-data breach note — art. 33/34

A leak of an **evidence-store snapshot** (SQLite database, full reports,
pseudonymization key + mapping) is an incident involving personal data, not
just a security-tooling incident. It falls under the organization's standard
breach process, including the **72-hour** notification assessment window of
art. 33. `SECURITY.md` covers vulnerability disclosure for the project; it
does **not** replace the organization's breach procedure.

## 12. Data subject rights — practical notes

- **Access (art. 15):** a SQLite query over the evidence store by UPN/alias
  answers what is held about a person.
- **Erasure (art. 17):** see section 7 — expire/delete the raw tier and the
  alias mapping; exports outside the evidence store are pseudonymized by
  design.
- **Objection (art. 21):** weigh against the recital 49 security interest in
  the LIA; record the outcome.
