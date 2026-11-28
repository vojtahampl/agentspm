# Integration guide — bring your own tenant / IdP (FR-D5)

agentspm is tenant-agnostic by design: nothing in the code, config or
fixtures is tied to any specific organization. All tenant identity comes from
environment variables (`AGENTSPM_*`, see `.env.example`) referenced by
`deploy/agentspm.example.yaml`. This guide walks through integrating **your
own** Entra ID tenant, Git hosting and (optionally) an LLM-gateway posture
endpoint, and through adding a collector for a different IdP.

> Values shown below (`11111111-…`, `22222222-…`, `example.com`, `contoso`)
> are documented synthetic placeholders. Never commit real identifiers —
> the pre-commit identifier scan blocks them (`scripts/identifier_scan.py`).

## 1. Entra ID collector

### 1.1 Create a DEDICATED app registration

Create a **new** app registration used by nothing else (INV-12 / SEC-D3).
Never reuse an existing client (an SSO proxy, a dashboard, another tool):
reuse mixes privileges, makes the collector's sign-in telemetry useless as a
detection channel, and makes credential rotation a shared-fate event.

In the Microsoft Entra admin center: *Identity → Applications → App
registrations → New registration*, e.g. name `agentspm-collector`,
single-tenant, no redirect URI (this is a daemon, not a login app).

### 1.2 Grant EXACTLY these application permissions

| Permission (Microsoft Graph, application type) | When | Why |
|---|---|---|
| `Application.Read.All` | always | covers applications, service principals, their owners and app-role assignments — the whole inventory surface the collector needs |
| `DelegatedPermissionGrant.Read.All` | **only** if delegated consent grants are in scope (`include_grants: true`) | reads oauth2 permission grants; leave it out otherwise |

**`Directory.Read.All` is PROHIBITED.** It would unlock users, groups and
devices — directory-wide personal data the posture purpose does not need
(data minimization, `docs/PRIVACY.md` section 6). Owner expansion works under
`Application.Read.All` via `/applications/{id}/owners?$select=id,userPrincipalName`
(ASSUM-01); the collector never requests more, and `agentspm doctor` warns
when the CONFIGURATION opts into broader scope without a recorded reason
(`include_grants` without `include_grants_justification`). Doctor does not
inspect the live token's roles — verifying what the tenant actually granted
remains a check you do in the Entra portal (see the app registration steps
above).

**No write scope, ever.** Read-only is enforced by the app permissions in
the tenant, not merely by collector code (INV-01): even a compromised or
buggy collector cannot mutate the directory.

### 1.3 Admin consent

Grant tenant-wide admin consent for the permissions above and **record who
granted it and when** — the consent record is part of your evidence trail and
of the GDPR position (K1 pattern: an operator who can grant consent
administers the tenant; an operator who cannot must stop and obtain the
tenant owner's written authorization — see `docs/PRIVACY.md` section 4).

### 1.4 Credential: certificate over secret, expiry ≤ 180 days

Prefer a **certificate credential** (OIDC client-credentials with an RFC 7523
client assertion, `x5t#S256`): no shared secret at rest in the IdP, and the
private key stays on your scan host. Set the credential **expiry to 180 days
or less** and track it:

```yaml
# deploy config — doctor fails on expired, warns < 30 days:
credentials:
  - name: entra-client-certificate
    not_after: "2027-01-31T00:00:00Z"
```

A client secret is supported only as a fallback (`AGENTSPM_CLIENT_SECRET`);
the collector logs a WARN when it is used.

### 1.5 Environment

```sh
cp .env.example .env            # .env is gitignored — never commit it
# then fill in:
AGENTSPM_TENANT_ID=11111111-1111-4111-8111-111111111111
AGENTSPM_CLIENT_ID=22222222-2222-4222-8222-222222222222
AGENTSPM_CLIENT_CERT_PATH=/path/to/collector-client-cert.pem
AGENTSPM_ORG=contoso            # URN org segment for generated asset ids
AGENTSPM_EVIDENCE_STORE=/srv/agentspm/evidence   # encrypted volume
```

Enable the collector in your copy of `deploy/agentspm.example.yaml`
(`collectors.entra.enabled: true`). Sovereign clouds: override
`graph_base_url` / `authority` there.

### 1.6 Verify with doctor, then run manually

```sh
# --config is required: agentspm no longer auto-discovers ./agentspm.yaml
# (audit 2A1). Point it at your copy, or export AGENTSPM_CONFIG once.
uv run agentspm doctor --config deploy/agentspm.example.yaml   # OPA pin, age recipients, credential expiry, scopes
uv run agentspm scan --collector entra --config deploy/agentspm.example.yaml
```

**Live runs are manual and stay off CI (SEC-D4):** no federated credential
from any CI system into your tenant, no scheduled pipeline against a
production tenant. Run scans from an operator session (or a bastion host you
control); **output goes only to the evidence store** — never into CI logs,
artifacts or the repository. Entra sign-in logs for the collector's service
principal are your detection channel: review them for unexpected activity.

## 2. gitrepo collector

- Token: GitHub fine-grained token / GitHub App installation token with
  `contents: read` only, or a GitLab token with the `read_api` scope.
  Expiry ≤ 90 days. Provide it via the env variable named in `token_env`.
- The collector lists `.mcp.json`, `SKILL.md` and `agents/*.yaml` through the
  tree + raw-content APIs — it never clones, never writes.
- Limits (1 MiB/file, 200 matched files/repo) and `yaml.safe_load` are
  non-negotiable parsing guards; unparseable files are dropped and logged.
- Everything collected here is `trust_class: declared` — it documents what a
  repository *claims*, and never overrides gateway-attested attributes
  (INV-08).

## 3. gateway collector

Point it at an enforcement point implementing the posture read contract
(`contracts/gateway/v0.2/openapi.yaml`):

- OIDC client credentials with the `posture-reader` scope — a dedicated
  machine client on the gateway side, never a user/admin credential.
- Events are accepted **only** with a verified hash chain (`record_hash` /
  `prev_hash` non-null); a batch that fails verification is rejected whole.
- `downgrade_to_declared: true` keeps gateway data at `trust_class: declared`
  until you have verified the gateway's audit-chain integrity end to end
  (SEC-D2) — flip it off deliberately, not by default.
- **Agent identity is declared by the caller, never derived from a client id or
  a request label** — a gateway client maps to `Identity` (`type: api-key`) plus
  `Consumer`, not to `Agent`. A gateway that cannot identify agents stays
  conformant: it sends `agent_id: null` and posture reports `unknown` instead of
  inventing inventory. See **ADR-0004** for the full rule, including when an
  agent URN may be `attested` rather than `declared`.

### 3.1 Verify against the LIVE gateway, not only against the mock

Mock conformance is not interoperability (ASSUM-05). Run the probe:

```
GW_BASE=https://gateway.example.com \
GW_TOKEN=<posture-reader bearer> \
GW_PUBKEY=/path/to/gateway-posture-signing.pub \
python scripts/probe_live_gateway.py
```

It runs the production collector, prints documents by kind, **dropped count**,
event count and the verified approved-agents payload, and exits non-zero when a
feed is unusable. Dropped documents are the number that matters: the OpenAPI
contract pins only the invariant spine, while the per-kind field set lives in
`schema/v0.1/agentspm.schema.json` with `additionalProperties: false`. A gateway
can therefore satisfy the contract and still have its whole inventory discarded.
That is not hypothetical — on 2026-10-27 the first live run against a newly
implemented feed dropped **23 of 25** documents (a `Model` carrying `edges` and
`hosting: "self-hosted"`, a `Consumer` carrying `edges`, missing required
`region`). Neither repository's unit tests could see it.

### 3.2 Static bearer token: a deviation, not an option to prefer

`token_env` configures a static bearer for the posture feeds. It exists because
the attested path needs an app registration on the gateway side, and without it a
feed cannot be exercised against a real instance at all. It is used only when
`token_url` is absent, and the collector logs `gateway_static_token_in_use` on
every run so the lower authentication class stays visible in the output.

## 4. Adding a collector for another IdP

`src/agentspm/collectors/base.py` defines a structural `Collector` protocol;
Entra is the first implementation, not a special case. A new IdP (or any
read-only source) plugs into the runner without changing the core
pipeline — as a source-level extension, not a runtime plugin (see the
caveat below the example):

```python
"""Example skeleton: a collector for another IdP."""
from collections.abc import Mapping
from typing import Any

from agentspm.collectors.base import (
    CollectResult,
    HttpSettings,
    SharedHttpClient,
    register_collector,
)
from agentspm.models import AssetDocument


class ExampleIdpCollector:
    name = "example-idp"

    def __init__(self, config: Mapping[str, Any], env: Mapping[str, str]) -> None:
        settings = HttpSettings.from_env(env)           # timeouts, retries, proxy, CA
        base_url = str(config["base_url"])              # e.g. https://idp.example.com
        self._client = SharedHttpClient(settings, base_url=base_url)

    def collect(self, state: Mapping[str, Any] | None = None) -> CollectResult:
        documents: list[AssetDocument] = []
        # 1. read identities/apps via the IdP's READ-ONLY API (GET only — INV-01)
        # 2. map them to schema/v0.1 documents with provenance:
        #    source={"collector": self.name, "trust_class": "declared",
        #            "raw_ref": "<resource path, never a payload>"}
        # 3. persist ONLY a documented attribute whitelist (PRIVACY.md s.6)
        # 4. on source-side failure return CollectResult(complete=False, ...)
        return CollectResult(collector=self.name, documents=tuple(documents))


@register_collector("example-idp")
def build(config: Mapping[str, Any], env: Mapping[str, str]) -> ExampleIdpCollector:
    return ExampleIdpCollector(config, env)
```

Then enable the collector in the deployment config under `collectors:`
(`enabled: true` plus its settings). One load-bearing caveat the skeleton
does **not** remove: the registry is populated at **import time**, and there
is no entry-point or plugin-discovery mechanism — the built-in collectors
are registered only because `src/agentspm/collectors/__init__.py` imports
them. A collector you add this way therefore ships as a **source-level
extension**: add the module *and its import* to the package and build your
own wheel. The config file only enables and configures a collector that is
already in the registry; it does not load one from disk, and
`scan --collector <name>` fails with *unknown collector* until the module is
imported. Binding rules for any new collector: read-only API usage only, an
explicit attribute whitelist for anything person-related, `raw_ref` as a
pointer (never a payload), partial results instead of exceptions, and state
via `CollectResult.state` (persisted by the runner).

## 5. Release signing (maintainers)

The release workflow (`.github/workflows/release.yml`) signs artifacts
**keyless** (P4 decision, 2026-11-11): the job's GitHub OIDC token obtains a
short-lived certificate from Fulcio, and each signature is recorded in the
public Rekor transparency log and shipped as a `.sigstore.json` bundle next
to its artifact.

There is **no signing key**. Nothing to generate, store, back up, rotate or
leak — the four-step key ceremony that used to live in this section is gone
by design. What replaces it:

1. The `release` GitHub environment stays **branch-restricted to `main`**
   and manual (`workflow_dispatch`): the environment gate, not a key, is
   what prevents an unauthorized release.
2. The workflow has `permissions: id-token: write` — that token IS the
   signing identity. Treat changes to `release.yml` as security-sensitive
   (the verified identity pins the workflow path).
3. Accepted trade-off (documented, not silent): every release is publicly
   visible in Rekor, including the repository name and workflow identity.
   This is why the first keyless run happened at publication time; the
   private phase used key-based signing with `--tlog-upload=false`.
4. Consumer verification procedure: `docs/ARCHITECTURE.md`, "Verifying
   release artifacts" — identity-pinned `cosign verify-blob --bundle`,
   offline-capable, with `SHA256SUMS` as the tool-free fallback.
