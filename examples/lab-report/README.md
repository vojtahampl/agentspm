# Sample report — first live read-only run

These files are a **redacted** sample from the first run of the two discovery
collectors (`entra-agent-id`, `power-platform`) against a **live tenant**, on
2026-11-29, under the minimised scopes documented in
[`docs/LAB-VERIFICATION.md`](../../docs/LAB-VERIFICATION.md).

Every real identifier (tenant id, object ids, environment id, the tenant
domain, maker identity) has been replaced with a documented synthetic constant
or an agent label, and the files pass
[`scripts/check_redaction.py`](../../scripts/check_redaction.py).

## What the run measured

Six agents were created across four routes (Copilot Studio, Copilot Studio with
an M365 channel, Agent Builder, and a plain scripted app registration); two of
the Copilot Studio agents were then published:

| file | what it shows |
|---|---|
| `matrix.md` / `matrix.csv` | who-sees-what per agent and discovery plane |
| `report.md` | the redacted Markdown report (default profile) |
| `report.json` | the same findings as JSON |

Key observations from this run (full write-up lives outside the repo):

- The pipeline produced a real asset graph of five agent nodes across the two
  planes. Every control returned **`unknown`** for the discovered nodes — the
  correct polarity: a discovered node never on its own yields pass or fail.
- The Copilot Studio agents here run on the **Microsoft Copilot harness**
  (confirmed via the Power Platform admin centre's Harness column), which is
  provisioned an Entra Agent ID **at first publish** — exactly as Microsoft
  documents for that harness. The unpublished agents appear in the inventory
  plane (Dataverse `bot` row / `pp-` node) but have no agent identity object;
  the published ones have both. Verified via Microsoft Graph (v1.0 and beta)
  and the Entra portal, corroborated by the Dataverse `publishedon` field.

## What this run does **not** establish

- The broad pass/fail exercise of all thirteen controls still rests on
  synthetic fixtures (see `policies/v0.1/fixtures/`); the live run produced
  `unknown`, by design, for discovered nodes.
- Only the two discovery collectors ran live; the `gateway`, `entra` (tagged)
  and `gitrepo` collectors were not exercised against real systems here.
- The run used a client secret; a certificate credential is the documented
  preference (`entra_secret_fallback` warning is expected).
