# SPIKE-0003: Agent identity lifecycle across three planes — measured

- Status: executed (live tenant, read-only collectors)
- Date: 2026-12-14 (prior baseline 2026-11-29, 2026-12-01)
- Parent decisions: ADR-0005 (discovery boundary), ADR-0007 (route, consent
  modes, agent scope)
- Method: [`docs/LAB-VERIFICATION.md`](../LAB-VERIFICATION.md); every
  identifier below is a documented synthetic constant or an agent label

## Why now

SPIKE-0001 and SPIKE-0002 established *what can be read* in each plane.
They did not establish *when each plane learns about an agent*. Posture
tooling that joins planes has to know whether a disagreement between them
means "misconfiguration" or merely "not yet / no longer ingested".

One agent (`agent-g`) was therefore driven through its whole lifecycle —
create, converse, publish, delete — while both discovery collectors polled
every 30 s and the operator recorded the UTC time of each click. A second
agent (`agent-h`) was created by the same route and deliberately left
unpublished as a control, and a configuration change was applied to it.

Predictions were written down **before** each step; two of them turned out
to be wrong and are reported as wrong.

## Planes

| plane | read by | authority for |
|---|---|---|
| identity | `GET /v1.0/servicePrincipals/microsoft.graph.agentIdentity` | does an agent identity object exist |
| inventory | environment Dataverse `bot` table | does the agent exist, publish state |
| admin console | first-party agent inventory screen (not an agentspm source) | operator-facing view |

## Measured timeline (`agent-g`)

| step | click (operator) | platform record | plane effect |
|---|---|---|---|
| create | T+0 | `bot.createdon` = T+4 s | inventory: row appears · identity: **nothing** |
| converse (test chat) | T+1 m 47 s | — | agent answers in test chat · identity: **nothing** |
| admin console shows it | — | — | **~15–16 min** after create (vendor documents "up to 15 minutes") |
| publish | T+20 m 21 s | `operationStart` = click + 1 s | — |
| **identity created** | — | `servicePrincipal.createdDateTime` = **operationStart + 5 s** | identity: object appears |
| bot registration consumes it | — | `botRegistrationIdConsumptionTime` = identity + 15 s | — |
| publish completes | — | `publishedon` / `operationEnd` = identity + 16 s | inventory: publish state set |
| delete | T+23 m 50 s | — | inventory: row gone within 19 s |
| **identity deleted** | — | `deletedDateTime` = click + 13 s | identity: object gone (live), present in recycle bin |

**Blind window** = from creation to the **start** of the publish operation.
For this agent: **20 min 25 s**, containing one test-chat conversation. The
earlier measurement (2026-12-01) could only bound it by `publishedon`, i.e.
the *end* of the operation; the operation's own `operationStart` timestamp
narrows it by ~20 s and shows the identity is created at the beginning of
publication, not at its end.

Replication note: republishing an already published agent (`agent-f`,
first published 15 days earlier) updated `publishedon` but created **no
second identity** — the identity is created once and is stable across
subsequent publishes.

## Predictions vs. measured

| prediction (written first) | outcome |
|---|---|
| bot row at creation, no identity | **confirmed** |
| agent converses while identity plane is empty | **confirmed** |
| identity appears during publication | **confirmed, sharpened** (at operation start +5 s) |
| unpublishing leaves the identity behind | **untestable — I found no unpublish action in either surface I used**; the only exit offered was deletion |
| deletion leaves an orphan identity behind | **refuted** — identity soft-deleted in 13 s |
| a configuration change (model) creates an identity | **refuted** — 36+ min, no identity |
| a configuration change flips the agent's "harness" | **refuted** — value unchanged |

The orphan-identity prediction is the one worth stating plainly: the
expectation was an identity object outliving its agent with no activity to
discover it by. **It did not happen in this run.** Agent deletion soft-deleted
the identity object within seconds. The identity does land in the directory recycle bin
(`/directory/deletedItems/microsoft.graph.servicePrincipal`, restorable for
the standard retention period), so "gone from the live plane" and "gone"
are not the same statement — see the v0.2 inputs below.

## What the admin console does not carry

The operator-facing inventory is batch-fed and must not be treated as a
source of truth for posture:

- **Creation** appeared after ~15–16 min, matching the vendor's own notice
  ("inventory refresh takes up to 15 minutes"). This is documented
  behaviour, not a defect.
- **Deletion** did not propagate for one refresh cycle: for roughly 18–24
  minutes after deletion the console still listed the agent, with status
  *available*, an item URL, and an owner — an affirmative statement about
  an object that no longer existed in either plane agentspm reads.
- **Configuration changes** did not propagate at all within two refresh
  cycles: 36+ minutes after the control agent's model was changed, the
  console still showed the creation-time model while the authoring surface
  showed the new one, and its "updated on" column stayed empty although the
  Dataverse row carried a fresh `modifiedon`.

Open hypothesis (not a finding): the console may reflect the *published*
configuration, which for a never-published agent is its creation state.
A published agent in the same environment did show its real model. Testable
by publishing the control agent and re-reading.

## Consequences for agentspm

1. **Disagreement between planes is expected during the blind window.** A
   `pp-` node without a matching `aid-` node is the normal state of an
   unpublished agent, not a finding. Controls must read publish state from
   the inventory plane rather than inferring it from identity absence.
2. **Deletion needs representation.** A fresh scan after the agent was
   deleted dropped both of its nodes (10 → 8 assets) and the posture report
   contained no trace of it. That is correct for "current state" but loses
   the governance fact: the identity object is **restorable** in the
   directory recycle bin for the standard retention period. v0.2 should
   read `deletedItems` for agent identities and carry an explicit
   "withdrawn/deleted" state rather than letting nodes vanish silently.
3. **Scan binding already pays for itself.** Generating a report over the
   previous scan's findings was refused by the tool itself ("findings were
   evaluated over a different scan — run `agentspm evaluate` before
   `report`"), which prevented publishing a report describing a state that
   had ceased to exist 3 minutes earlier.
4. **Lifecycle is auditable by the hash chain.** The scans taken across
   this lifecycle produce distinct canonical graph hashes, so the sequence
   create → publish → delete is evidenced by the chain rather than by
   collector logs.

## Limits

- One tenant, one environment, pay-as-you-go licensing; all agents created
  through the same (single) authoring entry point. A second creation route
  advertised by the console ("standard" harness) was **not** reproduced —
  how an existing agent in the tenant acquired that harness value remains
  unexplained, and nothing in this spike should be read as a statement
  about it.
- Click times are operator-recorded ("approximately"); where the platform
  recorded its own timestamp (`operationStart`) the two agreed within 1 s,
  so the axis does not depend on the manual records.
- The admin console is read by a human, not by a collector: agentspm has no
  credential for it, so its figures above are single observations rather
  than polled series.
- Ownership transfer could not be exercised (see
  SPIKE-0004 § "ownership"), so no statement is made about what a handover
  does to `/sponsors`.
