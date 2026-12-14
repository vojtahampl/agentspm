# SPIKE-0004: Whose identity leaves the tenant on an agent tool call — measured

- Status: executed (live tenant, operator-driven, own receiving endpoint)
- Date: 2026-12-01 (runs 1–3) and 2026-12-14 (anonymous channel runs)
- Parent decisions: ADR-0005 (discovery boundary), ADR-0007 (agent scope)
- Method: [`docs/LAB-VERIFICATION.md`](../LAB-VERIFICATION.md); identifiers
  below are synthetic constants or agent labels

## Why now

Discovery answers "which agents exist". It does not answer the question an
auditor actually asks: **when an agent calls an external API, which identity
does the other side see?** Nothing in either discovery plane carries that,
so it had to be measured at the receiving end.

Setup: a lab-controlled HTTPS endpoint (`probe.example.com`) was registered
as an API with a single scope and wired into the agent as a connector-backed
HTTP tool. The endpoint records request headers to a 0600 file, never to a
web server access log; the bearer token is **not** stored — only its length,
a 12-character hash prefix, and the decoded claim set.

## What arrives (runs 1–3, authoring-surface test chat)

| run | tool auth mode | caller surface | identity in token |
|---|---|---|---|
| 1 | end user credentials | test chat, unpublished agent | the human operator (delegated) |
| 2 | maker-provided credentials | test chat, unpublished agent | the human operator (connection owner) |
| 3 | maker-provided credentials | test chat, published agent | the human operator (connection owner) |

In every case the `appid` claim was the platform's connector application,
the audience was the lab API, and the agent itself appeared **only** in
egress headers (`x-ms-entra-agent-name`, carrying the agent's Dataverse
schema name, and on published agents `x-ms-entra-agent-id`, carrying the
agent identity object id). The agent is **not** represented inside the
token.

Two further measurements from the same runs:

- **Sign-in logs saw none of these calls.** Three tool calls produced **zero**
  sign-in events across all four sign-in report tabs, measured against the
  ingestion horizon of the same export (so latency is excluded as an
  explanation, by data rather than by argument). A control query using the
  same method found the lab's own read-only collector twice, so the method
  itself works. All three calls carried **the same token**, issued once —
  which later turned out to be the explanation (see below).
- **The log schema has an agent field and it is uniformly non-agentic.**
  Every row in the exported window carried `agent.agentType = notAgentic`.

Consequence, stated carefully: an agent identity object answers "does this
agent exist", never "what did it do". An identity that is `Active` with zero
sign-ins is indistinguishable from an abandoned one.

### When a call *does* reach the sign-in log (2026-12-14)

The anonymous-channel call of the following run used a token issued the same
day, and that one **was** logged. Exactly one row in the day's export (674
non-interactive rows) names the lab API: timestamped at the **second of the
tool call**, attributed to the **maker**, with the platform connector as the
application and the lab API as the resource, status success.

So the rule is not "tool calls are invisible"; it is **a tool call surfaces
when it needs a fresh token, and repeat calls on a cached one do not**. What
the log does not carry in either case is the agent or the party that caused
the call: the 2026-12-14 row attributes to a named employee an operation
that an anonymous internet visitor triggered.

Three notes on that row. The CSV export does not carry the `agent.*` fields
the JSON export does, so the `notAgentic` observation above rests on the
earlier export only — none of the CSV's 56 columns names the agent, which is
a weaker statement than the JSON one. The row's "authentication requirement"
field and the token's `amr` claim describe different things, so no claim is
made about their difference. And the token that reached the endpoint carries
`iat`/`nbf` **five minutes before** the row's timestamp: recorded here as an
observation, not as an argument about what the row represents — a backdated
`iat` for clock skew and a separate acquisition at call time both fit it, and
this run does not separate them.

## The anonymous channel (2026-12-14)

The authoring test chat always runs as the maker, so the interesting case is
a published agent reachable by someone else. A published agent was given a
demo website channel and its authentication set to **no authentication**,
making it reachable without any sign-in.

**First obstacle, and it is a guardrail, not a gap.** The option was
initially unavailable, with the product stating that Microsoft
authentication is required by a first-party knowledge tool attached to the
agent and that the tool must be removed before switching. Removing that one
tool unlocked the option; the lab's own Entra-authenticated HTTP tool did
**not** pin the agent, so the constraint attaches to tools that *require*
Microsoft authentication, not to Entra-authenticated tools in general.
(The prediction written beforehand — that the lab tool would pin it too —
was wrong.)

With an anonymous browser session against the published agent:

| tool auth mode | result at the receiving endpoint |
|---|---|
| end user credentials | **nothing arrives.** The chat shows a *"Connection Required … set up your connection, then select Retry"* card. The platform demands a connection from whoever is chatting — including an anonymous visitor — and does not fall back to the maker. |
| maker-provided credentials | **the call succeeds**, carrying a delegated token of the **maker**: `upn`, `oid` (the same principal that appears as the identity's `/sponsors`), display name, and `amr: ["pwd","mfa"]`. |

The second row is the finding of this spike:

> A published agent with an unauthenticated channel and a tool bound to
> **maker-provided credentials** lets **any anonymous visitor** cause outbound
> calls that carry the maker's delegated identity. The receiving service sees a
> named human, and the token carries that human's `amr: ["pwd","mfa"]` claim
> from the sign-in that established the connection — so the call presents as
> multi-factor-authenticated although the visitor authenticated to nothing.
> The only indication that an agent was involved is an HTTP header, which an
> API authorising on the token alone will never look at.

What decides the egress identity is therefore **the tool's authentication
mode, not the channel**. "End user credentials" is the safe setting precisely
because it refuses to borrow anyone's identity; "maker-provided credentials"
is the one that turns an anonymous conversation into authenticated action.
(Option names follow the product documentation; the portal was operated in a
non-English locale, so the exact UI strings were not read in English.)

## Ownership

Neither of the two surfaces exercised here — the Power Platform admin console
and the authoring surface — offers transfer of agent ownership. The agent
detail screen exposes owner, harness, model, status and both Entra
identifiers, but no assign/transfer action; the authoring surface offers
only *can edit* / *can use* / *can view analytics*. Other administrative
surfaces were not examined, so this is a statement about these two only. Granting *can edit* to a
second account failed on the environment's user access requirements
(enabled in the directory **and** an active licence **and** membership of
the environment's security group), so the handover question —
what a transfer does to the identity's `/sponsors` — **could not be measured
on this tenant** and remains open.

What is measurable and relevant: ownership is joinable across planes in
three hops — Dataverse `bot._ownerid_value` → `systemuser`'s directory
object id → the identity's `/sponsors` — and the same read also returns the
owner's display name, which is why minimisation has to be enforced by the
collector rather than by the Dataverse role.

## Consequences for agentspm

1. **A control for maker-credential egress.** The dangerous combination is
   `unauthenticated channel` + `tool bound to maker-provided credentials`. Both parts
   are configuration, so both are in principle collectable; neither is in
   the current discovery scope. This is the strongest candidate for the next
   control family after discovery.
2. **Do not build controls on identity-plane activity.** What activity there
   is belongs to the maker, not the agent, and it appears only when a fresh
   token is issued — so it measures token lifetime, not agent behaviour.
   Posture must come from publish state, cross-plane joins and egress
   evidence.
3. **Attribution asymmetry is worth reporting as such.** Publication is
   attributable to a named human in the inventory plane
   (`lastFinishedPublishOperation.userId`); the agent's own outbound calls
   are not attributable in the identity plane at all.

## Limits

- The "anonymous" visitor was the operator's own browser on the operator's
  network. The token's `ipaddr` claim therefore cannot be attributed to
  either party, and **no claim is made about it**. Everything else in the
  claim set derives from the stored connection, not from the network path.
- One connector type, one receiving endpoint, one tenant, pay-as-you-go
  licensing. Channel coverage: authoring test chat and demo website only —
  Teams and the first-party chat surface were not exercised (the latter
  places the user in the default environment, where the lab agents are not
  offered).
- Tool authentication values are read from the authoring UI; they are not
  readable through the collectors' scopes (`botcomponent` reads return 403
  under the minimised role), so configuration statements rest on the portal,
  not on measurement.
