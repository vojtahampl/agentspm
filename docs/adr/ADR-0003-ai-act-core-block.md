# ADR-0003: `ai_act` core block — versioning and the RFC process

- Status: accepted
- Date: 2026-10-16
- Deciders: architecture consensus (F1, GAP-AIA-01), compliance reviews

## Context

The asset schema needs a place for AI Act classification (GAP-AIA-01), but the
governance rule says core schema changes go through an RFC process — a process
that cannot exist in its issue-and-PR form before the repository is public.

## Decision

1. The schema gains an **optional core block `ai_act`**:
   `risk_category` (enum: `unclassified` [default], `minimal`, `limited`,
   `high`, `prohibited`) and `role` (`provider` / `deployer`).
2. The block is **declared-only**: it is written exclusively by a human, no
   collector ever produces it, merge never overwrites it, and no gating is
   built on it. Reporting phrases AI Act obligations conditionally with their
   applicability date (it is forward-looking information, not a finding of
   non-conformity).
3. Adding the block is a **minor schema bump** within the v0.1 line (the block
   is optional and additive — no existing document becomes invalid).
4. **Pre-release, RFC == ADR in this repository**: this ADR is the RFC record
   for the change. The full RFC process (issue + PR with migration notes)
   **activates with the publication of v0.1**; GOVERNANCE.md (B9) will carry
   the sentence: "Before the first public release, core schema changes are
   recorded as ADRs in `docs/adr/`, which serve as the RFC record; from the
   publication of v0.1 onward, core changes require an RFC."

## Consequences

- EU-regulated adopters can record AI Act classification from day one without
  waiting for a schema major.
- The declared-only rule keeps the block honest: it documents a human
  decision, it never pretends to be measured posture.
- GOVERNANCE.md inherits a concrete, dated activation clause instead of a
  process that silently never applied.
