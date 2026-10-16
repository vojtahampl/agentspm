# Governance — schema and policy pack changes

## Core schema changes (RFC activation clause)

Before the first public release, core schema changes are recorded as ADRs in
`docs/adr/`, which serve as the RFC record; from the publication of v0.1
onward, core changes require an RFC (issue + pull request with migration
notes). See ADR-0003 for the clause's origin.

Versioning rules:

- **Additive, optional** core blocks (e.g. `ai_act`) = minor schema bump
  within the v0.1 line; no existing document may become invalid.
- Breaking changes (removing/renaming fields, tightening required sets) =
  new schema version directory (`schema/v0.2/…`) and a new URN version.
- Vendor/organization extensions never touch the core: use `x-<org>` keys.

## Policy pack changes

- `policies/v0.1/controls.yaml` is the source of truth; `docs/CONTROLS.md` is
  generated (CI fails on drift).
- Regulatory anchors follow the confirmed compliance tables; the anchor lint
  (`scripts/anchor_lint.py`) blocks known-wrong references. New anchors enter
  with `status: verify` — confirmation requires a human with a compliance
  role recording `confirmed_by` / `confirmed_at` / `legal_version`.
- A control is only added with the full tri-state triple (pass/fail/unknown
  fixtures + tests) and a declared `unknown_if` justification.

## Gateway contract

`contracts/gateway/v0.1/openapi.yaml` is owned by this repository and follows
semver with `contracts/CHANGELOG.md` (ADR-0002). Consumers vendor it with a
sha256 pin; pin updates on the consumer side go through reviewed PRs.

## Maintainership

Single-maintainer project during the private phase. The two-stage release
gate (`docs/RELEASE-GATE.md`) binds the maintainer as well — the quality gate
applies to every v0.1 release even privately, and repository visibility
changes only with a green publication gate.
