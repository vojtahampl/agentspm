# Language rules — honest claims (SPM-INV-05, NFR-07)

This project *finds*, *documents* and *maps* — it never certifies, proves or
promises regulatory outcomes. These rules are enforced mechanically by
`scripts/language_lint.py` (WARN at pre-commit, BLOCK at pre-push and in CI,
everywhere except `docs/decisions/`), and they bind every artifact: docs,
report templates, README, code comments, commit messages in spirit.

> Writing convention in this file: forbidden literals are shown with a middle
> dot (`·`) in place of the space/hyphen so that this document itself passes
> the lint. Read `ensures·compliance` as the two-word phrase.

## Forbidden → required phrasing

| Forbidden (EN) | Why | Say instead |
|---|---|---|
| `ensures·compliance`, `guarantees·compliance` | no tool output can carry that promise | "maps findings to <framework> anchors (status: verify)" |
| `proves·compliance`, `proof·of·compliance`, `certifies·compliance` | evidence supports an assessment, it is not the assessment | "provides evidence for the organization's own assessment" |
| `tamper·proof` | the audit/export chains are detectably modified, not unmodifiable | "tamper-evident" |
| `network·egress·control` | the tool and the signed list do not control any network path | "key custody" / "credential boundary" |

| Forbidden (CS) | Say instead |
|---|---|
| `zajišťuje·soulad`, `zajistí·soulad`, `zaručuje·soulad` | "mapuje nálezy na <rámec> (status: verify)" |
| `prokazuje·soulad`, `certifikuje·soulad`, `garantuje·soulad` | "poskytuje podklady pro vlastní posouzení organizace" |

## Standing qualifications (always attach)

1. **Framework mappings are working references.** Every `maps_to` anchor
   carries `status: verify` until a person with a compliance role confirms it
   (recorded via `confirmed_by` / `confirmed_at` / `legal_version`). Reports
   print the verify disclaimer; quoting a mapping without it is an overclaim.
2. **`unknown` is not `fail`.** Never summarize tri-state results as a binary;
   coverage (how much was actually observable) travels with every number.
3. **pass (attested) ≠ pass (declared).** Say which one you have.
4. **Key-issuance claim is mode-bound (RR-05).** The claim *"an agent without
   an owner does not get a key" holds ONLY when the approved-list verifier
   runs in fail-closed mode.* In fail-open mode a verification failure is
   audited but not blocking, so the claim must not be made. Any sentence
   about the approved-list → key-issuance loop must name the verifier mode.
5. **The approved list is necessary, not sufficient.** It is an additional
   restriction on top of standard credential issuance, never the sole
   authorization source (SPM-INV-06).

## Claims rule: live vs. synthetic (SPOR-04)

Any statement backed by a live run against a real tenant — performance
("inventory in a day"), coverage, discovery anecdotes — may be published
**only after such a live run has actually happened**, under the documented
conditions (admin-consent check, minimal scopes, manual run outside CI,
output confined to the evidence store — see `docs/INTEGRATION.md` and
`docs/PRIVACY.md`).

Until then, **every** demo, number, screenshot and example in this project is
labeled **"generated over synthetic fixtures"** — and the report renderer
stamps that label automatically on runs flagged as synthetic. Do not remove
or soften the label.

## Self-description rules

- "Posture, not enforcement" — never describe the tool as blocking,
  preventing or enforcing anything (SPM-INV-01).
- "Blueprint" and "pre-alpha" are part of the honest framing of v0.1; do not
  inflate maturity ("battle-tested", "production-proven") without the
  evidence to cite.
- Self-audit output is an internal first pass, never "independent validation".
