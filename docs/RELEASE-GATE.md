# Release gates (two-stage, FR-D2 / AK-14)

Two gates, two purposes. The **quality gate** binds every v0.1 release — even
while the repository is private. The **publication gate** additionally guards
the private -> public transition: repository visibility changes **only** with a
fully green publication gate **plus confirmed PT-1..PT-3**.

Owner legend: *maintainer* = Vojta (project owner), *CI* = enforced by an
automated job in `.github/workflows/ci.yml`, *compliance reviewer* = a human
with a legal/compliance role (maps_to confirmations).

## 1. Quality gate v0.1 (applies even privately)

| # | Item | Owner | Status |
|---|------|-------|--------|
| Q1 | Language lint green over the whole repo (AK-10): no overclaim phrasing outside docs/decisions/ | CI + maintainer | ☐ |
| Q2 | maps_to anchors verified against the F1 compliance table; every mapping carries `status: verify` until confirmed; forbidden-anchor lint green | maintainer + compliance reviewer | ☐ |
| Q3 | docs/PRIVACY.md present: purpose, legitimate interest (art. 6(1)(f), rec. 49) incl. ~3-line LIA, art. 30 record template, DPIA screening, art. 14 note (K2) | maintainer | ☐ |
| Q4 | Entra collector minimization: explicit attribute whitelist, `Application.Read.All` only (+`DelegatedPermissionGrant.Read.All` only for grants), `Directory.Read.All` forbidden, raw Graph responses never persisted | maintainer | ☐ |
| Q5 | Pseudonymization in redacted exports (UPN/committer -> alias); redacted profile is the only default for anything leaving the evidence store | maintainer | ☐ |
| Q6 | Dual-tier retention: built-in default raw 90 d / redacted 90 d; regulated-entity profile documented in example config; active retention printed in the report header | maintainer | ☐ |
| Q7 | identifier-scan in CI + SEC-D5 pre-commit/pre-push hooks installed from the first commit | CI + maintainer | ☐ (mechanism in place since B1 — confirm at gate) |
| Q8 | SBOM (syft) + key-based cosign signing from T2 onward, also in the private phase (NFR-D2) | CI + maintainer | ☐ |

## 2. Publication gate (private -> public)

| # | Item | Owner | Status |
|---|------|-------|--------|
| P1 | Full-history secret & identifier scan across ALL refs = 0 findings (gitleaks/trufflehog + `identifier_scan.py --history`); any hit => `git filter-repo` + MANDATORY rotation of every affected credential (history rewrite is cheap only before first publication, never after) | maintainer | ☐ |
| P2 | SECURITY.md with coordinated disclosure channel, response SLA, supported versions | maintainer | ☐ |
| P3 | 0 real tenant/client IDs and 0 real domains in config, fixtures, and CI logs (NFR-D1) | CI + maintainer | ☐ |
| P4 | cosign transition key-based -> keyless documented (Rekor transparency-log exposure understood and accepted) | maintainer | ☐ |
| P5 | Enforcing vulnerability gates: pip-audit/trivy with exit-code != 0, no `continue-on-error` anywhere in CI | CI | ☐ |
| P6 | PRIVACY.md re-check for the public audience (tone, claims, live-run wording) | maintainer | ☐ |
| P7 | README scoping statement vs. Microsoft Agent Governance Toolkit in its full (B9) form | maintainer | ☐ |
| P8 | Licenses committed and consistent: Apache-2.0 (code + policy pack), CC-BY-4.0 (docs + mappings) incl. the attribution caveat documented | maintainer | ☐ |
