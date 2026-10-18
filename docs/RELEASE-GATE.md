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
| Q1 | Language lint green over the whole repo (AK-10): no overclaim phrasing outside docs/decisions/ | CI + maintainer | ☑ `language-lint` CI job + pre-push BLOCK (`scripts/language_lint.py`); rules documented in `docs/LANGUAGE.md` (B9) |
| Q2 | maps_to anchors verified against the F1 compliance table; every mapping carries `status: verify` until confirmed; forbidden-anchor lint green | maintainer + compliance reviewer | ☑ `scripts/anchor_lint.py` in the `policy-lints` CI job + `tests/test_policy_pack.py` (all mappings `verify`, anchors per the 05c table); compliance-role confirmations remain open by design (`confirmed_by` empty) |
| Q3 | docs/PRIVACY.md present: purpose, legitimate interest (art. 6(1)(f), rec. 49) incl. ~3-line LIA, art. 30 record template, DPIA screening, art. 14 note (K2) | maintainer | ☑ `docs/PRIVACY.md` (B9) — all required sections incl. the filled operator-owned-tenant LIA and the pseudonymization-key chapter (RP-05) |
| Q4 | Entra collector minimization: explicit attribute whitelist, `Application.Read.All` only (+`DelegatedPermissionGrant.Read.All` only for grants), `Directory.Read.All` forbidden, raw Graph responses never persisted | maintainer | ☑ `ATTR_WHITELIST` doubles as `$select` (`src/agentspm/collectors/entra.py`, B7); tests `tests/collectors/test_entra.py` incl. canary "persisted ⊆ whitelist"; scopes documented in `docs/INTEGRATION.md` |
| Q5 | Pseudonymization in redacted exports (UPN/committer -> alias); redacted profile is the only default for anything leaving the evidence store | maintainer | ☑ `src/agentspm/report/redact.py` (B8): deterministic HMAC aliases, full profile refuses to write outside the evidence store, defense-in-depth no-email gate; tests in `tests/report/` |
| Q6 | Dual-tier retention: built-in default raw 90 d / redacted 90 d; regulated-entity profile documented in example config; active retention printed in the report header | maintainer | ☑ `deploy/agentspm.example.yaml` (`retention:`), report header carries active retention (B8, `tests/e2e/test_quickstart.py` header assertions); PRIVACY.md section 7 |
| Q7 | identifier-scan in CI + SEC-D5 pre-commit/pre-push hooks installed from the first commit | CI + maintainer | ☑ `identifier-scan` CI job (worktree + `--history` across all refs) since commit 2f6cec4; hooks in `.githooks/` with `core.hooksPath` set before the first commit (B1) |
| Q8 | SBOM (CycloneDX) + key-based cosign signing from T2 onward, also in the private phase (NFR-D2) | CI + maintainer | ☑ pipeline ready (B10): `scripts/build_release.sh` (wheel + CycloneDX SBOM + SHA256SUMS), `.github/workflows/release.yml` (key-based cosign from the environment-scoped `COSIGN_KEY` secret, `--tlog-upload=false`), offline-install CI job; first signed release requires the maintainer to provision `COSIGN_KEY` (see "Signing key lifecycle" below) |

## 2. Publication gate (private -> public)

| # | Item | Owner | Status |
|---|------|-------|--------|
| P1 | Full-history secret & identifier scan across ALL refs = 0 findings (gitleaks/trufflehog + `identifier_scan.py --history`); any hit => `git filter-repo` + MANDATORY rotation of every affected credential (history rewrite is cheap only before first publication, never after) | maintainer + CI | ☑ **measured 18. 10. 2026**: `identifier_scan.py --history` → `OK (git history (all refs))`; `gitleaks detect --source .` over all 6 commits → `no leaks found`. Until that date the gitleaks half existed only as this sentence — now it is the enforcing `secret-scan` CI job (`fetch-depth: 0`), because a sentence never fails. Re-run required at publication time (the gate is the re-check, not the one green run) |
| P2 | SECURITY.md with coordinated disclosure channel, response SLA, supported versions | maintainer | ☐ (file present since B9 — the gate check is the re-review at publication time) |
| P3 | 0 real tenant/client IDs and 0 real domains in config, fixtures, and CI logs (NFR-D1) | CI + maintainer | ☑ **measured 18. 10. 2026**: the only GUIDs anywhere in the repo are the four documented synthetic constants; domains reduce to `example.{com,org,net}` / `contoso.com` plus the reviewed infrastructure allowlist. Mutation-checked, not assumed: a planted GUID + UPN + domain in a tracked file makes the scan report 3 findings and **exit 1**, and a staged new file is caught in `--staged` mode; the clean tree exits 0. Note the scope boundary: `git ls-files` means untracked files are deliberately out of scope (they are not in the repository), so the pre-commit `--staged` path is what covers additions |
| P4 | cosign transition key-based -> keyless documented (Rekor transparency-log exposure understood and accepted) | maintainer | ☐ |
| P5 | Enforcing vulnerability gates: pip-audit/trivy with exit-code != 0, no `continue-on-error` anywhere in CI | CI | ☑ **partially closed 18. 10. 2026**: `continue-on-error` appears nowhere in `ci.yml` (checked) and `pip-audit` gates the `security` job by exit code. What was missing: the image from `Containerfile` was **never built or scanned** in CI, so `trivy` existed only in this row. Added the enforcing `image-scan` job (build + `trivy` `HIGH,CRITICAL`, `exit-code: 1`). Why it matters rather than being belt-and-braces: in a sibling project `pip-audit` reported 0 findings while an image scan found 4 HIGH in libraries vendored inside `pip` — auditing declared dependencies and scanning the resulting image are two different questions. **First real run, 18. 10. 2026: the job built the image and found 40 HIGH / 0 CRITICAL, all with a fix available** — every one of them an OS package, because the base was pinned to UBI 9.4 while the fixes are in 9.8.x. The Python side came back clean. Remediation in the same change: base bumped to 9.8 **and pinned by digest** (a tag alone lets the contents move without a repo change), plus `microdnf update` at build time so a base image older than a patch does not ship a known fix as a vulnerability. Accepted trade-off written into the Containerfile: the image stops being byte-reproducible; reproducibility rests on the base digest and the Python lockfile, not on frozen OS packages. Pinning to an old minor is not stability, it is deferred patching. **Closed the same day: the rebuilt image scans `redhat 9.8` → 0 vulnerabilities, every Python package → 0, and the whole CI run is green with `exit-code: 1` in place** — so the gate both passes and is able to fail. 40 HIGH → 0 in one change |
| P6 | PRIVACY.md re-check for the public audience (tone, claims, live-run wording) | maintainer | ☐ |
| P7 | README scoping statement vs. Microsoft Agent Governance Toolkit in its full (B9) form | maintainer | ☐ (B9 text in README — publication-time re-check against the then-current AGT scope) |
| P8 | Licenses committed and consistent: Apache-2.0 (code + policy pack), CC-BY-4.0 (docs + mappings) incl. the attribution caveat documented | maintainer | ☐ (LICENSE = Apache-2.0 committed in B9 per the pyproject SPDX id; the docs/mappings CC-BY-4.0 decision and final confirmation happen here) |

## Signing key lifecycle (Q8 / P4 supporting note)

- Generate once with `cosign generate-key-pair` (never in CI, never in the
  working tree — the pre-commit hook blocks private-key material).
- Store as the **environment-scoped** secrets `COSIGN_KEY` + `COSIGN_PASSWORD`
  in a `release` environment restricted to `main`; the release workflow only
  *uses* the key (T-15).
- Keep an **offline, age-encrypted backup** (≥ 2 recipients) of the key pair;
  distribute `cosign.pub` to verifiers out of band.
- Verification procedure for consumers: `docs/ARCHITECTURE.md`, "Verifying
  release artifacts". Full setup steps: `docs/INTEGRATION.md`, section 5.
- The key-based -> keyless transition (with Rekor exposure) is decided at P4,
  never silently.
