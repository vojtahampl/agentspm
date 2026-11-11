# Security policy

## Reporting a vulnerability

Please report vulnerabilities through **GitHub private vulnerability
reporting**: *Security → Report a vulnerability* on this repository. This
opens a private advisory visible only to you and the maintainer.

Please do **not** open public issues for security reports, and do not include
exploit details in commit messages or pull requests.

What helps: affected version/commit, a minimal reproduction, impact as you
see it, and whether the issue leaks data from the evidence store or the
collected graph (that is the crown-jewel data of this tool — see
`docs/THREAT-MODEL.md`).

## Response expectations

This project has a **solo maintainer**; handling is **best effort**:

- acknowledgement target: within 72 hours,
- triage + severity assessment: within 14 days,
- fix or documented mitigation for confirmed issues: as capacity allows,
  prioritized by severity; you will be kept informed in the advisory thread.

Coordinated disclosure is appreciated — please allow a reasonable remediation
window before publishing details.

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | yes (current line) |
| < 0.1   | no |

## Scope notes

- A leak of a deployment's evidence snapshot is a **personal-data incident**
  for the deploying organization (see `docs/PRIVACY.md`, section 11) — that
  process is the organization's own; this policy covers vulnerabilities in
  the project itself.
- Reports against the mock gateway and synthetic fixtures are welcome, but
  remember they are test infrastructure, not a deployed service.
