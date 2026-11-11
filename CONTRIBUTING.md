# Contributing

Thanks for considering it. Ground rules, short version:

- **Bugs & features**: GitHub Issues. Reproduction beats prose.
- **Security**: never an Issue — use the private channel in
  [SECURITY.md](SECURITY.md).
- **Pull requests**: run `./scripts/run-tests.sh` before pushing — it mirrors
  the CI `test` job (uv-locked 3.12 interpreter + the sha256-pinned OPA the
  policy tests need, so nothing silently skips). Install the hooks once with
  `scripts/setup-hooks.sh` (sets `core.hooksPath=.githooks`); the
  pre-commit/pre-push hooks are mandatory. CI gates are enforcing — a red
  build is a red build.
- **Claims rule**: documentation states only what the code does. The
  language lint blocks compliance overclaims; README numbers are guarded by
  tests. Write accordingly.
- Solo-maintainer project: response times are best-effort (see README
  Support). Small, focused PRs merge fastest.
