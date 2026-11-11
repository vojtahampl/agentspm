#!/usr/bin/env bash
# Run the suite the way CI runs it (.github/workflows/ci.yml `test` job):
# the uv-locked Python 3.12 interpreter plus the sha256-pinned OPA binary the
# policy-control tests shell out to. This is NOT a container — SPM's CI runs
# tests directly on the runner — but it removes the two traps that make a
# green local run lie:
#   1. system Python / unlocked deps instead of `uv sync --locked`;
#   2. no OPA_BIN -> the 13 tri-state policy tests SKIP, so `evaluate` (the
#      product's core) goes untested while the suite still looks green.
#
# Usage:
#   ./scripts/run-tests.sh                   # full suite, as CI
#   ./scripts/run-tests.sh tests/test_x.py   # extra args pass through to pytest
set -euo pipefail
cd "$(dirname "$0")/.."

# Pin kept identical to Containerfile (ARG OPA_VERSION / OPA_SHA256) and the
# README quickstart. Bump all three together.
OPA_VERSION=1.21.4
OPA_SHA256=2ab571f367f293bb19523b76f92f1945bbf245003392c7f392903f95c2b9b630
OPA_BIN="${OPA_BIN:-$PWD/.opa-bin/opa-${OPA_VERSION}}"

command -v uv >/dev/null 2>&1 || {
  echo "uv not found — install it: https://docs.astral.sh/uv/" >&2
  exit 127
}

echo "==> uv sync --locked"
uv sync --locked

if [ ! -x "$OPA_BIN" ]; then
  echo "==> fetching pinned OPA v${OPA_VERSION}"
  mkdir -p "$(dirname "$OPA_BIN")"
  curl -sSfL -o "$OPA_BIN" \
    "https://openpolicyagent.org/downloads/v${OPA_VERSION}/opa_linux_amd64_static"
  echo "${OPA_SHA256}  ${OPA_BIN}" | sha256sum --check
  chmod +x "$OPA_BIN"
fi

echo "==> pytest (OPA_BIN=${OPA_BIN})"
OPA_BIN="$OPA_BIN" uv run pytest "$@"
