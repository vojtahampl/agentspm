#!/usr/bin/env bash
# Install the agentspm git hooks (SEC-D5) — run once after clone, before the
# first commit. The hooks are mandatory: they block secrets and real
# identifiers from ever entering git history.
set -euo pipefail
cd "$(dirname "$0")/.."
git config core.hooksPath .githooks
chmod +x .githooks/pre-commit .githooks/pre-push
echo "agentspm git hooks installed (core.hooksPath=.githooks)"
