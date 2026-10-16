#!/usr/bin/env python3
"""Validate schema/examples/*.yaml against the v0.1 asset schema (CI job: schema-validate).

Run via ``uv run python scripts/validate_examples.py`` (needs the project deps).
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))  # allow running without an installed package

from agentspm.validate import DocumentValidator, load_document  # noqa: E402

EXAMPLES_DIR = REPO_ROOT / "schema" / "examples"


def main() -> int:
    examples = sorted(EXAMPLES_DIR.glob("*.yaml"))
    if not examples:
        print(f"schema-validate: no examples found in {EXAMPLES_DIR}", file=sys.stderr)
        return 2
    validator = DocumentValidator()
    failed = 0
    for example in examples:
        relative = example.relative_to(REPO_ROOT)
        document = load_document(example)
        result = validator.validate_asset(
            document, collector="schema-validate", raw_ref=str(relative)
        )
        if result is None:
            failed += 1
            print(f"schema-validate: INVALID {relative}", file=sys.stderr)
        else:
            print(f"schema-validate: ok {relative} (kind={result.kind})")
    if failed:
        print(f"schema-validate: {failed}/{len(examples)} example(s) invalid.", file=sys.stderr)
        return 1
    print(f"schema-validate: all {len(examples)} example(s) valid.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
