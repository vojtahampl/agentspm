"""JSON report renderer — the report model serialized deterministically.

Sorted keys + fixed separators keep two renders over the same graph and
findings byte-identical (FR-10 / AK-08). The timestamp inside is the
persisted scan time, never the rendering clock.
"""

from __future__ import annotations

import json
from typing import Any


def render_json(report: dict[str, Any]) -> str:
    return (
        json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False)
        + "\n"
    )


__all__ = ["render_json"]
