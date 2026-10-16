"""Canonical serialization and deterministic hashing (FR-10).

Every hash in this repository is computed over the *canonical JSON form*:
sorted keys, no whitespace, UTF-8, no NaN. Two runs over the same graph must
produce byte-identical hashes, so nothing in this module may consult the
clock, the environment, or any random source.

Timestamp fields are volatile run metadata, not graph content: they are
stripped before hashing (``strip_timestamps``) so that re-collecting an
unchanged graph yields the same ``graph_hash`` (AK-08 / TC-16).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

# Volatile timestamp keys excluded from content/graph hashes (FR-10).
TIMESTAMP_KEYS = frozenset(
    {
        "collected_at",
        "last_seen",
        "entitlement_review_at",
        "evaluated_at",
    }
)


def canonical_json(value: Any) -> str:
    """Serialize ``value`` to canonical JSON (sorted keys, compact, UTF-8)."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def strip_timestamps(value: Any) -> Any:
    """Recursively remove volatile timestamp keys; used for hashing only."""
    if isinstance(value, dict):
        return {
            key: strip_timestamps(item)
            for key, item in value.items()
            if key not in TIMESTAMP_KEYS
        }
    if isinstance(value, list):
        return [strip_timestamps(item) for item in value]
    return value


def sha256_hex(data: bytes | str) -> str:
    """Hex SHA-256 of raw bytes (strings are encoded as UTF-8)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def content_hash(document: Any) -> str:
    """Deterministic content hash of one document (timestamps excluded)."""
    return sha256_hex(canonical_json(strip_timestamps(document)))
