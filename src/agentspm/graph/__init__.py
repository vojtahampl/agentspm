"""Graph layer: SQLite store, merge with attested precedence, derive stage.

Pipeline position (ADR-0001): collect -> validate -> **merge** -> **derive**
-> evaluate -> report. The store is the single document/edge/provenance
repository; merge enforces INV-08 (attested precedence) and snapshot-replace
per collector; derive precomputes everything Rego needs so policies stay
1-hop.
"""

from agentspm.graph.derive import DeriveResult, derive
from agentspm.graph.merge import (
    ATTESTED_ONLY,
    CollectorBatch,
    MergeResult,
    merge_batch,
    rebuild_assets,
    set_human_ai_act,
)
from agentspm.graph.store import GraphStore

__all__ = [
    "ATTESTED_ONLY",
    "CollectorBatch",
    "DeriveResult",
    "GraphStore",
    "MergeResult",
    "derive",
    "merge_batch",
    "rebuild_assets",
    "set_human_ai_act",
]
