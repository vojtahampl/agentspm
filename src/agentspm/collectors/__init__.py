"""Collectors: registry + orchestrating runner (per-collector isolation).

Pipeline position (ADR-0001): **collect** -> validate -> merge -> derive ->
evaluate -> report. The runner executes every enabled collector in
isolation: one collector failing (exception or partial collect) degrades the
run to a *partial scan* for that source only — the previous snapshot of the
source stays in place (merge.py keeps it and sets the partial-scan marker)
and every other collector still runs.

FR-D5: collectors register themselves via
:func:`agentspm.collectors.base.register_collector`; adding a collector for
another IdP/source never touches this runner or the core pipeline.
"""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

import structlog

from agentspm.collectors import (  # noqa: F401  (registration)
    entra,
    entra_agent_id,
    gateway,
    gcp_vertex,
    gitrepo,
    mock_gateway,
    power_platform,
)
from agentspm.collectors.base import (
    STATE_META_PREFIX,
    Collector,
    CollectorConfigError,
    CollectorFactory,
    CollectResult,
    HttpSettings,
    SharedHttpClient,
    collector_registry,
    load_config,
    register_collector,
)
from agentspm.graph.merge import CollectorBatch, MergeResult, merge_batch, rebuild_assets
from agentspm.graph.store import GraphStore

log = structlog.get_logger(__name__)

__all__ = [
    "STATE_META_PREFIX",
    "CollectResult",
    "Collector",
    "CollectorConfigError",
    "CollectorFactory",
    "HttpSettings",
    "RunOutcome",
    "SharedHttpClient",
    "build_enabled_collectors",
    "collector_registry",
    "load_config",
    "register_collector",
    "run_collectors",
]


@dataclass(frozen=True)
class RunOutcome:
    """Per-collector result of one runner pass (feeds the report coverage)."""

    collector: str
    status: Literal["merged", "partial", "unchanged", "failed"]
    documents: int = 0
    dropped: int = 0
    events: tuple[Mapping[str, Any], ...] = ()
    warnings: tuple[str, ...] = ()
    merge: MergeResult | None = None


def build_enabled_collectors(
    config: Mapping[str, Any], env: Mapping[str, str] | None = None
) -> list[Collector]:
    """Instantiate every enabled collector from the deployment config.

    An unknown collector name is skipped with a warning (unknown never
    fails the scan — INV-02 posture); a misconfigured collector raises
    :class:`CollectorConfigError` (configuration errors are the operator's
    to fix, not something to silently skip).
    """
    environment: Mapping[str, str] = env if env is not None else dict(os.environ)
    registry = collector_registry()
    collectors: list[Collector] = []
    sections = config.get("collectors")
    if not isinstance(sections, Mapping):
        return collectors
    for name, section in sections.items():
        if not isinstance(section, Mapping) or not section.get("enabled"):
            continue
        factory = registry.get(str(name))
        if factory is None:
            log.warning("unknown_collector_skipped", collector=str(name))
            continue
        collectors.append(factory(section, environment))
    return collectors


def run_collectors(
    store: GraphStore, collectors: Sequence[Collector]
) -> list[RunOutcome]:
    """Run collectors with per-collector isolation; merge each batch.

    * exception from ``collect()`` -> the source is merged as an incomplete
      batch: the previous snapshot stays, the partial-scan marker is set;
    * ``complete=False`` -> same partial semantics (reason recorded);
    * ``unchanged=True`` -> the merge is skipped entirely (the source
      attested nothing changed, e.g. inventory ETag/304); when the result
      carries ``verified_at``, the collector's stored ``collected_at`` is
      refreshed first — unchanged means fresh, not stale (audit 2A3);
    * collector ``state`` is persisted in ``meta`` and handed back next run —
      but only AFTER the batch landed in the store (audit 2A12): state saved
      before a failing merge would make the next scan resume (ETag / ``since``
      / event tail) past data that never reached the store.
    """
    outcomes: list[RunOutcome] = []
    for collector in collectors:
        state = store.get_meta_json(STATE_META_PREFIX + collector.name)
        state_mapping = state if isinstance(state, dict) else None
        try:
            result = collector.collect(state_mapping)
        except Exception as exc:  # per-collector isolation: never abort the run
            reason = f"{type(exc).__name__}: {exc}"
            log.error("collector_failed", collector=collector.name, reason=reason)
            merge_batch(
                store,
                CollectorBatch(
                    collector=collector.name,
                    documents=(),
                    complete=False,
                    reason=reason,
                ),
            )
            outcomes.append(
                RunOutcome(
                    collector=collector.name, status="failed", warnings=(reason,)
                )
            )
            continue
        if result.unchanged:
            log.info("collector_unchanged", collector=collector.name)
            # audit 2A3: an unchanged source re-attested its snapshot as current
            # — refresh its collected_at instead of letting freshness go stale,
            # then re-merge so assets and provenance carry the new timestamps.
            if result.verified_at and store.touch_collector_contributions(
                collector.name, result.verified_at
            ):
                rebuild_assets(store)
            if result.state is not None:
                store.set_meta_json(
                    STATE_META_PREFIX + collector.name, dict(result.state)
                )
            outcomes.append(
                RunOutcome(
                    collector=collector.name,
                    status="unchanged",
                    events=result.events,
                    warnings=result.warnings,
                )
            )
            continue
        merge = merge_batch(
            store,
            CollectorBatch(
                collector=collector.name,
                documents=result.documents,
                complete=result.complete,
                reason=result.reason,
            ),
        )
        # audit 2A12: state only after the merge above succeeded (atomicity).
        if result.state is not None:
            store.set_meta_json(STATE_META_PREFIX + collector.name, dict(result.state))
        outcomes.append(
            RunOutcome(
                collector=collector.name,
                status="merged" if result.complete else "partial",
                documents=len(result.documents),
                dropped=result.dropped,
                events=result.events,
                warnings=result.warnings,
                merge=merge,
            )
        )
    return outcomes
