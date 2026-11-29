"""Derive stage — explicit pre-OPA computation so Rego stays 1-hop.

Runs after merge, before evaluate (ADR-0001). Everything here is derived
deterministically from the merged graph plus the (already chain-verified)
gateway events: no clock, no randomness (FR-10).

What it derives:

* ``last_seen`` and ``uses_model`` edges from events — but ONLY from events
  the gateway attested (``attested: true``) and only for ``decision="allow"``
  model invocations. ``agent_id`` alone is a caller-declared header (a claim,
  not a measurement): deriving attested provenance from it would let anyone
  with an API key forge another agent's ``last_seen``/``uses_model`` — even
  with a request the gateway DENIED (audit finding Z2, 2026-11-28). A
  known-but-unattested declaration is recorded in ``meta`` under
  ``unattested_declarations`` instead,
* confirmation of the declared ``routed_via`` against observed routing
  (only attested, allowed events count as evidence),
* **a new Agent node NEVER appears from events** (EGRESS-001): events whose
  ``agent_id`` is not in the inventory are recorded as *shadow agents* in
  ``meta`` — policy input, not graph nodes,
* data classification propagated over ``reads``/``writes`` edges and along
  the ``delegates_to`` direction (the delegate handles the delegator's
  data),
* transitive ``delegates_to`` closure materialized as
  ``delegates_to_closure`` edges and on the document (DATA-002 stays 1-hop
  in Rego).

Derived state lives under the reserved ``x-derived`` extension block (the
documents stay schema-valid) and in edges with
``source_collector="derive"``; both are recomputed wholesale on every run.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog

from agentspm.graph.store import DERIVE_COLLECTOR, EdgeRow, GraphStore, ProvenanceRow

log = structlog.get_logger(__name__)

SHADOW_AGENTS_META = "shadow_agents"
UNATTESTED_DECLARATIONS_META = "unattested_declarations"
#: Accumulated event-derived facts per agent, so derive survives incremental
#: scans (events are read once; the stream advances). Audit 2A2.
EVENTS_OBSERVED_META = "events_observed"
#: Explicit truncation marker: how many accumulator records the cap evicted
#: (audit 2A2 — eviction is data loss and must never be silent).
EVENTS_TRUNCATED_META = "events_observed_truncated"
GRAPH_HASH_META = "graph_hash"
EVENTS_RAW_REF = "posture/events"


class DeriveConfigError(ValueError):
    """The ``derive:`` config block is unusable (operator error, exit code 2)."""


@dataclass(frozen=True)
class DeriveSettings:
    """Derive-stage knobs (config block ``derive:``) — the shadow age-out rule
    and the accumulator cap (audit 2A2).

    Both rules are computed from timestamps IN the data (event times), never
    from the wall clock (FR-10): re-running derive over an unchanged store
    yields the same shadow list and the same graph hash every time.

    * ``shadow_agent_max_age_days`` — a shadow observation whose newest event
      is older than this many days, measured against the newest event time the
      accumulator holds, ages out: it leaves ``shadow_agents`` and its
      accumulator record is pruned. ``0`` disables aging.
    * ``events_observed_max_agents`` — hard cap on tracked agent records.
      Over the cap, records of agents NOT in the inventory are evicted oldest
      first (deterministic order) and the eviction is recorded under
      ``events_observed_truncated`` in ``meta`` and in the report coverage —
      never a silent trim. ``0`` disables the cap.
    """

    shadow_agent_max_age_days: int = 90
    events_observed_max_agents: int = 1000

    @classmethod
    def from_config(cls, config: Mapping[str, Any] | None) -> DeriveSettings:
        block = config.get("derive") if isinstance(config, Mapping) else None
        if block is None:
            return cls()
        if not isinstance(block, Mapping):
            raise DeriveConfigError("config block 'derive' must be a mapping")
        defaults = cls()

        def _non_negative_int(key: str, default: int) -> int:
            value = block.get(key, default)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise DeriveConfigError(
                    f"derive.{key} must be a non-negative integer (0 disables), "
                    f"got {value!r}"
                )
            return value

        return cls(
            shadow_agent_max_age_days=_non_negative_int(
                "shadow_agent_max_age_days", defaults.shadow_agent_max_age_days
            ),
            events_observed_max_agents=_non_negative_int(
                "events_observed_max_agents", defaults.events_observed_max_agents
            ),
        )


def _parse_event_time(value: str) -> datetime | None:
    """RFC3339 event time -> aware datetime; ``None`` for anything unparseable
    (a record without a parseable time is never aged out on guesswork)."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)

_CLASSIFICATION_RANK = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "personal": 3,
    "special": 4,
}


@dataclass(frozen=True)
class DeriveResult:
    shadow_agent_ids: tuple[str, ...]
    derived_uses_model: tuple[tuple[str, str], ...]
    closure_edges: tuple[tuple[str, str], ...]
    graph_hash: str


def _classification_sort_key(name: str) -> tuple[int, str]:
    return (_CLASSIFICATION_RANK.get(name, -1), name)


def derive(
    store: GraphStore,
    events: Sequence[Mapping[str, Any]] = (),
    settings: DeriveSettings | None = None,
) -> DeriveResult:
    """Run the derive stage over the merged graph; returns what was derived."""
    settings = settings if settings is not None else DeriveSettings()
    # Recompute wholesale: drop previous derive-sourced edges first.
    store.replace_collector_edges(DERIVE_COLLECTOR, [])

    asset_rows = store.list_asset_rows()
    docs: dict[str, dict[str, Any]] = {}
    primary: dict[str, str] = {}
    for row in asset_rows:
        doc = store.get_asset(row.id)
        if doc is None:  # pragma: no cover - rows just listed
            continue
        doc.pop("x-derived", None)
        docs[row.id] = doc
        primary[row.id] = row.source_collector
    known = set(docs)
    kinds = {urn: str(doc["kind"]) for urn, doc in docs.items()}

    derived_blocks: dict[str, dict[str, Any]] = {}
    provenance: list[ProvenanceRow] = []
    derive_edges: list[EdgeRow] = []

    # ---- events: accumulate across scans, then project (audit 2A2) -----------
    # Events are read incrementally (the since/tail cursor advances) and are
    # NOT replayed on later scans. Recomputing the derived facts from the
    # current batch alone made shadow agents and the last_seen/uses_model/
    # routed_via edges vanish on the very next scan (and graph_hash flap). So
    # the raw facts are accumulated per agent in meta and projected here.
    event_facts: dict[str, dict[str, Any]] = store.get_meta_json(EVENTS_OBSERVED_META) or {}
    for event in events:
        agent_id = event.get("agent_id")
        if not isinstance(agent_id, str) or not agent_id:
            continue
        rec = event_facts.setdefault(agent_id, {})
        rec["seen"] = True
        time = str(event.get("time", ""))
        # Aging key (audit 2A2): newest event time per agent, attested or not —
        # the age-out rule below compares data times only, never the wall clock.
        if time and time > str(rec.get("last_event_time", "")):
            rec["last_event_time"] = time
        # Z2: `agent_id` is a caller-declared header. Only an event the gateway
        # attested (registered client x URN pair) is evidence about THIS agent;
        # otherwise it is an unverified claim and must not write provenance.
        if event.get("attested") is not True:
            rec["unattested"] = True
            continue
        # last_seen counts any attested activity; the model/routing edges below
        # additionally require an allowed decision (a denied request did not
        # actually use the model or route anywhere).
        if time > str(rec.get("last_seen", "")):
            rec["last_seen"] = time
        allowed = event.get("decision") == "allow"
        model_id = event.get("model_id")
        if allowed and isinstance(model_id, str) and model_id:
            models = rec.setdefault("models", {})
            if time > str(models.get(model_id, "")):
                models[model_id] = time
        enforcement_id = event.get("enforcement_id")
        if allowed and isinstance(enforcement_id, str) and enforcement_id:
            routing = rec.setdefault("routing", [])
            if enforcement_id not in routing:
                routing.append(enforcement_id)

    # ---- age-out + cap on the accumulator (audit 2A2) ------------------------
    # Both rules key on `last_event_time` relative to the NEWEST event time the
    # accumulator holds — a pure function of the data, so an unchanged store
    # derives to the same shadow list and graph hash on every re-run (FR-10).
    # Only records of agents absent from the inventory are pruned: in-inventory
    # records feed last_seen/uses_model provenance and are bounded by the
    # inventory itself.
    reference = max(
        (
            parsed
            for rec in event_facts.values()
            if (parsed := _parse_event_time(str(rec.get("last_event_time", ""))))
            is not None
        ),
        default=None,
    )
    if settings.shadow_agent_max_age_days > 0 and reference is not None:
        cutoff = reference - timedelta(days=settings.shadow_agent_max_age_days)
        aged_out = sorted(
            aid
            for aid, rec in event_facts.items()
            if aid not in known
            and (seen_at := _parse_event_time(str(rec.get("last_event_time", ""))))
            is not None
            and seen_at < cutoff
        )
        for aid in aged_out:
            del event_facts[aid]
        if aged_out:
            log.warning(
                "shadow_agents_aged_out",
                count=len(aged_out),
                agent_ids=aged_out,
                max_age_days=settings.shadow_agent_max_age_days,
            )
    cap = settings.events_observed_max_agents
    if cap > 0 and len(event_facts) > cap:
        evictable = sorted(
            (aid for aid in event_facts if aid not in known),
            key=lambda aid: (str(event_facts[aid].get("last_event_time", "")), aid),
        )
        evicted = evictable[: max(len(event_facts) - cap, 0)]
        for aid in evicted:
            del event_facts[aid]
        if evicted:
            # Explicit marker, never a silent trim (audit 2A2): the counter is
            # cumulative and surfaces in the report coverage block.
            marker = store.get_meta_json(EVENTS_TRUNCATED_META) or {}
            marker["evicted_total"] = int(marker.get("evicted_total", 0)) + len(evicted)
            marker["last_eviction_count"] = len(evicted)
            marker["max_agents"] = cap
            store.set_meta_json(EVENTS_TRUNCATED_META, marker)
            log.warning(
                "events_observed_truncated",
                evicted=len(evicted),
                cap=cap,
            )
    store.set_meta_json(EVENTS_OBSERVED_META, event_facts)

    # Project the accumulated observations against the CURRENT inventory. Shadow
    # = ever seen in events but absent from the inventory; it clears by itself
    # once the agent is registered (appears in `known`). The model/enforcement
    # kind checks run here (projection time) against the current graph.
    shadow: set[str] = {
        aid for aid, rec in event_facts.items() if rec.get("seen") and aid not in known
    }
    unattested: set[str] = {
        aid for aid, rec in event_facts.items() if aid in known and rec.get("unattested")
    }
    last_seen: dict[str, str] = {
        aid: str(rec["last_seen"])
        for aid, rec in event_facts.items()
        if aid in known and rec.get("last_seen")
    }
    observed_models: dict[str, dict[str, str]] = {}
    observed_routing: dict[str, set[str]] = {}
    for aid, rec in event_facts.items():
        if aid not in known:
            continue
        models = {
            m: str(t)
            for m, t in (rec.get("models") or {}).items()
            if kinds.get(m) == "Model"
        }
        if models:
            observed_models[aid] = models
        routing = {
            e for e in (rec.get("routing") or []) if kinds.get(e) == "EnforcementPoint"
        }
        if routing:
            observed_routing[aid] = routing

    if shadow:
        log.warning("shadow_agents_observed", count=len(shadow), agent_ids=sorted(shadow))
    store.set_meta_json(SHADOW_AGENTS_META, sorted(shadow))
    if unattested:
        log.warning(
            "unattested_declarations_observed",
            count=len(unattested),
            agent_ids=sorted(unattested),
        )
    store.set_meta_json(UNATTESTED_DECLARATIONS_META, sorted(unattested))

    derived_uses_model: list[tuple[str, str]] = []
    for agent_id in sorted(last_seen):
        doc = docs[agent_id]
        current = str(doc.get("last_seen") or "")
        if last_seen[agent_id] > current:
            doc["last_seen"] = last_seen[agent_id]
            provenance.append(
                ProvenanceRow(
                    asset_id=agent_id,
                    attr="last_seen",
                    collector=DERIVE_COLLECTOR,
                    collected_at=last_seen[agent_id],
                    raw_ref=EVENTS_RAW_REF,
                    trust_class="attested",
                )
            )

    existing_pairs = {
        (edge.src, edge.dst) for edge in store.list_edges(type="uses_model")
    }
    for agent_id in sorted(observed_models):
        for model_id in sorted(observed_models[agent_id]):
            doc_edges = docs[agent_id].setdefault("edges", {})
            uses = set(doc_edges.get("uses_model") or [])
            uses.add(model_id)
            doc_edges["uses_model"] = sorted(uses)
            if (agent_id, model_id) not in existing_pairs:
                derived_uses_model.append((agent_id, model_id))
                derive_edges.append(
                    EdgeRow(
                        src=agent_id,
                        type="uses_model",
                        dst=model_id,
                        source_collector=DERIVE_COLLECTOR,
                        attrs=None,
                        collected_at=observed_models[agent_id][model_id],
                    )
                )

    for agent_id in sorted(observed_routing):
        block = derived_blocks.setdefault(agent_id, {})
        observed = sorted(observed_routing[agent_id])
        block["routed_via_observed"] = observed
        declared = (docs[agent_id].get("edges") or {}).get("routed_via")
        if isinstance(declared, str):
            block["routed_via_confirmed"] = declared in observed

    # ---- data classification over reads/writes, propagated along delegates_to
    data_edges = [
        edge for edge in store.list_edges() if edge.type in ("reads", "writes")
    ]
    direct: dict[str, set[str]] = {}
    for edge in data_edges:
        if edge.src not in known:
            continue
        target = docs.get(edge.dst)
        if target is None or target.get("kind") != "DataStore":
            continue
        classification = target.get("classification")
        if isinstance(classification, str):
            direct.setdefault(edge.src, set()).add(classification)

    delegation = store.list_edges(type="delegates_to")
    successors: dict[str, set[str]] = {}
    for edge in delegation:
        successors.setdefault(edge.src, set()).add(edge.dst)

    # Transitive closure (cycle-safe BFS), deterministic order.
    closure: dict[str, set[str]] = {}
    for src in sorted(successors):
        reached: set[str] = set()
        frontier = list(successors[src])
        while frontier:
            node = frontier.pop()
            if node in reached or node == src:
                continue
            reached.add(node)
            frontier.extend(successors.get(node, ()))
        closure[src] = reached

    closure_edges: list[tuple[str, str]] = []
    for src in sorted(closure):
        if src not in known:
            continue
        block = derived_blocks.setdefault(src, {})
        block["delegates_to_closure"] = sorted(closure[src])
        for dst in sorted(closure[src]):
            closure_edges.append((src, dst))
            derive_edges.append(
                EdgeRow(
                    src=src,
                    type="delegates_to_closure",
                    dst=dst,
                    source_collector=DERIVE_COLLECTOR,
                    attrs=None,
                    collected_at="",
                )
            )

    # The delegate handles the delegator's data: propagate forward.
    effective: dict[str, set[str]] = {
        urn: set(values) for urn, values in direct.items()
    }
    for src, reached in closure.items():
        for dst in reached:
            if dst in known and src in direct:
                effective.setdefault(dst, set()).update(direct[src])

    for agent_id in sorted(effective):
        if kinds.get(agent_id) != "Agent" or not effective[agent_id]:
            continue
        block = derived_blocks.setdefault(agent_id, {})
        classifications = sorted(effective[agent_id], key=_classification_sort_key)
        block["data_classifications"] = classifications
        block["max_data_classification"] = classifications[-1]

    # ---- persist ---------------------------------------------------------------
    for urn, block in sorted(derived_blocks.items()):
        docs[urn]["x-derived"] = block
        provenance.append(
            ProvenanceRow(
                asset_id=urn,
                attr="x-derived",
                collector=DERIVE_COLLECTOR,
                collected_at=last_seen.get(urn, ""),
                raw_ref=EVENTS_RAW_REF,
                trust_class="attested",
            )
        )
    store.replace_collector_edges(DERIVE_COLLECTOR, derive_edges)
    for urn in sorted(docs):
        store.save_merged_doc(docs[urn], source_collector=primary[urn])
    if provenance:
        store.set_provenance(provenance)

    graph_hash = store.compute_graph_hash()
    store.set_meta(GRAPH_HASH_META, graph_hash)
    return DeriveResult(
        shadow_agent_ids=tuple(sorted(shadow)),
        derived_uses_model=tuple(derived_uses_model),
        closure_edges=tuple(closure_edges),
        graph_hash=graph_hash,
    )
