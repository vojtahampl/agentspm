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
from typing import Any

import structlog

from agentspm.graph.store import DERIVE_COLLECTOR, EdgeRow, GraphStore, ProvenanceRow

log = structlog.get_logger(__name__)

SHADOW_AGENTS_META = "shadow_agents"
UNATTESTED_DECLARATIONS_META = "unattested_declarations"
#: Accumulated event-derived facts per agent, so derive survives incremental
#: scans (events are read once; the stream advances). Audit 2A2.
EVENTS_OBSERVED_META = "events_observed"
GRAPH_HASH_META = "graph_hash"
EVENTS_RAW_REF = "posture/events"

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
    store: GraphStore, events: Sequence[Mapping[str, Any]] = ()
) -> DeriveResult:
    """Run the derive stage over the merged graph; returns what was derived."""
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
