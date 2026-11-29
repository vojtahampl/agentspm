"""Runner orchestration: isolation, partial-scan semantics, registry, state."""

from __future__ import annotations

import pkgutil
import subprocess
import sys
from collections.abc import Mapping
from typing import Any

import pytest

import agentspm.collectors
from agentspm.collectors import (
    STATE_META_PREFIX,
    build_enabled_collectors,
    collector_registry,
    run_collectors,
)
from agentspm.collectors.base import CollectorConfigError, CollectResult
from agentspm.graph.merge import PARTIAL_SCAN_META, CollectorBatch, merge_batch
from agentspm.graph.store import GraphStore
from agentspm.models import ASSET_ADAPTER, AssetDocument
from agentspm.validate import DocumentValidator

from .conftest import SYNTHETIC_CLIENT_ID, SYNTHETIC_TENANT_ID


def _doc(urn: str, collector: str) -> AssetDocument:
    return ASSET_ADAPTER.validate_python(
        {
            "id": urn,
            "kind": "Tool",
            "schema_version": "0.1",
            "name": urn.rsplit(":", 1)[-1],
            "type": "mcp",
            "source": {
                "collector": collector,
                "collected_at": "2026-10-16T08:00:00Z",
                "raw_ref": f"synthetic/{urn}",
            },
        }
    )


class StubCollector:
    def __init__(
        self,
        name: str,
        result: CollectResult | None = None,
        *,
        raises: bool = False,
    ) -> None:
        self.name = name
        self._result = result
        self._raises = raises
        self.seen_state: list[Mapping[str, Any] | None] = []

    def collect(self, state: Mapping[str, Any] | None = None) -> CollectResult:
        self.seen_state.append(state)
        if self._raises:
            raise RuntimeError("synthetic collector crash")
        assert self._result is not None
        return self._result


def test_one_failing_collector_does_not_stop_the_others(store: GraphStore) -> None:
    # Pre-seed a previous snapshot for the collector that will crash.
    previous = _doc("agentspm:tool:contoso:previous-snapshot", "boom")
    merge_batch(store, CollectorBatch(collector="boom", documents=(previous,)))

    failing = StubCollector("boom", raises=True)
    ok_doc = _doc("agentspm:tool:contoso:fresh-tool", "ok")
    ok = StubCollector(
        "ok", CollectResult(collector="ok", documents=(ok_doc,), complete=True)
    )
    outcomes = run_collectors(store, [failing, ok])

    assert [outcome.status for outcome in outcomes] == ["failed", "merged"]
    # the crashed collector's previous snapshot is untouched (partial scan)
    assert store.get_asset("agentspm:tool:contoso:previous-snapshot") is not None
    markers = store.get_meta_json(PARTIAL_SCAN_META)
    assert "boom" in markers and "RuntimeError" in markers["boom"]["reason"]
    # the healthy collector still merged its batch
    assert store.get_asset("agentspm:tool:contoso:fresh-tool") is not None


def test_partial_result_keeps_previous_snapshot(store: GraphStore) -> None:
    doc = _doc("agentspm:tool:contoso:stable-tool", "flaky")
    merge_batch(store, CollectorBatch(collector="flaky", documents=(doc,)))

    partial = StubCollector(
        "flaky",
        CollectResult(collector="flaky", complete=False, reason="throttled"),
    )
    outcomes = run_collectors(store, [partial])
    assert outcomes[0].status == "partial"
    assert store.get_asset("agentspm:tool:contoso:stable-tool") is not None
    markers = store.get_meta_json(PARTIAL_SCAN_META)
    assert markers["flaky"]["reason"] == "throttled"


def test_unchanged_result_skips_merge_and_keeps_snapshot(store: GraphStore) -> None:
    doc = _doc("agentspm:tool:contoso:cached-tool", "gw")
    merge_batch(store, CollectorBatch(collector="gw", documents=(doc,)))

    unchanged = StubCollector(
        "gw",
        CollectResult(
            collector="gw", unchanged=True, state={"inventory_etag": '"abc"'}
        ),
    )
    outcomes = run_collectors(store, [unchanged])
    assert outcomes[0].status == "unchanged"
    assert outcomes[0].merge is None  # merge skipped entirely
    assert store.get_asset("agentspm:tool:contoso:cached-tool") is not None


def test_2a3_unchanged_scan_with_verified_at_refreshes_collected_at(
    store: GraphStore,
) -> None:
    """Acceptance 2A3(b): a scan that came back `unchanged` refreshes the
    collector's `collected_at` — the source re-attested the snapshot as
    current, so its freshness is the verification time, not the last fetch."""
    doc = _doc("agentspm:tool:contoso:cached-tool", "gw")
    merge_batch(store, CollectorBatch(collector="gw", documents=(doc,)))
    hash_before = store.compute_graph_hash()

    verified_at = "2026-11-29T09:00:00Z"
    unchanged = StubCollector(
        "gw",
        CollectResult(collector="gw", unchanged=True, verified_at=verified_at),
    )
    outcomes = run_collectors(store, [unchanged])
    assert outcomes[0].status == "unchanged"

    urn = "agentspm:tool:contoso:cached-tool"
    contribution = store.contributions_for(urn)[0]
    assert contribution.collected_at == verified_at
    asset_row = next(row for row in store.list_asset_rows() if row.id == urn)
    assert asset_row.collected_at == verified_at
    merged = store.get_asset(urn)
    assert merged is not None and merged["source"]["collected_at"] == verified_at
    assert all(
        row.collected_at == verified_at for row in store.provenance_for(urn)
    )
    # timestamps are excluded from the canonical hash: refresh is not "change"
    assert store.compute_graph_hash() == hash_before


def test_2a3_unchanged_scan_without_verified_at_keeps_old_collected_at(
    store: GraphStore,
) -> None:
    doc = _doc("agentspm:tool:contoso:cached-tool", "gw")
    merge_batch(store, CollectorBatch(collector="gw", documents=(doc,)))
    unchanged = StubCollector("gw", CollectResult(collector="gw", unchanged=True))
    run_collectors(store, [unchanged])
    contribution = store.contributions_for("agentspm:tool:contoso:cached-tool")[0]
    assert contribution.collected_at == "2026-10-16T08:00:00Z"


def test_state_is_persisted_and_handed_back(store: GraphStore) -> None:
    first = StubCollector(
        "statey",
        CollectResult(collector="statey", documents=(), state={"cursor": "c-1"}),
    )
    run_collectors(store, [first])
    assert store.get_meta_json(STATE_META_PREFIX + "statey") == {"cursor": "c-1"}

    second = StubCollector(
        "statey", CollectResult(collector="statey", documents=())
    )
    run_collectors(store, [second])
    assert second.seen_state == [{"cursor": "c-1"}]


def test_2a12_state_is_not_persisted_when_the_merge_fails(
    store: GraphStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """State saved before a failing merge would skip data forever (audit 2A12).

    A crash between the state write and the merge used to leave the new
    ETag/cursor in meta while the batch never landed: the next scan would
    resume past documents the store never saw. State must land only after
    the merge did.
    """

    def exploding_merge(*args: object, **kwargs: object) -> None:
        raise RuntimeError("synthetic merge crash")

    monkeypatch.setattr(agentspm.collectors, "merge_batch", exploding_merge)
    doc = _doc("agentspm:tool:contoso:atomicity-probe", "atomic")
    collector = StubCollector(
        "atomic",
        CollectResult(
            collector="atomic", documents=(doc,), state={"etag": "e-2"}
        ),
    )
    with pytest.raises(RuntimeError, match="synthetic merge crash"):
        run_collectors(store, [collector])
    assert store.get_meta_json(STATE_META_PREFIX + "atomic") is None


def test_2a12_unchanged_result_still_persists_state(store: GraphStore) -> None:
    """Moving the state write behind the merge must not drop it on 304 paths."""
    collector = StubCollector(
        "statey-304",
        CollectResult(
            collector="statey-304",
            documents=(),
            unchanged=True,
            state={"etag": "e-304"},
        ),
    )
    run_collectors(store, [collector])
    assert store.get_meta_json(STATE_META_PREFIX + "statey-304") == {"etag": "e-304"}


def test_registry_knows_every_shipped_collector() -> None:
    registry = collector_registry()
    assert {
        "entra",
        "entra-agent-id",
        "gateway",
        "gitrepo",
        "mock-gateway",
        "power-platform",
    } <= set(registry)


def test_package_import_alone_registers_every_collector_module() -> None:
    """Importing ``agentspm.collectors`` must populate the whole registry.

    Runs in a fresh interpreter: inside pytest the registry is already
    polluted by test modules importing collectors directly, which is exactly
    how a missing registration import in ``__init__`` stays invisible
    (power-platform regression, 2026-11-28). Collector modules follow the
    ``module_name`` -> ``module-name`` naming convention.
    """
    modules = [
        module.name
        for module in pkgutil.iter_modules(agentspm.collectors.__path__)
        if module.name != "base"
    ]
    expected = sorted(name.replace("_", "-") for name in modules)
    script = (
        "from agentspm.collectors import collector_registry; "
        "print('\\n'.join(sorted(collector_registry())))"
    )
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=True
    )
    assert result.stdout.split() == expected


def test_build_enabled_collectors_skips_unknown_and_disabled() -> None:
    config = {
        "collectors": {
            "entra": {
                "enabled": True,
                "tenant_id": SYNTHETIC_TENANT_ID,
                "client_id": SYNTHETIC_CLIENT_ID,
                "org": "contoso",
            },
            "gitrepo": {"enabled": False},
            "someday-idp": {"enabled": True},  # unknown never fails the scan
        }
    }
    collectors = build_enabled_collectors(config, {})
    assert [collector.name for collector in collectors] == ["entra"]


def test_build_enabled_collectors_misconfiguration_is_loud() -> None:
    config = {"collectors": {"entra": {"enabled": True}}}  # tenant/client missing
    with pytest.raises(CollectorConfigError, match="tenant_id"):
        build_enabled_collectors(config, {})


def test_collector_documents_pass_schema_and_merge(store: GraphStore) -> None:
    # Any document a collector emits must be schema-valid; the runner feeds
    # it straight into merge. Round-trip one through the validator to prove
    # the two contracts stay aligned.
    validator = DocumentValidator()
    doc = _doc("agentspm:tool:contoso:roundtrip-tool", "stub")
    dumped = doc.model_dump(mode="json", exclude_unset=True)
    assert validator.validate_asset(dumped, collector="stub", raw_ref="x") is not None
    stub = StubCollector(
        "stub", CollectResult(collector="stub", documents=(doc,), complete=True)
    )
    outcomes = run_collectors(store, [stub])
    assert outcomes[0].merge is not None and outcomes[0].merge.replaced
    assert store.get_asset("agentspm:tool:contoso:roundtrip-tool") is not None
