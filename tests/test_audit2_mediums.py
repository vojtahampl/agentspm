"""Audit-2 medium regressions: 2A6 (epoch re-anchor deadlock) and 2A7 (pack
hash coverage). Synthetic data only; no network, no OPA."""
from __future__ import annotations

import json

import httpx
import pytest

from agentspm.collectors.base import HttpSettings
from agentspm.collectors.gateway import GatewayCollector, GatewaySettings
from agentspm.evaluate import policy_pack_hash
from agentspm.gwverify import EVENT_CHAIN_GENESIS, compute_record_hash


def _chain(bodies: list[dict]) -> list[dict]:
    out, prev = [], EVENT_CHAIN_GENESIS
    for body in bodies:
        rec = dict(body, prev_hash=prev)
        rec["record_hash"] = compute_record_hash(prev, rec)
        out.append(rec)
        prev = rec["record_hash"]
    return out


def _ev(i: int, t: str) -> dict:
    return {"id": f"e{i}", "time": t, "agent_id": "agentspm:agent:contoso:a",
            "decision": "allow", "attested": True}


def _collect(events: list[dict], epoch: str, state: dict | None):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/posture/inventory":
            return httpx.Response(200, json={"items": [], "next_cursor": None})
        since = request.url.params.get("since")
        lines = [e for e in events if e["time"] > since]
        return httpx.Response(
            200,
            text="".join(json.dumps(e) + "\n" for e in lines),
            headers={"X-Posture-Chain-Epoch": epoch},
        )

    collector = GatewayCollector(
        GatewaySettings(base_url="https://gw.example.com"),
        http_settings=HttpSettings(),
        transport=httpx.MockTransport(handler),
        token_provider=lambda: "t",
    )
    return collector.collect(state)


def test_2a6_empty_reanchor_does_not_deadlock():
    r1 = _collect(
        _chain([_ev(1, "2026-08-01T00:00:10Z"), _ev(2, "2026-08-01T00:00:20Z")]),
        "inst.1.0", None,
    )
    # Retention purged everything and the epoch bumped; the feed is now empty.
    r2 = _collect([], "inst.2.1", dict(r1.state))
    # The OLD tail must not survive under the NEW epoch (else permanent deadlock).
    assert not r2.state.get("events_tail_hash")
    assert r2.state.get("events_chain_epoch") == "inst.2.1"
    # Traffic resumes on a fresh chain under the same epoch — accepted, no truncation.
    r3 = _collect(_chain([_ev(3, "2026-11-28T10:00:00Z")]), "inst.2.1", dict(r2.state))
    assert not any("truncation" in w for w in r3.warnings)
    assert len(r3.events) == 1


def test_2a7_pack_hash_covers_rego_subdirectories(tmp_path):
    pack = tmp_path / "pack"
    (pack / "rego").mkdir(parents=True)
    (pack / "rego" / "a.rego").write_text("package x\n", encoding="utf-8")
    (pack / "controls.yaml").write_text("controls: []\n", encoding="utf-8")
    (pack / "capabilities.json").write_text("{}", encoding="utf-8")
    before = policy_pack_hash(pack)
    # OPA loads rego/ recursively, so a .rego in a subdirectory executes — it
    # must change the pack hash (audit 2A7).
    (pack / "rego" / "sub").mkdir()
    (pack / "rego" / "sub" / "added.rego").write_text("package y\n", encoding="utf-8")
    assert policy_pack_hash(pack) != before


def test_2a8_sarif_trust_class_uses_finding_label_not_asset_source():
    from agentspm.report.sarif import _result

    finding = {
        "id": "f1", "control_id": "INV-001", "subject_id": "agentspm:agent:x:a",
        "result": "pass", "severity": "high", "evidence": {},
        # The finding was DECIDED by a declared input; the asset's source block
        # happens to be attested. SARIF must report the decisive label (2A8).
        "trust_class": "declared", "source": {"trust_class": "attested"},
    }
    res = _result(finding, {}, {"INV-001": "Owner present"})
    assert res["properties"]["trust_class"] == "declared"


def test_2a9_build_report_refuses_findings_from_a_different_scan():
    from agentspm.graph.derive import GRAPH_HASH_META
    from agentspm.graph.store import FindingRow, GraphStore
    from agentspm.report import (
        META_POLICY_PACK_VERSION,
        META_SCAN_ID,
        META_SCAN_TIME,
        ReportError,
        build_report,
    )

    store = GraphStore()
    store.set_meta(META_SCAN_ID, "scan-2")  # a newer scan ran...
    store.set_meta(META_SCAN_TIME, "2026-11-01T00:00:00Z")
    store.set_meta(GRAPH_HASH_META, "deadbeef")
    store.set_meta(META_POLICY_PACK_VERSION, "0.1")
    with store.session() as session:
        session.add(FindingRow(
            id="f1", control_id="INV-001", subject_id="agentspm:agent:x:a",
            result="pass", severity="high", evidence="{}",
            source='{"trust_class": "attested"}',
            scan_id="scan-1",  # ...but the findings are from the previous one
            policy_pack_version="0.1",
        ))
        session.commit()
    with pytest.raises(ReportError):
        build_report(store, {}, profile="full")
