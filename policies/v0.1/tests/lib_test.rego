# Cross-cutting adversarial tests: mandatory provenance (AK-02), scan metadata
# guard, config-driven branches, and the main aggregation entry point.
package agentspm.lib_test

import rego.v1

import data.agentspm.controls.egress_002
import data.agentspm.controls.inv_001
import data.agentspm.controls.sc_001
import data.agentspm.main
import data.fixtures as fx

# An asset without provenance is never a subject: no finding is emitted
# (findings.schema.json requires source.*; the guard lives in lib.provenanced).
test_no_provenance_no_finding if {
	asset := {
		"kind": "Agent",
		"id": "agentspm:agent:contoso:fx-lib-no-provenance",
		"schema_version": "0.1",
		"lifecycle": "prod",
		"owner": "",
	}
	fs := inv_001.findings with data.assets as {asset.id: asset}
		with data.scan as fx.scan
	count(fs) == 0
}

# Without scan metadata no schema-valid finding can be constructed; the set is
# empty and the evaluate stage must treat that as a hard error (main.ready).
test_no_scan_metadata_no_findings if {
	fs := inv_001.findings with data.assets as fx.inv_001.pass_case.assets
		with data.scan as {}
	count(fs) == 0
}

test_ready_requires_scan_metadata if {
	main.ready with data.scan as fx.scan
	not main.ready with data.scan as {}
}

# EGRESS-002: a known sink that is NOT on a configured audit_sink_allowlist is
# a provable violation ("sink outside the SIEM").
test_egress_002_fail_sink_outside_allowlist if {
	asset := {
		"kind": "Agent",
		"id": "agentspm:agent:contoso:fx-egress002-offlist",
		"schema_version": "0.1",
		"lifecycle": "prod",
		"controls": {"audit_sink": "local-file"},
		"source": {
			"collector": "gateway",
			"collected_at": "2026-10-15T17:20:00Z",
			"raw_ref": "inventory/agents/fx-egress002-offlist",
			"trust_class": "attested",
		},
	}
	fs := egress_002.findings with data.assets as {asset.id: asset}
		with data.scan as fx.scan
		with data.config as fx.config
	count(fs) == 1
	some f in fs
	f.result == "fail"
}

# SC-001: with no registry allowlist configured, registry origin cannot be
# judged -> unknown (INV-02), never a silent pass.
test_sc_001_unknown_without_allowlist if {
	fs := sc_001.findings with data.assets as fx.sc_001.pass_case.assets
		with data.scan as fx.scan
		with data.config as {}
	count(fs) == 1
	some f in fs
	f.result == "unknown"
	count(f.evidence.unknown_if) > 0
}

# The aggregation entry point surfaces findings from every control package and
# only ever emits tri-state results.
test_main_aggregates_across_controls if {
	assets := object.union(fx.inv_001.pass_case.assets, fx.sc_001.pass_case.assets)
	fs := main.findings with data.assets as assets
		with data.scan as fx.scan
		with data.config as fx.config
	control_ids := {f.control_id | some f in fs}
	count(control_ids) >= 5
	every f in fs {
		f.result in {"pass", "fail", "unknown"}
	}
}
