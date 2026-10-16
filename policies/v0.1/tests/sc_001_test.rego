# Tri-state tests for SC-001 over the shared synthetic fixtures
# (policies/v0.1/fixtures/sc_001.yaml). The unknown test is the INV-02
# adversarial case: a null decisive attribute must yield "unknown", never
# "fail", and must carry its unknown_if justification in the evidence.
package agentspm.controls.sc_001_test

import rego.v1

import data.agentspm.controls.sc_001 as ctrl
import data.fixtures as fx

test_sc_001_pass if {
	fs := ctrl.findings with data.assets as fx.sc_001.pass_case.assets
		with data.scan as fx.scan
		with data.config as fx.config
	count(fs) == 1
	some f in fs
	f.control_id == "SC-001"
	f.severity == "high"
	f.subject_id == "agentspm:tool:contoso:fx-sc001-pass"
	f.result == "pass"
}

test_sc_001_fail if {
	fs := ctrl.findings with data.assets as fx.sc_001.fail_case.assets
		with data.scan as fx.scan
		with data.config as fx.config
	count(fs) == 1
	some f in fs
	f.control_id == "SC-001"
	f.severity == "high"
	f.subject_id == "agentspm:tool:contoso:fx-sc001-fail"
	f.result == "fail"
}

test_sc_001_unknown if {
	fs := ctrl.findings with data.assets as fx.sc_001.unknown_case.assets
		with data.scan as fx.scan
		with data.config as fx.config
	count(fs) == 1
	some f in fs
	f.control_id == "SC-001"
	f.severity == "high"
	f.subject_id == "agentspm:tool:contoso:fx-sc001-unknown"
	f.result == "unknown"
	count(f.evidence.unknown_if) > 0
}
