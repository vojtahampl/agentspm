# Tri-state tests for INV-001 over the shared synthetic fixtures
# (policies/v0.1/fixtures/inv_001.yaml). The unknown test is the INV-02
# adversarial case: a null decisive attribute must yield "unknown", never
# "fail", and must carry its unknown_if justification in the evidence.
package agentspm.controls.inv_001_test

import rego.v1

import data.agentspm.controls.inv_001 as ctrl
import data.fixtures as fx

test_inv_001_pass if {
	fs := ctrl.findings with data.assets as fx.inv_001.pass_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "INV-001"
	f.severity == "high"
	f.subject_id == "agentspm:agent:contoso:fx-inv001-pass"
	f.result == "pass"
}

test_inv_001_fail if {
	fs := ctrl.findings with data.assets as fx.inv_001.fail_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "INV-001"
	f.severity == "high"
	f.subject_id == "agentspm:agent:contoso:fx-inv001-fail"
	f.result == "fail"
}

test_inv_001_unknown if {
	fs := ctrl.findings with data.assets as fx.inv_001.unknown_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "INV-001"
	f.severity == "high"
	f.subject_id == "agentspm:agent:contoso:fx-inv001-unknown"
	f.result == "unknown"
	count(f.evidence.unknown_if) > 0
}
