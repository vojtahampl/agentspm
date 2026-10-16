# Tri-state tests for INV-003 over the shared synthetic fixtures
# (policies/v0.1/fixtures/inv_003.yaml). The unknown test is the INV-02
# adversarial case: a null decisive attribute must yield "unknown", never
# "fail", and must carry its unknown_if justification in the evidence.
package agentspm.controls.inv_003_test

import rego.v1

import data.agentspm.controls.inv_003 as ctrl
import data.fixtures as fx

test_inv_003_pass if {
	fs := ctrl.findings with data.assets as fx.inv_003.pass_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "INV-003"
	f.severity == "low"
	f.subject_id == "agentspm:agent:contoso:fx-inv003-pass"
	f.result == "pass"
}

test_inv_003_fail if {
	fs := ctrl.findings with data.assets as fx.inv_003.fail_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "INV-003"
	f.severity == "low"
	f.subject_id == "agentspm:agent:contoso:fx-inv003-fail"
	f.result == "fail"
}

test_inv_003_unknown if {
	fs := ctrl.findings with data.assets as fx.inv_003.unknown_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "INV-003"
	f.severity == "low"
	f.subject_id == "agentspm:agent:contoso:fx-inv003-unknown"
	f.result == "unknown"
	count(f.evidence.unknown_if) > 0
}
