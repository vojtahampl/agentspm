# Tri-state tests for INV-002 over the shared synthetic fixtures
# (policies/v0.1/fixtures/inv_002.yaml). The unknown test is the INV-02
# adversarial case: a null decisive attribute must yield "unknown", never
# "fail", and must carry its unknown_if justification in the evidence.
package agentspm.controls.inv_002_test

import rego.v1

import data.agentspm.controls.inv_002 as ctrl
import data.fixtures as fx

test_inv_002_pass if {
	fs := ctrl.findings with data.assets as fx.inv_002.pass_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "INV-002"
	f.severity == "medium"
	f.subject_id == "agentspm:agent:contoso:fx-inv002-pass"
	f.result == "pass"
}

test_inv_002_fail if {
	fs := ctrl.findings with data.assets as fx.inv_002.fail_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "INV-002"
	f.severity == "medium"
	f.subject_id == "agentspm:agent:contoso:fx-inv002-fail"
	f.result == "fail"
}

test_inv_002_unknown if {
	fs := ctrl.findings with data.assets as fx.inv_002.unknown_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "INV-002"
	f.severity == "medium"
	f.subject_id == "agentspm:agent:contoso:fx-inv002-unknown"
	f.result == "unknown"
	count(f.evidence.unknown_if) > 0
}
