# Tri-state tests for DATA-002 over the shared synthetic fixtures
# (policies/v0.1/fixtures/data_002.yaml). The unknown test is the INV-02
# adversarial case: a null decisive attribute must yield "unknown", never
# "fail", and must carry its unknown_if justification in the evidence.
package agentspm.controls.data_002_test

import rego.v1

import data.agentspm.controls.data_002 as ctrl
import data.fixtures as fx

test_data_002_pass if {
	fs := ctrl.findings with data.assets as fx.data_002.pass_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "DATA-002"
	f.severity == "high"
	f.subject_id == "agentspm:agent:contoso:fx-data002-pass"
	f.result == "pass"
}

test_data_002_fail if {
	fs := ctrl.findings with data.assets as fx.data_002.fail_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "DATA-002"
	f.severity == "high"
	f.subject_id == "agentspm:agent:contoso:fx-data002-fail"
	f.result == "fail"
}

test_data_002_unknown if {
	fs := ctrl.findings with data.assets as fx.data_002.unknown_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "DATA-002"
	f.severity == "high"
	f.subject_id == "agentspm:agent:contoso:fx-data002-unknown"
	f.result == "unknown"
	count(f.evidence.unknown_if) > 0
}
