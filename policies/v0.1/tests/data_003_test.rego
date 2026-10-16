# Tri-state tests for DATA-003 over the shared synthetic fixtures
# (policies/v0.1/fixtures/data_003.yaml). The unknown test is the INV-02
# adversarial case: a null decisive attribute must yield "unknown", never
# "fail", and must carry its unknown_if justification in the evidence.
package agentspm.controls.data_003_test

import rego.v1

import data.agentspm.controls.data_003 as ctrl
import data.fixtures as fx

test_data_003_pass if {
	fs := ctrl.findings with data.assets as fx.data_003.pass_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "DATA-003"
	f.severity == "medium"
	f.subject_id == "agentspm:datastore:contoso:fx-data003-pass"
	f.result == "pass"
}

test_data_003_fail if {
	fs := ctrl.findings with data.assets as fx.data_003.fail_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "DATA-003"
	f.severity == "medium"
	f.subject_id == "agentspm:datastore:contoso:fx-data003-fail"
	f.result == "fail"
}

test_data_003_unknown if {
	fs := ctrl.findings with data.assets as fx.data_003.unknown_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "DATA-003"
	f.severity == "medium"
	f.subject_id == "agentspm:datastore:contoso:fx-data003-unknown"
	f.result == "unknown"
	count(f.evidence.unknown_if) > 0
}
