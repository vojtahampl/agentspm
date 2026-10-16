# Tri-state tests for ID-003 over the shared synthetic fixtures
# (policies/v0.1/fixtures/id_003.yaml). The unknown test is the INV-02
# adversarial case: a null decisive attribute must yield "unknown", never
# "fail", and must carry its unknown_if justification in the evidence.
package agentspm.controls.id_003_test

import rego.v1

import data.agentspm.controls.id_003 as ctrl
import data.fixtures as fx

test_id_003_pass if {
	fs := ctrl.findings with data.assets as fx.id_003.pass_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "ID-003"
	f.severity == "medium"
	f.subject_id == "agentspm:consumer:contoso:fx-id003-pass"
	f.result == "pass"
}

test_id_003_fail if {
	fs := ctrl.findings with data.assets as fx.id_003.fail_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "ID-003"
	f.severity == "medium"
	f.subject_id == "agentspm:consumer:contoso:fx-id003-fail"
	f.result == "fail"
}

test_id_003_unknown if {
	fs := ctrl.findings with data.assets as fx.id_003.unknown_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "ID-003"
	f.severity == "medium"
	f.subject_id == "agentspm:consumer:contoso:fx-id003-unknown"
	f.result == "unknown"
	count(f.evidence.unknown_if) > 0
}
