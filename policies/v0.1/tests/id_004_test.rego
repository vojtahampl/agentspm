# Tri-state tests for ID-004 over the shared synthetic fixtures
# (policies/v0.1/fixtures/id_004.yaml). The unknown test is the INV-02
# adversarial case: a null decisive attribute must yield "unknown", never
# "fail", and must carry its unknown_if justification in the evidence.
package agentspm.controls.id_004_test

import rego.v1

import data.agentspm.controls.id_004 as ctrl
import data.fixtures as fx

test_id_004_pass if {
	fs := ctrl.findings with data.assets as fx.id_004.pass_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "ID-004"
	f.severity == "medium"
	f.subject_id == "agentspm:identity:contoso:fx-id004-pass-sp"
	f.result == "pass"
}

test_id_004_fail if {
	fs := ctrl.findings with data.assets as fx.id_004.fail_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "ID-004"
	f.severity == "medium"
	f.subject_id == "agentspm:identity:contoso:fx-id004-fail-sp"
	f.result == "fail"
}

test_id_004_unknown if {
	fs := ctrl.findings with data.assets as fx.id_004.unknown_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "ID-004"
	f.severity == "medium"
	f.subject_id == "agentspm:identity:contoso:fx-id004-unknown-sp"
	f.result == "unknown"
	count(f.evidence.unknown_if) > 0
}
