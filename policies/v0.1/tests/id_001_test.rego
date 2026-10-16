# Tri-state tests for ID-001 over the shared synthetic fixtures
# (policies/v0.1/fixtures/id_001.yaml). The unknown test is the INV-02
# adversarial case: a null decisive attribute must yield "unknown", never
# "fail", and must carry its unknown_if justification in the evidence.
package agentspm.controls.id_001_test

import rego.v1

import data.agentspm.controls.id_001 as ctrl
import data.fixtures as fx

test_id_001_pass if {
	fs := ctrl.findings with data.assets as fx.id_001.pass_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "ID-001"
	f.severity == "high"
	f.subject_id == "agentspm:agent:contoso:fx-id001-pass"
	f.result == "pass"
}

test_id_001_fail if {
	fs := ctrl.findings with data.assets as fx.id_001.fail_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "ID-001"
	f.severity == "high"
	f.subject_id == "agentspm:agent:contoso:fx-id001-fail"
	f.result == "fail"
}

test_id_001_unknown if {
	fs := ctrl.findings with data.assets as fx.id_001.unknown_case.assets
		with data.scan as fx.scan
	count(fs) == 1
	some f in fs
	f.control_id == "ID-001"
	f.severity == "high"
	f.subject_id == "agentspm:agent:contoso:fx-id001-unknown"
	f.result == "unknown"
	count(f.evidence.unknown_if) > 0
}
