# Tri-state tests for EGRESS-002 over the shared synthetic fixtures
# (policies/v0.1/fixtures/egress_002.yaml). The unknown test is the INV-02
# adversarial case: a null decisive attribute must yield "unknown", never
# "fail", and must carry its unknown_if justification in the evidence.
package agentspm.controls.egress_002_test

import rego.v1

import data.agentspm.controls.egress_002 as ctrl
import data.fixtures as fx

test_egress_002_pass if {
	fs := ctrl.findings with data.assets as fx.egress_002.pass_case.assets
		with data.scan as fx.scan
		with data.config as fx.config
	count(fs) == 1
	some f in fs
	f.control_id == "EGRESS-002"
	f.severity == "medium"
	f.subject_id == "agentspm:agent:contoso:fx-egress002-pass"
	f.result == "pass"
}

test_egress_002_fail if {
	fs := ctrl.findings with data.assets as fx.egress_002.fail_case.assets
		with data.scan as fx.scan
		with data.config as fx.config
	count(fs) == 1
	some f in fs
	f.control_id == "EGRESS-002"
	f.severity == "medium"
	f.subject_id == "agentspm:agent:contoso:fx-egress002-fail"
	f.result == "fail"
}

test_egress_002_unknown if {
	fs := ctrl.findings with data.assets as fx.egress_002.unknown_case.assets
		with data.scan as fx.scan
		with data.config as fx.config
	count(fs) == 1
	some f in fs
	f.control_id == "EGRESS-002"
	f.severity == "medium"
	f.subject_id == "agentspm:agent:contoso:fx-egress002-unknown"
	f.result == "unknown"
	count(f.evidence.unknown_if) > 0
}
