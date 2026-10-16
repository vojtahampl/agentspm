# agentspm policy pack v0.1 — aggregation entry point.
# The evaluate stage queries data.agentspm.main.findings after asserting
# data.agentspm.main.ready (scan metadata present). Without scan metadata no
# control can construct a schema-valid finding, so the set would be empty —
# evaluate treats that as a hard error, never as a clean result.
package agentspm.main

import rego.v1

ready if {
	is_string(data.scan.scan_id)
	count(data.scan.scan_id) > 0
	is_string(data.scan.policy_pack_version)
	count(data.scan.policy_pack_version) > 0
	is_string(data.scan.evaluated_at)
}

findings contains f if {
	some name, _ in data.agentspm.controls
	some f in data.agentspm.controls[name].findings
}
