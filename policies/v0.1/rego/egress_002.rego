# EGRESS-002 — Agent activity is logged to an audit sink (severity: medium).
# Fail: audit_sink is positively known to be absent (""), or — when the
# deployment configures data.config.audit_sink_allowlist — the sink is known
# and not on that allowlist ("sink outside the SIEM").
# Unknown: audit_sink not collected.
# Without a configured allowlist, v0.1 evaluates sink presence only (judging
# "outside the SIEM" needs deployment-specific configuration).
# Scope: all Agents.
package agentspm.controls.egress_002

import rego.v1

import data.agentspm.lib

control_id := "EGRESS-002"

severity := "medium"

audit_sink(asset) := lib.attr2(asset, "controls", "audit_sink")

# Optional deployment configuration; null when not configured.
default sink_allowlist := null

sink_allowlist := data.config.audit_sink_allowlist

subjects contains asset if {
	some asset in data.assets
	asset.kind == "Agent"
	lib.provenanced(asset)
}

in_scope(_) := true

default sink_unknown(_) := false

sink_unknown(asset) if audit_sink(asset) == null

unknown_reasons(asset) := [reason |
	some [reason, triggered] in [
		["Agent.controls.audit_sink is null: audit posture was not collected", sink_unknown(asset)],
	]
	triggered
]

default violation(_) := false

violation(asset) if lib.known_absent(audit_sink(asset))

violation(asset) if {
	sink := audit_sink(asset)
	lib.present(sink)
	sink_allowlist != null
	not sink in sink_allowlist
}

findings contains f if {
	some asset in subjects
	in_scope(asset)
	reasons := unknown_reasons(asset)
	result := lib.verdict(violation(asset), reasons)
	evidence := lib.with_unknown(
		{
			"audit_sink": audit_sink(asset),
			"audit_sink_allowlist": sink_allowlist,
		},
		reasons,
	)
	f := lib.finding(control_id, severity, asset, result, evidence)
}
