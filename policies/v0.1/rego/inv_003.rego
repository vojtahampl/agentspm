# INV-003 — Stale agent is retired (severity: low).
# Fail: last_seen is older than 90 days while lifecycle is known and not
# "retired".
# Unknown: last_seen or lifecycle not collected, or the scan reference clock
# (data.scan.evaluated_at) is missing.
# Scope: Agents not known to be retired.
package agentspm.controls.inv_003

import rego.v1

import data.agentspm.lib

control_id := "INV-003"

severity := "low"

stale_after_days := 90

lifecycle(asset) := lib.attr(asset, "lifecycle")

last_seen(asset) := lib.attr(asset, "last_seen")

subjects contains asset if {
	some asset in data.assets
	asset.kind == "Agent"
	lib.provenanced(asset)
}

in_scope(asset) if lifecycle(asset) != "retired"

default lifecycle_unknown(_) := false

lifecycle_unknown(asset) if lifecycle(asset) == null

default last_seen_unknown(_) := false

last_seen_unknown(asset) if last_seen(asset) == null

default clock_missing := false

clock_missing if not lib.has_clock

unknown_reasons(asset) := [reason |
	some [reason, triggered] in [
		["Agent.lifecycle is null: cannot decide whether the agent is retired", lifecycle_unknown(asset)],
		["Agent.last_seen is null: activity was not collected", last_seen_unknown(asset)],
		["scan reference clock (data.scan.evaluated_at) is missing", clock_missing],
	]
	triggered
]

default violation(_) := false

violation(asset) if {
	lifecycle(asset) != null
	lifecycle(asset) != "retired"
	seen := last_seen(asset)
	seen != null
	lib.has_clock
	lib.days_since(seen) > stale_after_days
}

findings contains f if {
	some asset in subjects
	in_scope(asset)
	reasons := unknown_reasons(asset)
	result := lib.verdict(violation(asset), reasons)
	evidence := lib.with_unknown(
		{
			"lifecycle": lifecycle(asset),
			"last_seen": last_seen(asset),
			"stale_after_days": stale_after_days,
		},
		reasons,
	)
	f := lib.finding(control_id, severity, asset, result, evidence)
}
