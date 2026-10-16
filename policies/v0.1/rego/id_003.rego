# ID-003 — Consumer entitlements reviewed within the last 12 months
# (severity: medium).
# Fail: entitlement_review_at is known and older than 365 days.
# Unknown: entitlement_review_at not collected, or the scan reference clock is
# missing.
# Scope: all Consumers.
package agentspm.controls.id_003

import rego.v1

import data.agentspm.lib

control_id := "ID-003"

severity := "medium"

review_after_days := 365

review_at(asset) := lib.attr(asset, "entitlement_review_at")

subjects contains asset if {
	some asset in data.assets
	asset.kind == "Consumer"
	lib.provenanced(asset)
}

in_scope(_) := true

default review_unknown(_) := false

review_unknown(asset) if review_at(asset) == null

default clock_missing := false

clock_missing if not lib.has_clock

unknown_reasons(asset) := [reason |
	some [reason, triggered] in [
		["Consumer.entitlement_review_at is null: review date was not collected", review_unknown(asset)],
		["scan reference clock (data.scan.evaluated_at) is missing", clock_missing],
	]
	triggered
]

default violation(_) := false

violation(asset) if {
	reviewed := review_at(asset)
	reviewed != null
	lib.has_clock
	lib.days_since(reviewed) > review_after_days
}

findings contains f if {
	some asset in subjects
	in_scope(asset)
	reasons := unknown_reasons(asset)
	result := lib.verdict(violation(asset), reasons)
	evidence := lib.with_unknown(
		{
			"entitlement_review_at": review_at(asset),
			"review_after_days": review_after_days,
		},
		reasons,
	)
	f := lib.finding(control_id, severity, asset, result, evidence)
}
