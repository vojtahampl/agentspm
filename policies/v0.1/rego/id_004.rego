# ID-004 — Agent credentials are rotated (severity: medium; 04/SR-09).
# rotation_days = days since the identity credential was last rotated or
# issued. The 180-day threshold follows the SEC-D3 integration guidance
# (credential expiry <= 180 days for the collector's own app registration).
# Fail: rotation_days is known and greater than 180.
# Unknown: rotation_days not collected.
# Scope: all Identities.
package agentspm.controls.id_004

import rego.v1

import data.agentspm.lib

control_id := "ID-004"

severity := "medium"

max_rotation_days := 180

rotation_days(asset) := lib.attr(asset, "rotation_days")

credential_type(asset) := lib.attr(asset, "credential_type")

subjects contains asset if {
	some asset in data.assets
	asset.kind == "Identity"
	lib.provenanced(asset)
}

in_scope(_) := true

default rotation_unknown(_) := false

rotation_unknown(asset) if rotation_days(asset) == null

unknown_reasons(asset) := [reason |
	some [reason, triggered] in [
		["Identity.rotation_days is null: credential age was not collected", rotation_unknown(asset)],
	]
	triggered
]

default violation(_) := false

violation(asset) if {
	age := rotation_days(asset)
	age != null
	age > max_rotation_days
}

findings contains f if {
	some asset in subjects
	in_scope(asset)
	reasons := unknown_reasons(asset)
	result := lib.verdict(violation(asset), reasons)
	evidence := lib.with_unknown(
		{
			"credential_type": credential_type(asset),
			"rotation_days": rotation_days(asset),
			"max_rotation_days": max_rotation_days,
		},
		reasons,
	)
	f := lib.finding(control_id, severity, asset, result, evidence)
}
