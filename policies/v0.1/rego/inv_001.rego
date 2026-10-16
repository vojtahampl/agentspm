# INV-001 — Production agent has a named owner (severity: high).
# Fail: a production agent whose owner is positively known to be absent ("").
# Unknown: lifecycle or owner not collected (null).
# Scope: Agents in prod (and Agents whose lifecycle is unknown).
# Note: the owner-is-active-in-IdP correlation is a derive-stage concern and is
# out of scope for v0.1 rego (documented in controls.yaml).
package agentspm.controls.inv_001

import rego.v1

import data.agentspm.lib

control_id := "INV-001"

severity := "high"

lifecycle(asset) := lib.attr(asset, "lifecycle")

owner(asset) := lib.attr(asset, "owner")

subjects contains asset if {
	some asset in data.assets
	asset.kind == "Agent"
	lib.provenanced(asset)
}

in_scope(asset) if lifecycle(asset) == "prod"

in_scope(asset) if lifecycle(asset) == null

default lifecycle_unknown(_) := false

lifecycle_unknown(asset) if lifecycle(asset) == null

default owner_unknown(_) := false

owner_unknown(asset) if {
	lifecycle(asset) == "prod"
	owner(asset) == null
}

unknown_reasons(asset) := [reason |
	some [reason, triggered] in [
		["Agent.lifecycle is null: cannot decide whether the agent is in production", lifecycle_unknown(asset)],
		["Agent.owner is null: ownership was not collected", owner_unknown(asset)],
	]
	triggered
]

default violation(_) := false

# Provable only from known data: the collector positively reported no owner.
violation(asset) if {
	lifecycle(asset) == "prod"
	lib.known_absent(owner(asset))
}

findings contains f if {
	some asset in subjects
	in_scope(asset)
	reasons := unknown_reasons(asset)
	result := lib.verdict(violation(asset), reasons)
	evidence := lib.with_unknown(
		{"lifecycle": lifecycle(asset), "owner": owner(asset)},
		reasons,
	)
	f := lib.finding(control_id, severity, asset, result, evidence)
}
