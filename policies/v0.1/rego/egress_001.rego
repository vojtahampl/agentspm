# EGRESS-001 — Production agents are routed via a governed enforcement point
# (severity: high).
# Fail: routed_via references an EnforcementPoint whose status is known and not
# "active".
# Unknown: lifecycle unknown, routed_via not attested/declared (null), the
# referenced enforcement point missing from the graph, or its status not
# collected. Shadow traffic detection (agents seen in gateway events without
# registration) is a derive-stage input that lands as routed_via evidence; the
# rego stays 1-hop.
# Scope: Agents in prod (and Agents whose lifecycle is unknown).
package agentspm.controls.egress_001

import rego.v1

import data.agentspm.lib

control_id := "EGRESS-001"

severity := "high"

lifecycle(asset) := lib.attr(asset, "lifecycle")

routed_via(asset) := lib.attr2(asset, "edges", "routed_via")

default enforcement_missing(_) := false

enforcement_missing(asset) if {
	routed_via(asset) != null
	not data.assets[routed_via(asset)]
}

# Total function: null when the route or the referenced enforcement point is
# unknown.
enforcement_status(asset) := lib.attr(data.assets[routed_via(asset)], "status") if {
	routed_via(asset) != null
	not enforcement_missing(asset)
}

enforcement_status(asset) := null if routed_via(asset) == null

enforcement_status(asset) := null if enforcement_missing(asset)

subjects contains asset if {
	some asset in data.assets
	asset.kind == "Agent"
	lib.provenanced(asset)
}

in_scope(asset) if lifecycle(asset) == "prod"

in_scope(asset) if lifecycle(asset) == null

default lifecycle_unknown(_) := false

lifecycle_unknown(asset) if lifecycle(asset) == null

default route_unknown(_) := false

route_unknown(asset) if routed_via(asset) == null

default status_unknown(_) := false

status_unknown(asset) if {
	routed_via(asset) != null
	not enforcement_missing(asset)
	enforcement_status(asset) == null
}

unknown_reasons(asset) := [reason |
	some [reason, triggered] in [
		["Agent.lifecycle is null: cannot decide whether the agent is in production", lifecycle_unknown(asset)],
		["Agent.edges.routed_via is null: routing was not attested or declared", route_unknown(asset)],
		["referenced enforcement point is not in the asset graph", enforcement_missing(asset)],
		["EnforcementPoint.status is null: enforcement state was not collected", status_unknown(asset)],
	]
	triggered
]

default violation(_) := false

violation(asset) if {
	lifecycle(asset) == "prod"
	status := enforcement_status(asset)
	status != null
	status != "active"
}

findings contains f if {
	some asset in subjects
	in_scope(asset)
	reasons := unknown_reasons(asset)
	result := lib.verdict(violation(asset), reasons)
	evidence := lib.with_unknown(
		{
			"lifecycle": lifecycle(asset),
			"routed_via": routed_via(asset),
			"enforcement_status": enforcement_status(asset),
		},
		reasons,
	)
	f := lib.finding(control_id, severity, asset, result, evidence)
}
