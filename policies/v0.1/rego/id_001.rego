# ID-001 — Agent runs under a workload identity, not a shared api-key
# (severity: high).
# Fail: the runs_as identity is known and its type is "api-key".
# Unknown: identity binding not collected, referenced identity missing from the
# graph, or the identity type not collected.
# Scope: all Agents.
package agentspm.controls.id_001

import rego.v1

import data.agentspm.lib

control_id := "ID-001"

severity := "high"

runs_as(asset) := lib.attr2(asset, "edges", "runs_as")

default identity_missing(_) := false

identity_missing(asset) if {
	runs_as(asset) != null
	not data.assets[runs_as(asset)]
}

# Total function: null when the binding or the referenced identity is unknown.
identity_type(asset) := lib.attr(data.assets[runs_as(asset)], "type") if {
	runs_as(asset) != null
	not identity_missing(asset)
}

identity_type(asset) := null if runs_as(asset) == null

identity_type(asset) := null if identity_missing(asset)

subjects contains asset if {
	some asset in data.assets
	asset.kind == "Agent"
	lib.provenanced(asset)
}

in_scope(_) := true

default runs_as_unknown(_) := false

runs_as_unknown(asset) if runs_as(asset) == null

default type_unknown(_) := false

type_unknown(asset) if {
	runs_as(asset) != null
	not identity_missing(asset)
	identity_type(asset) == null
}

unknown_reasons(asset) := [reason |
	some [reason, triggered] in [
		["Agent.edges.runs_as is null: identity binding was not collected", runs_as_unknown(asset)],
		["referenced identity is not in the asset graph", identity_missing(asset)],
		["Identity.type is null: identity type was not collected", type_unknown(asset)],
	]
	triggered
]

default violation(_) := false

violation(asset) if identity_type(asset) == "api-key"

findings contains f if {
	some asset in subjects
	in_scope(asset)
	reasons := unknown_reasons(asset)
	result := lib.verdict(violation(asset), reasons)
	evidence := lib.with_unknown(
		{"runs_as": runs_as(asset), "identity_type": identity_type(asset)},
		reasons,
	)
	f := lib.finding(control_id, severity, asset, result, evidence)
}
