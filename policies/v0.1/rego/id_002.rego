# ID-002 — Write-capable agent has a human-in-the-loop control
# (severity: high).
# A "write scope" is any invoked tool scope whose name contains "write"
# (case-insensitive) — a documented v0.1 heuristic over collector-provided
# scope strings.
# Fail: a known write scope is invoked and human_in_loop is positively known to
# be absent ("").
# Unknown: invokes edges not collected, an invoke edge without collected
# scopes, or (with a write scope present) human_in_loop not collected.
# Scope: all Agents.
package agentspm.controls.id_002

import rego.v1

import data.agentspm.lib

control_id := "ID-002"

severity := "high"

invokes(asset) := lib.attr2(asset, "edges", "invokes")

human_in_loop(asset) := lib.attr2(asset, "controls", "human_in_loop")

write_scopes(asset) := {scope |
	invokes(asset) != null
	some invoke in invokes(asset)
	some scope in object.get(invoke, "scopes", [])
	contains(lower(scope), "write")
}

subjects contains asset if {
	some asset in data.assets
	asset.kind == "Agent"
	lib.provenanced(asset)
}

in_scope(_) := true

default invokes_unknown(_) := false

invokes_unknown(asset) if invokes(asset) == null

default scopes_unknown(_) := false

scopes_unknown(asset) if {
	invokes(asset) != null
	some invoke in invokes(asset)
	object.get(invoke, "scopes", null) == null
}

default hil_unknown(_) := false

hil_unknown(asset) if {
	count(write_scopes(asset)) > 0
	human_in_loop(asset) == null
}

unknown_reasons(asset) := [reason |
	some [reason, triggered] in [
		["Agent.edges.invokes is null: tool invocations were not collected", invokes_unknown(asset)],
		["an invoked tool has no collected scopes", scopes_unknown(asset)],
		["Agent.controls.human_in_loop is null: oversight control was not collected", hil_unknown(asset)],
	]
	triggered
]

default violation(_) := false

violation(asset) if {
	count(write_scopes(asset)) > 0
	lib.known_absent(human_in_loop(asset))
}

findings contains f if {
	some asset in subjects
	in_scope(asset)
	reasons := unknown_reasons(asset)
	result := lib.verdict(violation(asset), reasons)
	evidence := lib.with_unknown(
		{
			"write_scopes": sort(write_scopes(asset)),
			"human_in_loop": human_in_loop(asset),
		},
		reasons,
	)
	f := lib.finding(control_id, severity, asset, result, evidence)
}
