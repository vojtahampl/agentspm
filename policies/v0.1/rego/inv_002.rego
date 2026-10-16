# INV-002 — Agent artifact has a publisher and a signature (severity: medium).
# Fail: the artifact signature is positively known to be absent ("").
# Unknown: publisher block or signature not collected (null).
# Scope: all Agents. A fully absent publisher block is indistinguishable from
# "not collected" and therefore reports unknown, never fail.
package agentspm.controls.inv_002

import rego.v1

import data.agentspm.lib

control_id := "INV-002"

severity := "medium"

publisher(asset) := lib.attr(asset, "publisher")

signature(asset) := lib.attr2(asset, "publisher", "signature")

subjects contains asset if {
	some asset in data.assets
	asset.kind == "Agent"
	lib.provenanced(asset)
}

in_scope(_) := true

default publisher_unknown(_) := false

publisher_unknown(asset) if publisher(asset) == null

default signature_unknown(_) := false

signature_unknown(asset) if {
	publisher(asset) != null
	signature(asset) == null
}

unknown_reasons(asset) := [reason |
	some [reason, triggered] in [
		["Agent.publisher is null: publisher provenance was not collected", publisher_unknown(asset)],
		["Agent.publisher.signature is null: artifact signature was not collected", signature_unknown(asset)],
	]
	triggered
]

default violation(_) := false

violation(asset) if {
	publisher(asset) != null
	lib.known_absent(signature(asset))
}

findings contains f if {
	some asset in subjects
	in_scope(asset)
	reasons := unknown_reasons(asset)
	result := lib.verdict(violation(asset), reasons)
	evidence := lib.with_unknown(
		{"publisher": publisher(asset), "signature": signature(asset)},
		reasons,
	)
	f := lib.finding(control_id, severity, asset, result, evidence)
}
