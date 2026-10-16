# SC-001 — Tools come from an allowlisted registry and are signed
# (severity: high).
# The registry allowlist is deployment configuration
# (data.config.registry_allowlist), injected by the evaluate stage.
# Fail: registry is positively known to be absent ("" — not from any
# registry), registry is known and not on the configured allowlist, or the
# tool signature is positively known to be absent ("").
# Unknown: registry or signature not collected, or no registry allowlist
# configured (registry origin cannot be judged).
# Scope: all Tools (an MCP server is a Tool with type=mcp).
package agentspm.controls.sc_001

import rego.v1

import data.agentspm.lib

control_id := "SC-001"

severity := "high"

registry(asset) := lib.attr(asset, "registry")

signature(asset) := lib.attr(asset, "signature")

# Deployment configuration; null when not configured (reports unknown).
default registry_allowlist := null

registry_allowlist := data.config.registry_allowlist

subjects contains asset if {
	some asset in data.assets
	asset.kind == "Tool"
	lib.provenanced(asset)
}

in_scope(_) := true

default registry_unknown(_) := false

registry_unknown(asset) if registry(asset) == null

default signature_unknown(_) := false

signature_unknown(asset) if signature(asset) == null

default allowlist_missing := false

allowlist_missing if registry_allowlist == null

unknown_reasons(asset) := [reason |
	some [reason, triggered] in [
		["Tool.registry is null: registry origin was not collected", registry_unknown(asset)],
		["Tool.signature is null: signature was not collected", signature_unknown(asset)],
		["data.config.registry_allowlist is not configured: registry origin cannot be judged", allowlist_missing],
	]
	triggered
]

default violation(_) := false

violation(asset) if lib.known_absent(registry(asset))

violation(asset) if lib.known_absent(signature(asset))

violation(asset) if {
	reg := registry(asset)
	lib.present(reg)
	registry_allowlist != null
	not reg in registry_allowlist
}

findings contains f if {
	some asset in subjects
	in_scope(asset)
	reasons := unknown_reasons(asset)
	result := lib.verdict(violation(asset), reasons)
	evidence := lib.with_unknown(
		{
			"registry": registry(asset),
			"signature": signature(asset),
			"registry_allowlist": registry_allowlist,
		},
		reasons,
	)
	f := lib.finding(control_id, severity, asset, result, evidence)
}
