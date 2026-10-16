# DATA-003 — Written datastores declare retention and a system of record
# (severity: medium).
# Fail: retention or system_of_record is positively known to be absent ("") —
# either proven absence violates the control, even if the other attribute is
# still unknown.
# Unknown: retention or system_of_record not collected (and no proven
# absence).
# Scope: DataStores that are written to by at least one asset with a known
# writes edge (Agents and Tools both carry writes edges).
package agentspm.controls.data_003

import rego.v1

import data.agentspm.lib

control_id := "DATA-003"

severity := "medium"

retention(asset) := lib.attr(asset, "retention")

system_of_record(asset) := lib.attr(asset, "system_of_record")

writers(store) := {writer.id |
	some writer in data.assets
	writes := lib.attr2(writer, "edges", "writes")
	writes != null
	store.id in writes
}

subjects contains asset if {
	some asset in data.assets
	asset.kind == "DataStore"
	lib.provenanced(asset)
}

in_scope(asset) if count(writers(asset)) > 0

default retention_unknown(_) := false

retention_unknown(asset) if retention(asset) == null

default sor_unknown(_) := false

sor_unknown(asset) if system_of_record(asset) == null

unknown_reasons(asset) := [reason |
	some [reason, triggered] in [
		["DataStore.retention is null: retention policy was not collected", retention_unknown(asset)],
		["DataStore.system_of_record is null: system of record was not collected", sor_unknown(asset)],
	]
	triggered
]

default violation(_) := false

violation(asset) if lib.known_absent(retention(asset))

violation(asset) if lib.known_absent(system_of_record(asset))

findings contains f if {
	some asset in subjects
	in_scope(asset)
	reasons := unknown_reasons(asset)
	result := lib.verdict(violation(asset), reasons)
	evidence := lib.with_unknown(
		{
			"retention": retention(asset),
			"system_of_record": system_of_record(asset),
			"written_by": sort(writers(asset)),
		},
		reasons,
	)
	f := lib.finding(control_id, severity, asset, result, evidence)
}
