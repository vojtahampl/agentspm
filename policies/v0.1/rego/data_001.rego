# DATA-001 — Sensitive data reads go through a DLP profile (severity: high).
# Sensitive = DataStore.classification in {personal, special}.
# Fail: the agent reads a known sensitive store and dlp_profile is positively
# known to be absent ("").
# Unknown: read edges not collected, a read store missing from the graph or
# with unknown classification, or (with a sensitive read) dlp_profile not
# collected.
# Scope: Agents whose sensitive-read exposure cannot be excluded (reads
# unknown, or at least one sensitive/undetermined read). Agents that are known
# to read only non-sensitive stores produce no finding.
package agentspm.controls.data_001

import rego.v1

import data.agentspm.lib

control_id := "DATA-001"

severity := "high"

sensitive_classes := {"personal", "special"}

reads(asset) := lib.attr2(asset, "edges", "reads")

dlp_profile(asset) := lib.attr2(asset, "controls", "dlp_profile")

sensitive_reads(asset) := {ref |
	reads(asset) != null
	some ref in reads(asset)
	store := data.assets[ref]
	lib.attr(store, "classification") in sensitive_classes
}

undetermined_reads(asset) := {ref |
	reads(asset) != null
	some ref in reads(asset)
	classification_undetermined(ref)
}

default classification_undetermined(_) := false

classification_undetermined(ref) if not data.assets[ref]

classification_undetermined(ref) if {
	store := data.assets[ref]
	lib.attr(store, "classification") == null
}

subjects contains asset if {
	some asset in data.assets
	asset.kind == "Agent"
	lib.provenanced(asset)
}

in_scope(asset) if reads(asset) == null

in_scope(asset) if count(sensitive_reads(asset)) > 0

in_scope(asset) if count(undetermined_reads(asset)) > 0

default reads_unknown(_) := false

reads_unknown(asset) if reads(asset) == null

default classification_unknown(_) := false

classification_unknown(asset) if count(undetermined_reads(asset)) > 0

default dlp_unknown(_) := false

dlp_unknown(asset) if {
	count(sensitive_reads(asset)) > 0
	dlp_profile(asset) == null
}

unknown_reasons(asset) := [reason |
	some [reason, triggered] in [
		["Agent.edges.reads is null: read edges were not collected", reads_unknown(asset)],
		["a read datastore is missing from the graph or has null classification", classification_unknown(asset)],
		["Agent.controls.dlp_profile is null: DLP posture was not collected", dlp_unknown(asset)],
	]
	triggered
]

default violation(_) := false

violation(asset) if {
	count(sensitive_reads(asset)) > 0
	lib.known_absent(dlp_profile(asset))
}

findings contains f if {
	some asset in subjects
	in_scope(asset)
	reasons := unknown_reasons(asset)
	result := lib.verdict(violation(asset), reasons)
	evidence := lib.with_unknown(
		{
			"sensitive_reads": sort(sensitive_reads(asset)),
			"undetermined_reads": sort(undetermined_reads(asset)),
			"dlp_profile": dlp_profile(asset),
		},
		reasons,
	)
	f := lib.finding(control_id, severity, asset, result, evidence)
}
