# DATA-002 — Personal data stays within EU/EEA model residency
# (severity: high).
# Decisive attribute is Model.data_residency (a declared residency commitment;
# mapping cloud region names to jurisdictions would be a guess and is
# forbidden). "EU" / "EEA" / "EU/EEA" count as inside; any other KNOWN value —
# including "" (positively no residency commitment) — counts as outside.
# Fail: the agent reads a known sensitive store and uses a model with a known
# non-EU/EEA residency.
# Unknown: read edges or classifications unknown, uses_model not collected, a
# used model missing from the graph, or a model residency not collected.
# Scope: Agents whose sensitive-read exposure cannot be excluded (as DATA-001).
package agentspm.controls.data_002

import rego.v1

import data.agentspm.lib

control_id := "DATA-002"

severity := "high"

sensitive_classes := {"personal", "special"}

inside_residency := {"eu", "eea", "eu/eea"}

reads(asset) := lib.attr2(asset, "edges", "reads")

uses_model(asset) := lib.attr2(asset, "edges", "uses_model")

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

models_outside(asset) := {ref |
	uses_model(asset) != null
	some ref in uses_model(asset)
	model := data.assets[ref]
	residency := lib.attr(model, "data_residency")
	residency != null
	not lower(residency) in inside_residency
}

models_undetermined(asset) := {ref |
	uses_model(asset) != null
	some ref in uses_model(asset)
	residency_undetermined(ref)
}

default residency_undetermined(_) := false

residency_undetermined(ref) if not data.assets[ref]

residency_undetermined(ref) if {
	model := data.assets[ref]
	lib.attr(model, "data_residency") == null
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

default models_unknown(_) := false

models_unknown(asset) if {
	count(sensitive_reads(asset)) > 0
	uses_model(asset) == null
}

default residency_unknown(_) := false

residency_unknown(asset) if {
	count(sensitive_reads(asset)) > 0
	count(models_undetermined(asset)) > 0
}

unknown_reasons(asset) := [reason |
	some [reason, triggered] in [
		["Agent.edges.reads is null: read edges were not collected", reads_unknown(asset)],
		["a read datastore is missing from the graph or has null classification", classification_unknown(asset)],
		["Agent.edges.uses_model is null: model usage was not collected", models_unknown(asset)],
		["a used model is missing from the graph or has null data_residency", residency_unknown(asset)],
	]
	triggered
]

default violation(_) := false

violation(asset) if {
	count(sensitive_reads(asset)) > 0
	count(models_outside(asset)) > 0
}

findings contains f if {
	some asset in subjects
	in_scope(asset)
	reasons := unknown_reasons(asset)
	result := lib.verdict(violation(asset), reasons)
	evidence := lib.with_unknown(
		{
			"sensitive_reads": sort(sensitive_reads(asset)),
			"models_outside_eu_eea": sort(models_outside(asset)),
			"models_undetermined": sort(models_undetermined(asset)),
		},
		reasons,
	)
	f := lib.finding(control_id, severity, asset, result, evidence)
}
