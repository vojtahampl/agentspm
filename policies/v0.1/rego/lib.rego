# agentspm policy pack v0.1 — shared library.
#
# Tri-state contract (INV-02): every control decides pass / fail / unknown per
# subject. "unknown" is NEVER scored as fail or pass — it is reported
# separately as coverage. There is no `default := "pass"` anywhere in this
# pack (fail-open ban); an undecidable input must surface as "unknown" with an
# explicit unknown_if reason in the evidence.
#
# Attribute convention (documented in controls.yaml):
#   null / missing  -> unknown (a collector never guesses)
#   "" (empty)      -> positively known to be absent
#   non-empty value -> present
#
# Scan metadata (data.scan.{scan_id, policy_pack_version, evaluated_at}) is
# injected by the evaluate stage; without it no finding can be emitted
# (findings.schema.json requires scan_id and policy_pack_version).
# evaluated_at is the deterministic reference clock — this pack never calls
# time.now_ns (removed from capabilities.json together with all network
# builtins).
package agentspm.lib

import rego.v1

scan_id := data.scan.scan_id

policy_pack_version := data.scan.policy_pack_version

evaluated_at_ns := time.parse_rfc3339_ns(data.scan.evaluated_at)

has_clock if is_string(data.scan.evaluated_at)

# Mandatory provenance (AK-02): a control must never emit a finding for an
# asset without provenance — such an asset is not even a subject.
provenanced(asset) if {
	is_string(asset.source.collector)
	count(asset.source.collector) > 0
	is_string(asset.source.collected_at)
	count(asset.source.collected_at) > 0
	is_string(asset.source.raw_ref)
	count(asset.source.raw_ref) > 0
}

# Null-safe attribute access: missing keys and explicit nulls are both null.
attr(obj, key) := object.get(obj, key, null)

# Nested null-safe access (e.g. edges.routed_via when edges itself is null).
attr2(obj, key1, key2) := value if {
	inner := attr(obj, key1)
	inner != null
	value := attr(inner, key2)
}

attr2(obj, key1, _) := null if {
	attr(obj, key1) == null
}

present(value) if {
	is_string(value)
	count(value) > 0
}

known_absent(value) if value == ""

# Finding constructor — output shape per schema/v0.1/findings.schema.json.
# The subject's own provenance block is the provenance of the decisive
# attributes (source.trust_class distinguishes attested vs declared evidence).
finding(control_id, severity, asset, result, evidence) := {
	"id": sprintf("%s:%s", [control_id, asset.id]),
	"control_id": control_id,
	"subject_id": asset.id,
	"result": result,
	"severity": severity,
	"evidence": evidence,
	"source": asset.source,
	"scan_id": scan_id,
	"policy_pack_version": policy_pack_version,
}

# Attach the triggered unknown_if reasons to the evidence (INV-02: an unknown
# result always carries its justification).
with_unknown(evidence, reasons) := object.union(evidence, {"unknown_if": reasons}) if {
	count(reasons) > 0
}

with_unknown(evidence, reasons) := evidence if count(reasons) == 0

# Whole days between last_seen-style timestamps and the scan reference clock.
days_since(ts) := round(((evaluated_at_ns - time.parse_rfc3339_ns(ts)) / 1000000000) / 86400)

# Verdict precedence (shared by all controls):
#   1. fail     — the violation is PROVABLE from known (non-null) data only;
#                 a null attribute can never cause a fail (INV-02).
#   2. unknown  — at least one decisive attribute is null / uncollected.
#   3. pass     — all decisive attributes known, no violation.
verdict(is_violation, _) := "fail" if is_violation

verdict(is_violation, reasons) := "unknown" if {
	not is_violation
	count(reasons) > 0
}

verdict(is_violation, reasons) := "pass" if {
	not is_violation
	count(reasons) == 0
}
