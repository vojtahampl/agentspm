"""Hand-written Pydantic v2 models for the agentspm v0.1 contracts.

ASSUM-06 outcome: the models are written by hand (the documented fallback)
instead of being generated with datamodel-code-generator, so JSON Schema
2020-12 constructs (discriminated oneOf, ``x-<org>`` extensions,
required-but-nullable attributes) stay under explicit control.

The JSON Schemas under ``schema/v0.1/`` remain the authoritative wire
contracts; these models mirror them and MUST be changed together with them.
Validation order (see :mod:`agentspm.validate`): JSON Schema first (it also
gates extension key names via the ``x-<org>`` pattern), then these models.

Null semantics (INV-02): an unknown attribute is ``null``, never a guess.
A control that depends on a null attribute emits result ``unknown`` — never
``fail``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

SCHEMA_VERSION = "0.1"

# Mirrors $defs/urn in schema/v0.1/agentspm.schema.json.
URN_PATTERN = (
    r"^agentspm:(agent|model|tool|skill|datastore|identity|consumer|enforcement)"
    r":[a-z0-9][a-z0-9-]*:[A-Za-z0-9][A-Za-z0-9._@-]*$"
)

Urn = Annotated[str, Field(pattern=URN_PATTERN)]


class Source(BaseModel):
    """Mandatory provenance block — no finding may be emitted without it."""

    model_config = ConfigDict(extra="forbid")

    collector: str = Field(min_length=1)
    collected_at: datetime
    raw_ref: str = Field(min_length=1, description="Pointer into the source, never a payload.")
    trust_class: Literal["attested", "declared"] = "declared"


class AiActBlock(BaseModel):
    """Optional, declared-only core block (GAP-AIA-01, ADR-0003).

    Written exclusively by a human; collectors never produce it and merge never
    overwrites it. No gating is built on it.
    """

    model_config = ConfigDict(extra="forbid")

    risk_category: Literal["unclassified", "minimal", "limited", "high", "prohibited"] = (
        "unclassified"
    )
    role: Literal["provider", "deployer"] | None = None


class Publisher(BaseModel):
    """Embedded form of the 'publishes' edge."""

    model_config = ConfigDict(extra="forbid")

    type: str | None = None
    repo: str | None = None
    commit: str | None = None
    signature: str | None = None


class Runtime(BaseModel):
    model_config = ConfigDict(extra="forbid")

    platform: str | None = None
    namespace: str | None = None
    image: str | None = None


class AgentControls(BaseModel):
    """Enforcement-relevant attributes; attested-only in merge (INV-08)."""

    model_config = ConfigDict(extra="forbid")

    human_in_loop: str | None = None
    audit_sink: str | None = None
    dlp_profile: str | None = None


class InvokeEdge(BaseModel):
    """'invokes' edge with scopes carried on the edge."""

    model_config = ConfigDict(extra="forbid")

    tool: Urn
    scopes: list[str] | None = None


class Edges(BaseModel):
    """Typed edges ('publishes' is expressed via the embedded publisher block)."""

    model_config = ConfigDict(extra="forbid")

    runs_as: Urn | None = None
    uses_model: list[Urn] | None = None
    invokes: list[InvokeEdge] | None = None
    loads: list[Urn] | None = None
    reads: list[Urn] | None = None
    writes: list[Urn] | None = None
    consumed_by: list[Urn] | None = None
    routed_via: Urn | None = None
    delegates_to: list[Urn] | None = None


class ExternalRef(BaseModel):
    """Pointer to the organization's system of record (CMDB/IGA/ITSM).

    SEC-09: the URN-to-CMDB mapping needs a place to live. The pointer is an
    ADDRESS, not a posture attribute — policies never read it, and no control
    may depend on it.
    """

    model_config = ConfigDict(extra="forbid")

    system: str
    id: str
    url: str | None = None


class AssetBase(BaseModel):
    """Common envelope of every asset document.

    ``extra="allow"`` tolerates ``x-<org>`` extension blocks; the JSON Schema
    stage has already rejected any extra key that does not match the pattern.
    """

    model_config = ConfigDict(extra="allow")

    id: Urn
    schema_version: Literal["0.1"]
    name: str | None = None
    ai_act: AiActBlock | None = None
    external_ref: ExternalRef | None = None
    source: Source


class AgentAsset(AssetBase):
    kind: Literal["Agent"]
    owner: str | None = None
    team: str | None = None
    lifecycle: Literal["dev", "test", "prod", "retired"] | None = None
    framework: str | None = None
    runtime: Runtime | None = None
    publisher: Publisher | None = None
    last_seen: datetime | None = None
    controls: AgentControls | None = None
    edges: Edges | None = None


class ModelAsset(AssetBase):
    kind: Literal["Model"]
    provider: str | None = None
    deployment: str | None = None
    # region and hosting are required-but-nullable: the key must be present,
    # null means unknown (EGRESS/DATA controls then emit 'unknown').
    region: str | None
    hosting: Literal["saas", "private", "local"] | None
    data_residency: str | None = None
    aibom_ref: str | None = None


class ToolAsset(AssetBase):
    kind: Literal["Tool"]
    type: Literal["mcp", "api", "function"] | None = None
    endpoint: str | None = None
    scopes: list[str] | None = None
    publisher: Publisher | None = None
    signature: str | None = None
    version: str | None = None
    registry: str | None = None
    egress_domains: list[str] | None = None
    exposed_tools: list[str] | None = None
    edges: Edges | None = None


class SkillAsset(AssetBase):
    kind: Literal["Skill"]
    repo_path: str | None = None
    hash: str | None = None
    publisher: Publisher | None = None
    allowed_tools: list[str] | None = None
    version: str | None = None


class DataStoreAsset(AssetBase):
    kind: Literal["DataStore"]
    classification: Literal["public", "internal", "confidential", "personal", "special"] | None = (
        None
    )
    residency: str | None = None
    retention: str | None = None
    system_of_record: str | None = None


class IdentityAsset(AssetBase):
    kind: Literal["Identity"]
    type: (
        Literal[
            "entra-agent-id",
            "app-registration",
            "service-principal",
            "api-key",
            "workload-identity",
            "user",
        ]
        | None
    ) = None
    auth_method: str | None = None
    credential_type: str | None = None
    rotation_days: int | None = Field(default=None, ge=0)
    owner: str | None = None
    permissions: list[str] | None = None


class ConsumerAsset(AssetBase):
    kind: Literal["Consumer"]
    type: Literal["user-group", "agent", "service"] | None = None
    entitlement_review_at: datetime | None = None


class EnforcementPointAsset(AssetBase):
    kind: Literal["EnforcementPoint"]
    type: Literal["llm-gateway", "mcp-gateway", "proxy"] | None = None
    version: str | None = None
    status: Literal["active", "inactive"] | None = None
    policies_in_force: list[str] | None = None


AssetDocument = Annotated[
    AgentAsset
    | ModelAsset
    | ToolAsset
    | SkillAsset
    | DataStoreAsset
    | IdentityAsset
    | ConsumerAsset
    | EnforcementPointAsset,
    Field(discriminator="kind"),
]


class Finding(BaseModel):
    """Policy -> reporter contract (schema/v0.1/findings.schema.json).

    Tri-state result; ``unknown`` is never scored as ``fail`` and is reported
    separately as coverage (INV-02).
    """

    model_config = ConfigDict(extra="allow")  # x-<org> extensions, gated by JSON Schema

    id: str = Field(min_length=1)
    control_id: str = Field(pattern=r"^[A-Z]+-[0-9]{3}$")
    subject_id: Urn
    result: Literal["pass", "fail", "unknown"]
    severity: Literal["high", "medium", "low"]
    evidence: dict[str, Any]
    source: Source
    scan_id: str = Field(min_length=1)
    policy_pack_version: str = Field(min_length=1)


ASSET_ADAPTER: TypeAdapter[AssetDocument] = TypeAdapter(AssetDocument)
FINDING_ADAPTER: TypeAdapter[Finding] = TypeAdapter(Finding)
