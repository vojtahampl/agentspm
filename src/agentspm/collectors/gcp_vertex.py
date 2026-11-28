"""Google Cloud Vertex AI discovery collector — EXPERIMENTAL.

Enumerates Vertex AI Agent Engine instances (``reasoningEngines.list``) as
discovered Agent nodes (ADR-0005 per-plane). Each engine exposes its runtime
identity — ``spec.serviceAccount`` and ``spec.identityType`` — so the collector
surfaces which agents still run under the shared Reasoning Engine Service Agent
versus a dedicated SPIFFE-based Agent Identity (Google Cloud Next '26). The
collector issues **GET requests only**.

Auth (EXPERIMENTAL): the operator supplies a short-lived OAuth access token via
``AGENTSPM_GCP_ACCESS_TOKEN`` (e.g. ``gcloud auth print-access-token`` or a
Workload Identity Federation token). The service-account JWT exchange (as the
Entra collector does for Graph) is a documented follow-up. This collector is
tested at the REQUEST-SHAPE level with a mock transport; live acceptance
follows Google's ``reasoningEngines.list`` contract and has not been verified
against a real project.

Minimization: only id / displayName / createTime / spec.serviceAccount /
spec.identityType are persisted; the raw engine payload is never stored. URNs
use a ``gcp-<engineId>`` name segment so a discovered node never collides with
— and thus never silently merges into — a declared agent's URN.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx
import structlog

from agentspm.collectors.base import (
    MAX_PAGINATION_PAGES,
    CollectorConfigError,
    CollectorError,
    CollectorStats,
    CollectResult,
    HttpSettings,
    SharedHttpClient,
    dedupe_documents,
    register_collector,
    require_str,
    secret_env_name,
    urn_name_segment,
    warn_insecure_base_urls,
)
from agentspm.models import AssetDocument
from agentspm.validate import DocumentValidator

log = structlog.get_logger(__name__)

COLLECTOR_NAME = "gcp-vertex"
_API_VERSION = "v1"

#: Keys allowed in the persisted documents this collector emits.
PERSISTED_DOC_KEYS: dict[str, frozenset[str]] = {
    "Agent": frozenset({"id", "kind", "schema_version", "name", "source", "x-discovery"}),
}

#: Keys allowed inside the ``x-discovery`` block for this plane.
X_DISCOVERY_KEYS = frozenset(
    {"membership", "plane", "object_id", "service_account", "identity_type", "created_at"}
)


@dataclass(frozen=True)
class GcpVertexSettings:
    """Vertex AI collector configuration — env/YAML driven (FR-D5)."""

    project: str
    location: str
    org: str = "org"
    access_token: str | None = None
    base_url: str = "https://aiplatform.googleapis.com"

    @classmethod
    def from_config(
        cls, config: Mapping[str, Any], env: Mapping[str, str]
    ) -> GcpVertexSettings:
        token_env = secret_env_name(
            config, "access_token_env", "AGENTSPM_GCP_ACCESS_TOKEN",
            collector=COLLECTOR_NAME,
        )
        location = require_str(config, "location", collector=COLLECTOR_NAME)
        # Regional endpoint by default (…-aiplatform.googleapis.com); overridable.
        base_url = str(
            config.get("base_url") or f"https://{location}-aiplatform.googleapis.com"
        ).rstrip("/")
        return cls(
            project=require_str(config, "project", collector=COLLECTOR_NAME),
            location=location,
            org=str(config.get("org") or "org"),
            access_token=env.get(token_env) or None,
            base_url=base_url,
        )

    @property
    def reasoning_engines_url(self) -> str:
        return (
            f"{self.base_url}/{_API_VERSION}/projects/{self.project}"
            f"/locations/{self.location}/reasoningEngines"
        )


class GcpVertexCollector:
    """Read-only Vertex AI Agent Engine inventory (discovered agents)."""

    name = COLLECTOR_NAME

    def __init__(
        self,
        settings: GcpVertexSettings,
        *,
        http_settings: HttpSettings | None = None,
        transport: httpx.BaseTransport | None = None,
        validator: DocumentValidator | None = None,
        sleep: Callable[[float], None] | None = None,
        rng: Callable[[], float] | None = None,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self._settings = settings
        self._http = SharedHttpClient(
            http_settings if http_settings is not None else HttpSettings.from_env(),
            transport=transport,
            sleep=sleep,
            rng=rng,
        )
        self._validator = validator if validator is not None else DocumentValidator()
        self._now = now if now is not None else lambda: datetime.now(UTC)
        warn_insecure_base_urls(log, self.name, {"base_url": settings.base_url})

    def _headers(self) -> dict[str, str]:
        if not self._settings.access_token:
            raise CollectorConfigError(
                "gcp-vertex: no access token (set AGENTSPM_GCP_ACCESS_TOKEN — "
                "experimental: a short-lived OAuth token, e.g. "
                "`gcloud auth print-access-token`)"
            )
        return {"Authorization": f"Bearer {self._settings.access_token}"}

    def _paged(self, url: str, headers: Mapping[str, str]) -> Iterator[dict[str, Any]]:
        """List a Vertex collection following ``nextPageToken`` (param-based)."""
        page_token: str | None = None
        pages = 0
        while True:
            pages += 1
            if pages > MAX_PAGINATION_PAGES:
                raise CollectorError(
                    f"{COLLECTOR_NAME}: pagination exceeded {MAX_PAGINATION_PAGES} pages"
                )
            params = {"pageToken": page_token} if page_token else None
            response = self._http.get(url, headers=headers, params=params)
            if response.status_code != 200:
                raise CollectorError(f"GET {url}: Vertex returned {response.status_code}")
            payload = response.json()
            yield from payload.get("reasoningEngines", [])
            page_token = payload.get("nextPageToken")
            if not page_token:
                break

    def collect(self, state: Mapping[str, Any] | None = None) -> CollectResult:
        del state  # the collector keeps no incremental state
        stats = CollectorStats()
        collected_at = self._now().isoformat(timespec="seconds").replace("+00:00", "Z")
        try:
            raw = list(self._paged(self._settings.reasoning_engines_url, self._headers()))
        except (CollectorError, CollectorConfigError, httpx.HTTPError, OSError) as exc:
            reason = f"{type(exc).__name__}: {exc}"
            log.warning("gcp_vertex_collect_partial", reason=reason)
            return CollectResult(
                collector=self.name,
                complete=False,
                reason=reason,
                warnings=tuple(stats.warnings),
            )
        validated: list[AssetDocument] = []
        for engine in raw:
            document = self._map_engine(engine, collected_at)
            model = self._validator.validate_asset(
                document,
                collector=self.name,
                raw_ref=str(document.get("source", {}).get("raw_ref", "<unknown>")),
            )
            if model is not None:
                validated.append(model)
        if not raw:
            stats.warn("gcp-vertex: zero reasoningEngines returned", collector=self.name)
        documents, dedupe_warnings = dedupe_documents(validated)
        return CollectResult(
            collector=self.name,
            documents=documents,
            complete=True,
            dropped=self._validator.dropped_by_collector.get(self.name, 0),
            warnings=tuple(stats.warnings) + dedupe_warnings,
        )

    def _map_engine(
        self, engine: Mapping[str, Any], collected_at: str
    ) -> dict[str, Any]:
        org = self._settings.org
        full_name = str(engine.get("name") or "")  # projects/P/locations/L/reasoningEngines/<id>
        engine_id = full_name.rsplit("/", 1)[-1] if full_name else ""
        spec = engine.get("spec")
        spec = spec if isinstance(spec, Mapping) else {}
        discovery: dict[str, Any] = {
            "membership": "discovered",
            "plane": COLLECTOR_NAME,
            "object_id": engine_id,
            # Which identity the agent runs as — the shared Reasoning Engine
            # Service Agent vs. a dedicated Agent Identity (Next '26).
            "service_account": str(spec.get("serviceAccount") or ""),
            "identity_type": str(spec.get("identityType") or ""),
            "created_at": engine.get("createTime"),
        }
        return {
            "id": f"agentspm:agent:{org}:gcp-{urn_name_segment(engine_id)}",
            "kind": "Agent",
            "schema_version": "0.1",
            "name": engine.get("displayName"),
            # No ``owner`` key on purpose (absent = unknown, never a guess — INV-02).
            "x-discovery": discovery,
            "source": {
                "collector": COLLECTOR_NAME,
                "collected_at": collected_at,
                "raw_ref": f"/{_API_VERSION}/{full_name}" if full_name
                else f"/{_API_VERSION}/reasoningEngines",  # resource path — NEVER a payload
                "trust_class": "declared",  # merge precedence only (ADR-0006)
            },
        }


@register_collector(COLLECTOR_NAME)
def _gcp_vertex_factory(
    config: Mapping[str, Any], env: Mapping[str, str]
) -> GcpVertexCollector:
    return GcpVertexCollector(
        GcpVertexSettings.from_config(config, env),
        http_settings=HttpSettings.from_env(env),
    )
