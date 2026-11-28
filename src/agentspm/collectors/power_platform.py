"""Power Platform discovery collector — EXPERIMENTAL until SPIKE-0002 passes.

Enumerates Copilot Studio agents as rows of each environment's Dataverse
``bot`` table (ADR-0007): the purpose-built Power Platform inventory API
is documented app-only-forbidden (service principals receive 403), so the
collector reads per environment instead, and every claim built on it is
per-plane and per-environment — never "all agents in the tenant"
(ADR-0005).

Consent discipline (ADR-0007 §3): the default mode reads ONLY explicitly
configured environments, where the credential needs nothing beyond a
per-environment application user carrying a read-only role on ``bot``.
Tenant-wide enumeration (``enumerate_environments: true``) requires an
admin management application — a credential the platform treats as Power
Platform Administrator and cannot scope down — and is therefore reported
as a warning on every run while active.

Minimization (ADR-0007 §4): ``$select`` is the wire-level whitelist;
formatted-value annotations are never requested, so creator references
stay pseudonymous ``systemuser`` GUIDs. No ``owner`` key is emitted
(absent = unknown, never a guess — INV-02); attribution expansion awaits
SPIKE-0002 item D-1.

Membership semantics (ADR-0006): emitted documents are valid v0.1 assets
with ``source.trust_class: declared`` (merge precedence only); discovered
membership travels in the ``x-discovery`` extension block. URNs use
``pp-<environmentId>-<botId>`` name segments so a discovered node can
never collide — and thus never silently merge — with a declared agent's
URN.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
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
    assert_same_origin,
    dedupe_documents,
    register_collector,
    require_str,
    secret_env_name,
    urn_name_segment,
    warn_insecure_base_urls,
)
from agentspm.collectors.entra import CLIENT_ASSERTION_TYPE, build_client_assertion
from agentspm.models import AssetDocument
from agentspm.validate import DocumentValidator

log = structlog.get_logger(__name__)

COLLECTOR_NAME = "power-platform"

#: Power Platform API version for environment management (SPIKE-0002).
PP_API_VERSION = "2024-10-01"
ENVIRONMENTS_RESOURCE = "/environmentmanagement/environments"

#: Dataverse Web API collection holding Copilot Studio agents (ADR-0007 §2).
DATAVERSE_BOTS_PATH = "/api/data/v9.2/bots"

#: Environment-list fields requested via ``$select`` (enumeration mode).
ENVIRONMENT_SELECT: tuple[str, ...] = ("id", "displayName", "state", "type", "url")

#: Dataverse columns requested via ``$select`` — the wire-level minimization
#: layer. ``_createdby_value`` is the systemuser GUID only; formatted-value
#: annotations are never requested (ADR-0007 §4). No ``$top`` is ever sent:
#: Dataverse ``$top`` caps the TOTAL result set (it would truncate, not
#: page) — pagination is ``@odata.nextLink`` to exhaustion (SPIKE-0002 B-3).
BOT_SELECT: tuple[str, ...] = (
    "botid",
    "name",
    "createdon",
    "modifiedon",
    "publishedon",
    "ismanaged",
    "authenticationmode",
    "_createdby_value",
)

#: Keys allowed in the persisted documents this collector emits.
PERSISTED_DOC_KEYS: dict[str, frozenset[str]] = {
    "Agent": frozenset(
        {"id", "kind", "schema_version", "name", "source", "x-discovery"}
    ),
}

#: Keys allowed inside the ``x-discovery`` block for this plane (ADR-0007 §5).
X_DISCOVERY_KEYS = frozenset(
    {
        "membership",
        "plane",
        "object_id",
        "environment_id",
        "created_at",
        "modified_at",
        "published_at",
        "created_by_id",
        "is_managed",
        "authentication_mode",
    }
)


@dataclass(frozen=True)
class EnvironmentRef:
    """One Dataverse environment the collector reads (explicit or enumerated)."""

    environment_id: str
    url: str


@dataclass(frozen=True)
class PowerPlatformSettings:
    """Power Platform collector configuration — env/YAML driven (FR-D5)."""

    tenant_id: str
    client_id: str
    org: str = "org"
    api_base_url: str = "https://api.powerplatform.com"
    authority: str = "https://login.microsoftonline.com"
    client_certificate_path: str | None = None
    client_secret: str | None = None
    environments: tuple[EnvironmentRef, ...] = ()
    enumerate_environments: bool = False

    @classmethod
    def from_config(
        cls, config: Mapping[str, Any], env: Mapping[str, str]
    ) -> PowerPlatformSettings:
        secret_env = secret_env_name(
            config, "client_secret_env", "AGENTSPM_POWERPLATFORM_CLIENT_SECRET",
            collector=COLLECTOR_NAME,
        )
        raw_environments = config.get("environments") or []
        if not isinstance(raw_environments, list):
            raise CollectorConfigError(
                f"collector {COLLECTOR_NAME!r}: environments must be a list of "
                "{environment_id, url} entries"
            )
        refs: list[EnvironmentRef] = []
        for item in raw_environments:
            if not isinstance(item, Mapping):
                raise CollectorConfigError(
                    f"collector {COLLECTOR_NAME!r}: environments entries must be "
                    "mappings with environment_id and url"
                )
            environment_id = str(item.get("environment_id") or "")
            url = str(item.get("url") or "").rstrip("/")
            if not environment_id or not url:
                raise CollectorConfigError(
                    f"collector {COLLECTOR_NAME!r}: every environments entry "
                    "needs environment_id and url"
                )
            refs.append(EnvironmentRef(environment_id=environment_id, url=url))
        enumerate_environments = bool(config.get("enumerate_environments", False))
        if refs and enumerate_environments:
            raise CollectorConfigError(
                f"collector {COLLECTOR_NAME!r}: pick ONE consent mode — an "
                "explicit environments list or enumerate_environments, not "
                "both (ADR-0007)"
            )
        if not refs and not enumerate_environments:
            raise CollectorConfigError(
                f"collector {COLLECTOR_NAME!r}: configure environments "
                "(minimal consent) or enumerate_environments: true (admin "
                "management application — ADR-0007)"
            )
        return cls(
            tenant_id=require_str(config, "tenant_id", collector=COLLECTOR_NAME),
            client_id=require_str(config, "client_id", collector=COLLECTOR_NAME),
            org=str(config.get("org") or "org"),
            api_base_url=str(
                config.get("api_base_url") or "https://api.powerplatform.com"
            ).rstrip("/"),
            authority=str(
                config.get("authority") or "https://login.microsoftonline.com"
            ).rstrip("/"),
            client_certificate_path=(
                str(config["client_certificate_path"])
                if config.get("client_certificate_path")
                else None
            ),
            client_secret=env.get(secret_env) or None,
            environments=tuple(refs),
            enumerate_environments=enumerate_environments,
        )

    @property
    def token_url(self) -> str:
        return f"{self.authority}/{self.tenant_id}/oauth2/v2.0/token"


class _TokenBroker:
    """One cached token per OAuth scope; POSTs go to the authority only.

    Every audience in this plane (the Power Platform API, each
    environment's Dataverse instance) needs its own token; the credential
    and flow are identical — certificate client assertion preferred,
    secret fallback logged (SEC-D3).
    """

    def __init__(
        self,
        settings: PowerPlatformSettings,
        http: SharedHttpClient,
        now: Callable[[], datetime],
    ) -> None:
        self._settings = settings
        self._http = http
        self._now = now
        self._tokens: dict[str, str] = {}

    def token_for(self, scope: str) -> str:
        cached = self._tokens.get(scope)
        if cached is not None:
            return cached
        settings = self._settings
        form: dict[str, str] = {
            "grant_type": "client_credentials",
            "client_id": settings.client_id,
            "scope": scope,
        }
        if settings.client_certificate_path:
            pem_bytes = Path(settings.client_certificate_path).read_bytes()
            form["client_assertion_type"] = CLIENT_ASSERTION_TYPE
            form["client_assertion"] = build_client_assertion(
                settings, pem_bytes, now=self._now()
            )
        elif settings.client_secret:
            log.warning(
                "power_platform_secret_fallback",
                detail="client secret in use; certificate credential is the "
                "SEC-D3 preference (expiry <= 180 days either way)",
            )
            form["client_secret"] = settings.client_secret
        else:
            raise CollectorConfigError(
                "power-platform: no credential configured (set "
                "client_certificate_path or the client secret environment "
                "variable)"
            )
        response = self._http.post_form(settings.token_url, data=form)
        if response.status_code != 200:
            raise CollectorError(
                f"power-platform: token endpoint returned "
                f"{response.status_code} for scope {scope}"
            )
        token = response.json().get("access_token")
        if not isinstance(token, str) or not token:
            raise CollectorError(
                "power-platform: token response carries no access_token"
            )
        self._tokens[scope] = token
        return token


class ODataReadOnlyClient:
    """GET-only OData facade — read-only by construction (INV-01).

    There is deliberately no ``post``/``patch``/``delete`` method. Follows
    both documented nextLink spellings: Dataverse emits
    ``@odata.nextLink``, the Power Platform environment list documents
    ``@odata.nextlink``.
    """

    def __init__(self, http: SharedHttpClient, token: str) -> None:
        self._http = http
        self._headers = {"Authorization": f"Bearer {token}"}

    def paged(
        self, url: str, *, params: Mapping[str, Any] | None = None
    ) -> Iterator[dict[str, Any]]:
        next_url: str | None = url
        next_params = params
        pages = 0
        while next_url:
            # nextLink comes from the response body — keep it on the same origin
            # and bound the loop (audit 2A10).
            assert_same_origin(url, next_url, collector=COLLECTOR_NAME)
            pages += 1
            if pages > MAX_PAGINATION_PAGES:
                raise CollectorError(
                    f"{COLLECTOR_NAME}: pagination exceeded {MAX_PAGINATION_PAGES} pages"
                )
            response = self._http.get(next_url, headers=self._headers, params=next_params)
            if response.status_code != 200:
                raise CollectorError(
                    f"GET {next_url}: source returned {response.status_code}"
                )
            payload = response.json()
            yield from payload.get("value", [])
            next_url = payload.get("@odata.nextLink") or payload.get("@odata.nextlink")
            next_params = None  # the nextLink already carries the query


class PowerPlatformCollector:
    """Enumerate Copilot Studio agents per environment; emit discovered nodes."""

    name = COLLECTOR_NAME

    def __init__(
        self,
        settings: PowerPlatformSettings,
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
        warn_insecure_base_urls(
            log,
            self.name,
            {
                "api_base_url": settings.api_base_url,
                "authority": settings.authority,
            },
        )

    # -- collect ------------------------------------------------------------------

    def collect(self, state: Mapping[str, Any] | None = None) -> CollectResult:
        del state  # the collector keeps no incremental state
        stats = CollectorStats()
        collected_at = (
            self._now().isoformat(timespec="seconds").replace("+00:00", "Z")
        )
        try:
            broker = _TokenBroker(self._settings, self._http, self._now)
            raw_documents = self._collect_documents(broker, collected_at, stats)
        except (CollectorError, CollectorConfigError, httpx.HTTPError, OSError) as exc:
            reason = f"{type(exc).__name__}: {exc}"
            log.warning("power_platform_collect_partial", reason=reason)
            return CollectResult(
                collector=self.name,
                complete=False,
                reason=reason,
                warnings=tuple(stats.warnings),
            )
        validated: list[AssetDocument] = []
        for document in raw_documents:
            raw_ref = str(document.get("source", {}).get("raw_ref", "<unknown>"))
            model = self._validator.validate_asset(
                document, collector=self.name, raw_ref=raw_ref
            )
            if model is not None:
                validated.append(model)
        documents, dedupe_warnings = dedupe_documents(validated)
        return CollectResult(
            collector=self.name,
            documents=documents,
            complete=True,
            dropped=self._validator.dropped_by_collector.get(self.name, 0),
            warnings=tuple(stats.warnings) + dedupe_warnings,
        )

    def _collect_documents(
        self,
        broker: _TokenBroker,
        collected_at: str,
        stats: CollectorStats,
    ) -> list[dict[str, Any]]:
        documents: list[dict[str, Any]] = []
        for environment in self._environments(broker, stats):
            token = broker.token_for(f"{environment.url}/.default")
            client = ODataReadOnlyClient(self._http, token)
            count = 0
            try:
                for bot in client.paged(
                    f"{environment.url}{DATAVERSE_BOTS_PATH}",
                    params={"$select": ",".join(BOT_SELECT)},
                ):
                    documents.append(self._map_bot(environment, bot, collected_at))
                    count += 1
            except CollectorError as exc:
                # ADR-0007 §6: one unreadable environment degrades the WHOLE
                # collect — merging the rest would overclaim freshness.
                raise CollectorError(
                    f"environment {environment.environment_id}: {exc}"
                ) from exc
            if count == 0:
                stats.warn(
                    f"power-platform: zero Copilot Studio agents in "
                    f"environment {environment.environment_id}",
                    collector=self.name,
                )
        return documents

    def _environments(
        self, broker: _TokenBroker, stats: CollectorStats
    ) -> list[EnvironmentRef]:
        settings = self._settings
        if settings.environments:
            return list(settings.environments)
        # Enumeration mode — the credential is an admin management
        # application the platform cannot scope down; say so on every run
        # (ADR-0007 §3, same every-run visibility as the gateway static
        # bearer).
        stats.warn(
            "power-platform: tenant-wide admin management application in "
            "use (the platform offers no scoped-down read role — ADR-0007)",
            collector=self.name,
        )
        token = broker.token_for(f"{settings.api_base_url}/.default")
        client = ODataReadOnlyClient(self._http, token)
        refs: list[EnvironmentRef] = []
        for environment in client.paged(
            f"{settings.api_base_url}{ENVIRONMENTS_RESOURCE}",
            params={
                "api-version": PP_API_VERSION,
                "$select": ",".join(ENVIRONMENT_SELECT),
            },
        ):
            environment_id = str(environment.get("id") or "")
            url = str(environment.get("url") or "").rstrip("/")
            state = str(environment.get("state") or "")
            if not url:
                # No Dataverse instance — cannot host Copilot Studio agents.
                log.info(
                    "power_platform_environment_without_dataverse",
                    environment=environment_id,
                )
                continue
            if state and state != "Ready":
                stats.warn(
                    f"power-platform: environment {environment_id} "
                    f"state={state} skipped — its agents are not "
                    "inventoried this run",
                    collector=self.name,
                )
                continue
            refs.append(EnvironmentRef(environment_id=environment_id, url=url))
        return refs

    def _map_bot(
        self,
        environment: EnvironmentRef,
        bot: Mapping[str, Any],
        collected_at: str,
    ) -> dict[str, Any]:
        org = self._settings.org  # identifier-scan note: keep attribute access
        bot_id = str(bot.get("botid") or "")
        discovery: dict[str, Any] = {
            "membership": "discovered",
            "plane": COLLECTOR_NAME,
            "object_id": bot_id,
            "environment_id": environment.environment_id,
            "created_at": bot.get("createdon"),
            "modified_at": bot.get("modifiedon"),
            "published_at": bot.get("publishedon"),
            # systemuser GUID only — pseudonymous; never expanded, never
            # annotated with display names (ADR-0007 §4).
            "created_by_id": str(bot.get("_createdby_value") or ""),
            "is_managed": bot.get("ismanaged"),
            "authentication_mode": bot.get("authenticationmode"),
        }
        urn_environment = urn_name_segment(environment.environment_id)
        urn_bot = urn_name_segment(bot_id)
        return {
            "id": f"agentspm:agent:{org}:pp-{urn_environment}-{urn_bot}",
            "kind": "Agent",
            "schema_version": "0.1",
            "name": bot.get("name"),
            # No ``owner`` key on purpose: attribution expansion awaits
            # SPIKE-0002 D-1 (absent = unknown, never "" = known-absent).
            "x-discovery": discovery,
            "source": {
                "collector": COLLECTOR_NAME,
                "collected_at": collected_at,
                # Resource path — NEVER a payload.
                "raw_ref": (
                    f"/environments/{environment.environment_id}"
                    f"{DATAVERSE_BOTS_PATH}({bot_id})"
                ),
                "trust_class": "declared",  # merge precedence only (ADR-0006)
            },
        }


@register_collector(COLLECTOR_NAME)
def _power_platform_factory(
    config: Mapping[str, Any], env: Mapping[str, str]
) -> PowerPlatformCollector:
    return PowerPlatformCollector(
        PowerPlatformSettings.from_config(config, env),
        http_settings=HttpSettings.from_env(env),
    )
