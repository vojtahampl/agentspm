"""Microsoft Graph (Entra ID) read-only inventory collector.

Scope discipline (SEC-D3 / INV-12): the collector's app registration carries
ONLY ``Application.Read.All`` (covers applications, servicePrincipals,
appRoleAssignments and owner expansion — ASSUM-01), plus
``DelegatedPermissionGrant.Read.All`` ONLY when ``include_grants`` is enabled.
``Directory.Read.All`` is forbidden (it would expose users/groups/devices).
No write scope exists and the collector issues **GET requests only** against
Graph — the single POST goes to the OAuth token endpoint of the authority.

Hard minimization (GAP-GDPR-02 + K2):

* :data:`ATTR_WHITELIST` is the explicit, in-code allowlist of Graph fields
  per object type — it doubles as the ``$select`` projection, so disallowed
  attributes are not even transferred, let alone persisted.
* :data:`PERSISTED_DOC_KEYS` whitelists every key of the documents this
  collector emits; the test suite asserts "persisted is a subset of the
  whitelist".
* Owners: userPrincipalName + object id ONLY (no display names, no mail
  beyond the UPN itself).
* Credential **metadata without values**: type, key id, validity window —
  never ``key``, ``secretText`` or any other secret material.
* ``raw_ref`` is always the Graph resource path (e.g.
  ``/v1.0/applications/<id>``); the raw Graph JSON payload is NEVER
  persisted anywhere.

Auth — pyjwt client assertion instead of MSAL (documented decision):
the certificate-based client-credentials flow is a single RFC 7523 signed
JWT; ``pyjwt`` + ``cryptography`` are already runtime dependencies (B5),
while MSAL would add a second HTTP stack (``requests``) that bypasses the
shared httpx client (its retry/Retry-After/proxy/CA behavior and the
MockTransport test seam). A client-secret fallback exists but logs a WARN —
certificate is the SEC-D3 preference. The assertion carries the
``x5t#S256`` certificate thumbprint (SHA-256; the legacy SHA-1 ``x5t`` form
is deliberately not used).

Agent detection (ASSUM-02 outcome): dedicated "Agent ID" objects are not
assumed readable in a documented shape; the implemented fallback is the
``agentspm:agent`` tag on an application or service principal. A tagged
object yields an Agent node with ``runs_as`` pointing at its Identity node.
"""

from __future__ import annotations

import base64
import hashlib
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

import httpx
import jwt
import structlog
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, load_pem_private_key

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
    warn_insecure_base_urls,
)
from agentspm.models import AssetDocument
from agentspm.validate import DocumentValidator

log = structlog.get_logger(__name__)

COLLECTOR_NAME = "entra"
GRAPH_API_VERSION = "v1.0"
AGENT_TAG = "agentspm:agent"
CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
ASSERTION_LIFETIME_SECONDS = 600

#: Graph fields requested per object type ($select) — the wire-level
#: minimization layer. Anything not listed here is never transferred.
ATTR_WHITELIST: dict[str, tuple[str, ...]] = {
    "application": ("id", "appId", "displayName", "tags", "keyCredentials", "passwordCredentials"),
    "servicePrincipal": (
        "id",
        "appId",
        "displayName",
        "accountEnabled",
        "tags",
        "servicePrincipalType",
        "keyCredentials",
        "passwordCredentials",
    ),
    # ASSUM-01: owner expansion via Application.Read.All; UPN + object id ONLY.
    "owner": ("id", "userPrincipalName"),
    "appRoleAssignment": ("id", "appRoleId", "resourceId"),
    # principalId (a user object id) is deliberately NOT selected (K2).
    "oauth2PermissionGrant": ("id", "clientId", "consentType", "resourceId", "scope"),
}

#: Keys allowed in the persisted documents this collector emits (per kind).
#: The test suite enforces "persisted keys are a subset of this whitelist".
PERSISTED_DOC_KEYS: dict[str, frozenset[str]] = {
    "Identity": frozenset(
        {
            "id",
            "kind",
            "schema_version",
            "name",
            "source",
            "type",
            "credential_type",
            "rotation_days",
            "owner",
            "permissions",
            "x-entra",
        }
    ),
    "Agent": frozenset(
        {"id", "kind", "schema_version", "name", "source", "owner", "edges"}
    ),
}

#: Keys allowed inside the ``x-entra`` extension block.
X_ENTRA_KEYS = frozenset(
    {"object_id", "app_id", "account_enabled", "agent_tagged", "owners", "credentials"}
)

#: Credential METADATA only — never a key value or secret text.
CREDENTIAL_META_KEYS = frozenset({"type", "key_id", "valid_from", "expires_at"})

#: Keys allowed per owner entry (UPN + object id, nothing else).
OWNER_ENTRY_KEYS = frozenset({"id", "upn"})


@dataclass(frozen=True)
class EntraSettings:
    """Entra collector configuration — every value env/YAML driven (FR-D5)."""

    tenant_id: str
    client_id: str
    org: str = "org"
    graph_base_url: str = "https://graph.microsoft.com"
    authority: str = "https://login.microsoftonline.com"
    client_certificate_path: str | None = None
    client_secret: str | None = None
    include_grants: bool = False
    #: When True, pull ONLY objects carrying the ``agentspm:agent`` tag via a
    #: server-side Graph ``$filter`` instead of the whole directory (audit A12
    #: data minimization). Default False preserves the full inventory behavior.
    agent_tag_only: bool = False
    page_size: int = 100

    @classmethod
    def from_config(
        cls, config: Mapping[str, Any], env: Mapping[str, str]
    ) -> EntraSettings:
        secret_env = secret_env_name(
            config, "client_secret_env", "AGENTSPM_CLIENT_SECRET",
            collector=COLLECTOR_NAME,
        )
        return cls(
            tenant_id=require_str(config, "tenant_id", collector=COLLECTOR_NAME),
            client_id=require_str(config, "client_id", collector=COLLECTOR_NAME),
            org=str(config.get("org") or "org"),
            graph_base_url=str(
                config.get("graph_base_url") or "https://graph.microsoft.com"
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
            include_grants=bool(config.get("include_grants", False)),
            agent_tag_only=bool(config.get("agent_tag_only", False)),
            page_size=int(config.get("page_size", 100)),
        )

    @property
    def token_url(self) -> str:
        return f"{self.authority}/{self.tenant_id}/oauth2/v2.0/token"

    @property
    def scope(self) -> str:
        return f"{self.graph_base_url}/.default"


class ClientAssertionSettings(Protocol):
    """Structural contract for :func:`build_client_assertion` (RFC 7523).

    Any Microsoft-identity-platform collector settings object satisfies it
    (Entra/Graph and Power Platform share the token endpoint and flow;
    only the requested scope differs per audience).
    """

    @property
    def client_id(self) -> str: ...  # pragma: no cover - protocol

    @property
    def token_url(self) -> str: ...  # pragma: no cover - protocol


def build_client_assertion(
    settings: ClientAssertionSettings,
    pem_bytes: bytes,
    *,
    now: datetime,
) -> str:
    """Build the RFC 7523 client assertion (RS256, ``x5t#S256`` thumbprint)."""
    private_key = load_pem_private_key(pem_bytes, password=None)
    certificate = x509.load_pem_x509_certificate(pem_bytes)
    thumbprint = base64.urlsafe_b64encode(
        hashlib.sha256(certificate.public_bytes(Encoding.DER)).digest()
    ).rstrip(b"=")
    issued = int(now.timestamp())
    claims = {
        "aud": settings.token_url,
        "iss": settings.client_id,
        "sub": settings.client_id,
        "jti": str(uuid.uuid4()),
        "nbf": issued,
        "iat": issued,
        "exp": issued + ASSERTION_LIFETIME_SECONDS,
    }
    return jwt.encode(
        claims,
        private_key,  # type: ignore[arg-type]  # PEM guaranteed asymmetric here
        algorithm="RS256",
        headers={"x5t#S256": thumbprint.decode()},
    )


class GraphReadOnlyClient:
    """GET-only facade over the shared client — read-only by construction.

    There is deliberately no ``post``/``patch``/``delete`` method: a mutating
    Graph call cannot be expressed through this type (INV-01; the test suite
    additionally asserts that only GET requests reach the Graph host).
    """

    def __init__(self, http: SharedHttpClient, token: str) -> None:
        self._http = http
        self._headers = {"Authorization": f"Bearer {token}"}

    def get(
        self,
        url: str,
        *,
        params: Mapping[str, Any] | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> httpx.Response:
        headers = (
            self._headers if not extra_headers else {**self._headers, **extra_headers}
        )
        return self._http.get(url, headers=headers, params=params)

    def paged(
        self,
        url: str,
        *,
        params: Mapping[str, Any] | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Iterate a Graph collection following ``@odata.nextLink``.

        ``extra_headers`` (e.g. ``ConsistencyLevel: eventual`` for an advanced
        query) is sent on every page, not just the first — advanced queries
        require the header on the ``@odata.nextLink`` follow-ups too."""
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
            response = self.get(next_url, params=next_params, extra_headers=extra_headers)
            if response.status_code != 200:
                raise CollectorError(
                    f"GET {next_url}: Graph returned {response.status_code}"
                )
            payload = response.json()
            yield from payload.get("value", [])
            next_url = payload.get("@odata.nextLink")
            next_params = None  # nextLink already carries the query


def _parse_graph_ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _credential_metadata(
    obj: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], str, int | None]:
    """Extract credential METADATA (never values) + known-absent semantics.

    Returns ``(credentials, credential_type, rotation_days)``.
    ``credential_type`` uses the repository's known-absent convention: ``""``
    means "positively known to have no credentials" (the lists were returned
    and are empty), while a non-empty value names what exists.
    ``rotation_days`` is the validity window of the newest credential.
    """
    credentials: list[dict[str, Any]] = []
    kinds: set[str] = set()
    for graph_key, kind in (("keyCredentials", "certificate"), ("passwordCredentials", "secret")):
        for item in obj.get(graph_key) or []:
            if not isinstance(item, Mapping):
                continue
            kinds.add(kind)
            credentials.append(
                {
                    "type": kind,
                    "key_id": str(item.get("keyId") or ""),
                    "valid_from": item.get("startDateTime"),
                    "expires_at": item.get("endDateTime"),
                }
            )
    credential_type = "+".join(sorted(kinds)) if kinds else ""
    rotation_days: int | None = None
    newest: tuple[datetime, datetime] | None = None
    for item in credentials:
        start = _parse_graph_ts(item.get("valid_from"))
        end = _parse_graph_ts(item.get("expires_at"))
        if start is None or end is None:
            continue
        if newest is None or end > newest[1]:
            newest = (start, end)
    if newest is not None:
        rotation_days = max(0, (newest[1] - newest[0]).days)
    credentials.sort(key=lambda item: (str(item["type"]), str(item["key_id"])))
    return credentials, credential_type, rotation_days


def _owner_entries(owners: Sequence[Mapping[str, Any]]) -> list[dict[str, str]]:
    """UPN + object id only (ASSUM-01 / GAP-GDPR-02); non-user owners skipped."""
    entries = [
        {"id": str(owner.get("id") or ""), "upn": str(owner["userPrincipalName"])}
        for owner in owners
        if owner.get("userPrincipalName")
    ]
    entries.sort(key=lambda entry: entry["upn"])
    return entries


def _is_agent_tagged(obj: Mapping[str, Any]) -> bool:
    tags = obj.get("tags")
    return isinstance(tags, list) and AGENT_TAG in tags


def _source(collected_at: str, raw_ref: str) -> dict[str, Any]:
    return {
        "collector": COLLECTOR_NAME,
        "collected_at": collected_at,
        "raw_ref": raw_ref,  # Graph resource path — NEVER a payload
        "trust_class": "declared",
    }


class EntraCollector:
    """Read-only Entra inventory: applications, service principals, owners."""

    name = COLLECTOR_NAME

    def __init__(
        self,
        settings: EntraSettings,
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
                "graph_base_url": settings.graph_base_url,
                "authority": settings.authority,
            },
        )

    # -- auth -------------------------------------------------------------------

    def _acquire_token(self) -> str:
        settings = self._settings
        form: dict[str, str] = {
            "grant_type": "client_credentials",
            "client_id": settings.client_id,
            "scope": settings.scope,
        }
        if settings.client_certificate_path:
            pem_bytes = Path(settings.client_certificate_path).read_bytes()
            form["client_assertion_type"] = CLIENT_ASSERTION_TYPE
            form["client_assertion"] = build_client_assertion(
                settings, pem_bytes, now=self._now()
            )
        elif settings.client_secret:
            log.warning(
                "entra_secret_fallback",
                detail="client secret in use; certificate credential is the "
                "SEC-D3 preference (expiry <= 180 days either way)",
            )
            form["client_secret"] = settings.client_secret
        else:
            raise CollectorConfigError(
                "entra: no credential configured (set client_certificate_path "
                "or the client secret environment variable)"
            )
        response = self._http.post_form(settings.token_url, data=form)
        if response.status_code != 200:
            raise CollectorError(
                f"entra: token endpoint returned {response.status_code}"
            )
        token = response.json().get("access_token")
        if not isinstance(token, str) or not token:
            raise CollectorError("entra: token response carries no access_token")
        return token

    # -- mapping ------------------------------------------------------------------

    def _graph_url(self, resource: str) -> str:
        return f"{self._settings.graph_base_url}/{GRAPH_API_VERSION}{resource}"

    def _map_application(
        self,
        app: Mapping[str, Any],
        owners: Sequence[Mapping[str, Any]],
        collected_at: str,
    ) -> list[dict[str, Any]]:
        # NOTE: the identifier scan treats a bare dotted "<x>.org" code token
        # as a domain; keep the attribute access on self._settings.
        org = self._settings.org
        app_id = str(app.get("appId") or app.get("id") or "")
        object_id = str(app.get("id") or "")
        raw_ref = f"/{GRAPH_API_VERSION}/applications/{object_id}"
        credentials, credential_type, rotation_days = _credential_metadata(app)
        owner_entries = _owner_entries(owners)
        identity_urn = f"agentspm:identity:{org}:app-{app_id}"
        identity: dict[str, Any] = {
            "id": identity_urn,
            "kind": "Identity",
            "schema_version": "0.1",
            "name": app.get("displayName"),
            "type": "app-registration",
            "credential_type": credential_type,
            # Known-absent convention: owners were LISTED; empty means
            # "positively no user owner" (""), not unknown (null).
            "owner": owner_entries[0]["upn"] if owner_entries else "",
            "x-entra": {
                "object_id": object_id,
                "app_id": app_id,
                "agent_tagged": _is_agent_tagged(app),
                "owners": owner_entries,
                "credentials": credentials,
            },
            "source": _source(collected_at, raw_ref),
        }
        if rotation_days is not None:
            identity["rotation_days"] = rotation_days
        documents = [identity]
        if _is_agent_tagged(app):
            documents.append(
                {
                    "id": f"agentspm:agent:{org}:{app_id}",
                    "kind": "Agent",
                    "schema_version": "0.1",
                    "name": app.get("displayName"),
                    "owner": owner_entries[0]["upn"] if owner_entries else "",
                    "edges": {"runs_as": identity_urn},
                    "source": _source(collected_at, raw_ref),
                }
            )
        return documents

    def _map_service_principal(
        self,
        sp: Mapping[str, Any],
        permissions: list[str],
        collected_at: str,
        *,
        emit_agent: bool,
    ) -> list[dict[str, Any]]:
        org = self._settings.org  # see the identifier-scan note above
        app_id = str(sp.get("appId") or sp.get("id") or "")
        object_id = str(sp.get("id") or "")
        raw_ref = f"/{GRAPH_API_VERSION}/servicePrincipals/{object_id}"
        credentials, credential_type, rotation_days = _credential_metadata(sp)
        identity_urn = f"agentspm:identity:{org}:sp-{app_id}"
        identity: dict[str, Any] = {
            "id": identity_urn,
            "kind": "Identity",
            "schema_version": "0.1",
            "name": sp.get("displayName"),
            "type": "service-principal",
            "credential_type": credential_type,
            "permissions": sorted(permissions),
            "x-entra": {
                "object_id": object_id,
                "app_id": app_id,
                "account_enabled": sp.get("accountEnabled"),
                "agent_tagged": _is_agent_tagged(sp),
                "credentials": credentials,
            },
            "source": _source(collected_at, raw_ref),
        }
        if rotation_days is not None:
            identity["rotation_days"] = rotation_days
        documents = [identity]
        if emit_agent and _is_agent_tagged(sp):
            documents.append(
                {
                    "id": f"agentspm:agent:{org}:{app_id}",
                    "kind": "Agent",
                    "schema_version": "0.1",
                    "name": sp.get("displayName"),
                    "edges": {"runs_as": identity_urn},
                    "source": _source(collected_at, raw_ref),
                }
            )
        return documents

    # -- collect ------------------------------------------------------------------

    def collect(self, state: Mapping[str, Any] | None = None) -> CollectResult:
        del state  # the Entra collector keeps no incremental state
        stats = CollectorStats()
        collected_at = (
            self._now().isoformat(timespec="seconds").replace("+00:00", "Z")
        )
        try:
            graph = GraphReadOnlyClient(self._http, self._acquire_token())
            raw_documents = self._collect_documents(graph, collected_at, stats)
        except (CollectorError, CollectorConfigError, httpx.HTTPError, OSError) as exc:
            reason = f"{type(exc).__name__}: {exc}"
            log.warning("entra_collect_partial", reason=reason)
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
        graph: GraphReadOnlyClient,
        collected_at: str,
        stats: CollectorStats,
    ) -> list[dict[str, Any]]:
        settings = self._settings
        select = {key: ",".join(fields) for key, fields in ATTR_WHITELIST.items()}
        documents: list[dict[str, Any]] = []
        agent_app_ids: set[str] = set()

        # Audit A12 (data minimization): when agent_tag_only is set, scope the
        # top-level application / service-principal queries to tagged objects
        # server-side instead of pulling the whole directory. tags/any(...) is
        # an advanced Graph query, so it requires $count=true plus the
        # ConsistencyLevel: eventual header on every page.
        tag_filter_params: dict[str, Any] = {}
        tag_filter_headers: dict[str, str] | None = None
        if settings.agent_tag_only:
            tag_filter_params = {
                "$filter": f"tags/any(a:a eq '{AGENT_TAG}')",
                "$count": "true",
            }
            tag_filter_headers = {"ConsistencyLevel": "eventual"}

        applications = list(
            graph.paged(
                self._graph_url("/applications"),
                params={
                    "$select": select["application"],
                    "$top": settings.page_size,
                    **tag_filter_params,
                },
                extra_headers=tag_filter_headers,
            )
        )
        for app in applications:
            object_id = str(app.get("id") or "")
            owners = list(
                graph.paged(
                    self._graph_url(f"/applications/{object_id}/owners"),
                    params={"$select": select["owner"]},
                )
            )
            documents.extend(self._map_application(app, owners, collected_at))
            if _is_agent_tagged(app):
                agent_app_ids.add(str(app.get("appId") or ""))

        grants_by_client: dict[str, list[str]] = {}
        if settings.include_grants:
            # DelegatedPermissionGrant.Read.All is required ONLY for this
            # listing (SEC-D3); it stays off unless explicitly configured.
            for grant in graph.paged(
                self._graph_url("/oauth2PermissionGrants"),
                params={"$top": settings.page_size},
            ):
                client_id = str(grant.get("clientId") or "")
                resource = str(grant.get("resourceId") or "")
                scopes = str(grant.get("scope") or "").split()
                grants_by_client.setdefault(client_id, []).extend(
                    f"delegated:{scope}@{resource}" for scope in scopes
                )

        for sp in graph.paged(
            self._graph_url("/servicePrincipals"),
            params={
                "$select": select["servicePrincipal"],
                "$top": settings.page_size,
                **tag_filter_params,
            },
            extra_headers=tag_filter_headers,
        ):
            object_id = str(sp.get("id") or "")
            permissions = [
                f"appRole:{assignment.get('appRoleId')}@{assignment.get('resourceId')}"
                for assignment in graph.paged(
                    self._graph_url(f"/servicePrincipals/{object_id}/appRoleAssignments"),
                    params={"$select": select["appRoleAssignment"]},
                )
            ]
            permissions.extend(grants_by_client.get(object_id, []))
            # An Agent node for this appId may already exist from the tagged
            # app registration; emit from the SP only when it does not.
            emit_agent = str(sp.get("appId") or "") not in agent_app_ids
            documents.extend(
                self._map_service_principal(
                    sp, permissions, collected_at, emit_agent=emit_agent
                )
            )
        if not applications:
            stats.warn("entra: zero app registrations returned", collector=self.name)
        return documents


@register_collector(COLLECTOR_NAME)
def _entra_factory(config: Mapping[str, Any], env: Mapping[str, str]) -> EntraCollector:
    return EntraCollector(
        EntraSettings.from_config(config, env),
        http_settings=HttpSettings.from_env(env),
    )
