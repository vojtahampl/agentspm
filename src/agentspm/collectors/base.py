"""Collector foundation: protocol, shared HTTP client, configuration (FR-D5).

Design goals (binding, from the F4 delta addendum and the dev plan):

* **FR-D5 — provider-agnostic core.** :class:`Collector` is a structural
  protocol: a new IdP/source collector plugs in by implementing ``name`` +
  ``collect()`` and registering a factory; nothing in the core pipeline
  (validate/merge/derive) changes. Entra is the first implementation, not a
  special case.
* **Tenant-agnostic configuration.** All tenant/instance identity comes from
  environment variables (``AGENTSPM_*``) referenced by
  ``deploy/agentspm.example.yaml`` via ``${VAR}`` placeholders; nothing
  tenant-specific is ever hard-coded (NFR-D1).
* **One shared HTTP client** (:class:`SharedHttpClient`): timeouts, bounded
  retries with exponential backoff + jitter, ``Retry-After`` honored on 429
  (Graph throttling behavior) and on 503, proxy/CA trust from the
  environment. Tests inject an ``httpx.MockTransport`` — no collector test
  ever touches the network.
* **Read-only by design (INV-01).** Collectors observe; they never mutate a
  source. The only non-GET request any collector issues is the OAuth token
  POST to the *authority*, never to the data source itself.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from random import random as _default_rng
from typing import Any, Protocol, runtime_checkable

import httpx
import structlog
import yaml

from agentspm.models import AssetDocument

log = structlog.get_logger(__name__)

#: meta key prefix under which the runner persists per-collector state.
STATE_META_PREFIX = "collector_state:"

#: HTTP statuses that are retried (throttling / transient upstream errors).
RETRY_STATUSES = frozenset({429, 502, 503, 504})

#: Upper bound for a server-supplied Retry-After delay (seconds).
MAX_RETRY_AFTER_SECONDS = 300.0

ENV_HTTP_TIMEOUT = "AGENTSPM_HTTP_TIMEOUT"
ENV_HTTP_MAX_ATTEMPTS = "AGENTSPM_HTTP_MAX_ATTEMPTS"
ENV_CA_BUNDLE = "AGENTSPM_CA_BUNDLE"
ENV_PROXY = "AGENTSPM_HTTPS_PROXY"


class CollectorError(Exception):
    """A collector could not complete its collect (the run degrades to partial)."""


class CollectorConfigError(CollectorError):
    """The collector configuration is unusable (missing required values)."""


@dataclass(frozen=True)
class CollectResult:
    """Outcome of one ``collect()`` call.

    ``complete=False`` marks a partial collect: merge keeps the previous
    snapshot of this source and sets the partial-scan marker (the report
    shows staleness). ``unchanged=True`` means the source attested (e.g. via
    ETag/304) that nothing changed: the runner skips the merge entirely and
    the previous snapshot simply remains current.

    ``events`` carries chain-verified gateway events (derive-stage input,
    never documents). ``state`` is persisted by the runner under
    ``collector_state:<name>`` in ``meta`` and handed back on the next run.

    ``verified_at`` (audit 2A3): on an unchanged collect, the RFC3339 time at
    which the source re-attested the snapshot as current. The runner then
    refreshes ``collected_at`` on this collector's contributions — an
    unchanged source is *fresh*, not stale.
    """

    collector: str
    documents: tuple[AssetDocument, ...] = ()
    complete: bool = True
    unchanged: bool = False
    reason: str | None = None
    events: tuple[Mapping[str, Any], ...] = ()
    state: Mapping[str, Any] | None = None
    dropped: int = 0
    warnings: tuple[str, ...] = ()
    verified_at: str | None = None


@runtime_checkable
class Collector(Protocol):
    """Structural protocol every collector implements (FR-D5).

    Adding a collector for another IdP or source means: implement this
    protocol, register a factory with :func:`register_collector`, add a
    config section — zero changes to the core pipeline.
    """

    name: str

    def collect(self, state: Mapping[str, Any] | None = None) -> CollectResult:
        """Collect once; never raise for source-side failures (return partial)."""
        ...  # pragma: no cover - protocol


#: factory(collector_config, env) -> Collector
CollectorFactory = Callable[[Mapping[str, Any], Mapping[str, str]], Collector]

_REGISTRY: dict[str, CollectorFactory] = {}


def register_collector(name: str) -> Callable[[CollectorFactory], CollectorFactory]:
    """Register a collector factory under ``name`` (module import time)."""

    def decorator(factory: CollectorFactory) -> CollectorFactory:
        _REGISTRY[name] = factory
        return factory

    return decorator


def collector_registry() -> Mapping[str, CollectorFactory]:
    return dict(_REGISTRY)


# -- configuration ------------------------------------------------------------


def expand_env(value: Any, env: Mapping[str, str]) -> Any:
    """Resolve ``${VAR}`` placeholders from the environment (FR-D5).

    A string that is exactly one placeholder resolves to the variable's value
    or ``None`` when unset (unknown, never a guess — INV-02); collectors then
    fail their own required-value checks with a readable message.
    """
    if isinstance(value, dict):
        return {key: expand_env(item, env) for key, item in value.items()}
    if isinstance(value, list):
        return [expand_env(item, env) for item in value]
    if isinstance(value, str) and value.startswith("${") and value.endswith("}"):
        return env.get(value[2:-1])
    return value


def load_config(path: Path, env: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Load the deployment YAML and resolve ``${VAR}`` references."""
    environment = env if env is not None else os.environ
    with path.open(encoding="utf-8") as handle:
        raw = yaml.safe_load(handle)
    if not isinstance(raw, dict):
        raise CollectorConfigError(f"config {path} must be a YAML mapping")
    expanded: dict[str, Any] = expand_env(raw, environment)
    return expanded


def require_str(config: Mapping[str, Any], key: str, *, collector: str) -> str:
    """Fetch a required string config value with a readable failure."""
    value = config.get(key)
    if not isinstance(value, str) or not value:
        raise CollectorConfigError(
            f"collector {collector!r}: required config value {key!r} is missing "
            f"(set it in the deploy YAML or the referenced AGENTSPM_* variable)"
        )
    return value


def secret_env_name(
    config: Mapping[str, Any], key: str, default: str, *, collector: str
) -> str:
    """Resolve the NAME of the environment variable a collector reads a secret
    from, constrained to the ``AGENTSPM_*`` namespace (audit 2A1).

    A collector must not be steerable — by a planted config — into reading an
    arbitrary process environment variable (a cloud credential, another app's
    secret) and sending its value to a configured endpoint. The default and any
    override must name an ``AGENTSPM_*`` variable; anything else is refused.
    """
    name = str(config.get(key) or default)
    if not name.startswith("AGENTSPM_"):
        raise CollectorConfigError(
            f"collector {collector!r}: {key!r} must name an AGENTSPM_* environment "
            f"variable (got {name!r}); a collector only reads secrets from its own "
            "namespace"
        )
    return name


@dataclass(frozen=True)
class HttpSettings:
    """Shared HTTP behavior; everything overridable from the environment."""

    timeout_seconds: float = 30.0
    max_attempts: int = 4
    backoff_base_seconds: float = 0.5
    backoff_cap_seconds: float = 30.0
    ca_bundle: str | None = None
    proxy: str | None = None

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> HttpSettings:
        environment = env if env is not None else os.environ
        timeout = float(environment.get(ENV_HTTP_TIMEOUT, "30"))
        attempts = int(environment.get(ENV_HTTP_MAX_ATTEMPTS, "4"))
        return cls(
            timeout_seconds=timeout,
            max_attempts=max(1, attempts),
            ca_bundle=environment.get(ENV_CA_BUNDLE) or None,
            proxy=environment.get(ENV_PROXY) or None,
        )


def _parse_retry_after(value: str | None) -> float | None:
    """Parse a ``Retry-After`` header (delta-seconds form); bounded."""
    if value is None:
        return None
    try:
        seconds = float(value.strip())
    except ValueError:
        return None
    if seconds < 0:
        return None
    return min(seconds, MAX_RETRY_AFTER_SECONDS)


class SharedHttpClient:
    """The one HTTP client all collectors share (timeouts, retries, trust).

    Retry policy: transient transport errors and :data:`RETRY_STATUSES` are
    retried up to ``max_attempts`` with exponential backoff + jitter;
    a ``Retry-After`` header (429/503 — Graph throttling contract) overrides
    the computed delay. After the retry budget the last response is returned
    (callers degrade to a partial collect) or, for transport errors,
    :class:`CollectorError` is raised.

    Trust: ``ca_bundle``/``proxy`` come from ``AGENTSPM_CA_BUNDLE`` /
    ``AGENTSPM_HTTPS_PROXY``; ``trust_env=True`` additionally honors the
    standard ``HTTPS_PROXY``/``SSL_CERT_FILE`` variables. Tests always inject
    an ``httpx.MockTransport`` — no network.
    """

    def __init__(
        self,
        settings: HttpSettings,
        *,
        base_url: str = "",
        headers: Mapping[str, str] | None = None,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] | None = None,
        rng: Callable[[], float] | None = None,
    ) -> None:
        self._settings = settings
        self._sleep = sleep if sleep is not None else time.sleep
        self._rng = rng if rng is not None else _default_rng
        verify: str | bool = settings.ca_bundle if settings.ca_bundle else True
        client_kwargs: dict[str, Any] = {
            "base_url": base_url,
            "timeout": settings.timeout_seconds,
            "headers": dict(headers) if headers else None,
            "trust_env": True,
        }
        if transport is not None:
            # Mock transports handle everything; verify/proxy are TLS-level
            # concerns of the real transport and are not passed alongside.
            client_kwargs["transport"] = transport
        else:  # pragma: no cover - real network path, never hit in tests
            client_kwargs["verify"] = verify
            if settings.proxy:
                client_kwargs["proxy"] = settings.proxy
        self._client = httpx.Client(**client_kwargs)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> SharedHttpClient:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def _backoff_delay(self, attempt: int) -> float:
        base = min(
            self._settings.backoff_cap_seconds,
            self._settings.backoff_base_seconds * float(2 ** (attempt - 1)),
        )
        # Jitter in [0.5, 1.5) x base — desynchronizes retry storms.
        return float(base * (0.5 + self._rng()))

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        data: Mapping[str, str] | None = None,
    ) -> httpx.Response:
        attempt = 0
        while True:
            try:
                response = self._client.request(
                    method, url, headers=headers, params=params, data=data
                )
            except httpx.TransportError as exc:
                attempt += 1
                if attempt >= self._settings.max_attempts:
                    raise CollectorError(
                        f"{method} {url}: transport error after "
                        f"{attempt} attempt(s): {exc}"
                    ) from exc
                delay = self._backoff_delay(attempt)
                log.warning(
                    "http_retry_transport_error",
                    method=method,
                    url=str(url),
                    attempt=attempt,
                    delay_seconds=round(delay, 3),
                    error=str(exc),
                )
                self._sleep(delay)
                continue
            if response.status_code in RETRY_STATUSES:
                attempt += 1
                if attempt >= self._settings.max_attempts:
                    return response  # caller degrades to a partial collect
                retry_after = _parse_retry_after(response.headers.get("Retry-After"))
                delay = retry_after if retry_after is not None else self._backoff_delay(attempt)
                log.warning(
                    "http_retry_status",
                    method=method,
                    url=str(url),
                    status=response.status_code,
                    attempt=attempt,
                    delay_seconds=round(delay, 3),
                    retry_after_honored=retry_after is not None,
                )
                self._sleep(delay)
                continue
            return response

    def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
    ) -> httpx.Response:
        return self.request("GET", url, headers=headers, params=params)

    def post_form(
        self,
        url: str,
        *,
        data: Mapping[str, str],
        headers: Mapping[str, str] | None = None,
    ) -> httpx.Response:
        """Form POST — used exclusively for OAuth token endpoints (INV-01)."""
        return self.request("POST", url, headers=headers, data=data)


# -- shared helpers -----------------------------------------------------------


def dedupe_documents(
    documents: Iterable[AssetDocument],
) -> tuple[tuple[AssetDocument, ...], tuple[str, ...]]:
    """Drop in-batch URN duplicates (first wins) — the store PK requires it."""
    seen: dict[str, AssetDocument] = {}
    warnings: list[str] = []
    for document in documents:
        urn = document.id
        if urn in seen:
            warnings.append(f"duplicate document id {urn} within one batch (kept first)")
            log.warning("duplicate_document_in_batch", asset_id=urn)
            continue
        seen[urn] = document
    return tuple(seen.values()), tuple(warnings)


_URN_NAME_SAFE = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._@-"
)


def urn_name_segment(raw: str) -> str:
    """Sanitize an arbitrary string into a valid URN ``<name>`` segment."""
    cleaned = "".join(ch if ch in _URN_NAME_SAFE else "-" for ch in raw.strip())
    cleaned = cleaned.strip("-")
    if not cleaned or not cleaned[0].isalnum():
        cleaned = "x" + cleaned
    return cleaned


#: Hard cap on pagination follow-through (audit 2A10): a runaway or hostile
#: nextLink chain must terminate rather than loop forever.
MAX_PAGINATION_PAGES = 10_000


def assert_same_origin(reference: str, candidate: str, *, collector: str) -> None:
    """Refuse to follow a paginated ``nextLink`` to a different scheme+host than
    the first request (audit 2A10). The next URL comes from the response body;
    without this a tampered feed could redirect the bearer-token-bearing call to
    a host of its choosing."""
    from urllib.parse import urlparse

    ref, cand = urlparse(reference), urlparse(candidate)
    if (cand.scheme, (cand.hostname or "").lower()) != (
        ref.scheme, (ref.hostname or "").lower()
    ):
        raise CollectorError(
            f"collector {collector!r}: refusing to follow pagination to a different "
            f"origin ({cand.scheme}://{cand.hostname}); nextLink must stay on "
            f"{ref.scheme}://{ref.hostname}"
        )


def is_insecure_base_url(base_url: str) -> bool:
    """True for ``http://`` on a non-loopback host (credentials cross the wire).

    Loopback (127.0.0.0/8, ::1, localhost) is fine — local demos and
    SSH-tunnelled endpoints ride plaintext without touching the network
    (audit 0.1.5)."""
    from urllib.parse import urlparse

    parsed = urlparse(base_url)
    if parsed.scheme != "http":
        return False
    host = (parsed.hostname or "").lower()
    return host not in {"localhost", "::1"} and not host.startswith("127.")


def warn_insecure_base_urls(
    logger: Any, collector: str, urls: Mapping[str, str]
) -> None:
    """Log one WARN per configured ``http://`` non-loopback endpoint (audit A9).

    A bearer token or client assertion sent to such a URL crosses the network
    in cleartext. Collectors call this from ``__init__`` so a misconfigured
    endpoint surfaces at construction, not mid-collect. ``urls`` maps the
    setting name (e.g. ``"authority"``) to its configured value."""
    for setting, url in urls.items():
        if url and is_insecure_base_url(url):
            logger.warning(
                "collector_insecure_transport",
                collector=collector,
                setting=setting,
                detail="http:// on a non-loopback host — the bearer token / "
                "client credential crosses the network in cleartext; use https://",
            )


@dataclass
class CollectorStats:
    """Small mutable accumulator for warnings during one collect."""

    warnings: list[str] = field(default_factory=list)

    def warn(self, message: str, **kwargs: Any) -> None:
        self.warnings.append(message)
        log.warning("collector_warning", message=message, **kwargs)


__all__ = [
    "MAX_PAGINATION_PAGES",
    "RETRY_STATUSES",
    "STATE_META_PREFIX",
    "CollectResult",
    "Collector",
    "CollectorConfigError",
    "CollectorError",
    "CollectorFactory",
    "CollectorStats",
    "HttpSettings",
    "SharedHttpClient",
    "assert_same_origin",
    "collector_registry",
    "dedupe_documents",
    "expand_env",
    "is_insecure_base_url",
    "load_config",
    "register_collector",
    "require_str",
    "secret_env_name",
    "urn_name_segment",
    "warn_insecure_base_urls",
]
