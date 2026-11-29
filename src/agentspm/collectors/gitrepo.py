"""GitHub/GitLab read-only repository collector (declared inventory).

ASSUM-03: both providers can list and read the interesting files through
their tree + raw-content APIs — **no clone**:

* GitHub: ``GET /repos/{owner}/{repo}/git/trees/{ref}?recursive=1`` +
  ``GET /repos/{owner}/{repo}/contents/{path}`` with the raw media type.
* GitLab: ``GET /api/v4/projects/{id}/repository/tree?recursive=true`` +
  ``GET /api/v4/projects/{id}/repository/files/{path}/raw``.

What it looks for (declared agent surface in a repository):

* ``.mcp.json`` — MCP server declarations -> **Tool** nodes with
  ``type: mcp`` (the schema's representation of an MCP server; there is no
  separate MCPServer kind in schema v0.1),
* ``SKILL.md`` — skills (YAML frontmatter parsed when present) -> **Skill**,
* ``agents/*.yaml`` — declared agent manifests -> **Agent** (whitelisted
  keys only: name/owner/team/lifecycle/framework + edges passed through to
  schema validation).

Safety rails: tokens come from the environment only (GitHub fine-grained /
App token, GitLab ``read_api`` — read-only), parsing is ``yaml.safe_load``
exclusively, per-file size limit (default 1 MiB), per-repo matched-file cap,
request timeouts from the shared client. A file that fails to parse is
dropped and logged — never repaired. Everything this collector emits carries
``trust_class: declared`` (provenance class for self-declared repo content).
``raw_ref`` is ``<repo>@<ref>:<path>`` — a pointer, never content.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal
from urllib.parse import quote

import httpx
import structlog
import yaml

from agentspm.collectors.base import (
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
)
from agentspm.models import AssetDocument
from agentspm.validate import DocumentValidator

log = structlog.get_logger(__name__)

COLLECTOR_NAME = "gitrepo"

MCP_FILE_RE = re.compile(r"(?:^|/)\.mcp\.json$")
SKILL_FILE_RE = re.compile(r"(?:^|/)SKILL\.md$")
AGENT_FILE_RE = re.compile(r"(?:^|/)agents/[^/]+\.ya?ml$")

#: Declared agent-manifest keys copied into the Agent document (whitelist).
AGENT_MANIFEST_KEYS = ("name", "owner", "team", "lifecycle", "framework", "edges")

DEFAULT_MAX_FILE_BYTES = 1024 * 1024  # 1 MiB
DEFAULT_MAX_FILES_PER_REPO = 200


@dataclass(frozen=True)
class RepoFile:
    path: str
    size: int | None  # GitLab's tree API reports no size; enforced post-fetch
    blob_sha: str | None


@dataclass(frozen=True)
class GitRepoSettings:
    provider: Literal["github", "gitlab"]
    base_url: str
    repos: tuple[str, ...]
    org: str = "org"
    ref: str | None = None  # None -> the repository's default branch
    token: str | None = None
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    max_files_per_repo: int = DEFAULT_MAX_FILES_PER_REPO
    #: Namespace segments a manifest-declared agent URN may use (audit 2A5):
    #: ``agentspm:agent:<namespace>:<name>``. Defaults to the collector's own
    #: ``org`` — a scanned repo must not quietly declare documents under
    #: another organisation's URN space.
    urn_namespaces: tuple[str, ...] = ()
    #: ``warn`` (default): an out-of-namespace URN is kept but flagged;
    #: ``enforce``: the declared URN is refused and replaced with the
    #: repo-derived one (the manifest stays visible under its own namespace).
    urn_binding: Literal["warn", "enforce"] = "warn"

    @classmethod
    def from_config(
        cls, config: Mapping[str, Any], env: Mapping[str, str]
    ) -> GitRepoSettings:
        provider = str(config.get("provider") or "github").lower()
        if provider not in ("github", "gitlab"):
            raise CollectorConfigError(
                f"gitrepo: provider must be 'github' or 'gitlab', got {provider!r}"
            )
        token_env = secret_env_name(
            config, "token_env", "AGENTSPM_GITREPO_TOKEN", collector=COLLECTOR_NAME
        )
        repos_raw = config.get("repos") or []
        repos = tuple(str(repo) for repo in repos_raw if repo)
        if not repos:
            raise CollectorConfigError("gitrepo: config value 'repos' must not be empty")
        org = str(config.get("org") or "org")
        namespaces_raw = config.get("urn_namespaces") or []
        namespaces = tuple(str(ns) for ns in namespaces_raw if ns)
        binding = str(config.get("urn_binding") or "warn").lower()
        if binding not in ("warn", "enforce"):
            raise CollectorConfigError(
                f"gitrepo: urn_binding must be 'warn' or 'enforce', got {binding!r}"
            )
        return cls(
            provider="github" if provider == "github" else "gitlab",
            base_url=require_str(config, "base_url", collector=COLLECTOR_NAME).rstrip("/"),
            repos=repos,
            org=org,
            ref=str(config["ref"]) if config.get("ref") else None,
            token=env.get(token_env) or None,
            max_file_bytes=int(config.get("max_file_bytes", DEFAULT_MAX_FILE_BYTES)),
            max_files_per_repo=int(
                config.get("max_files_per_repo", DEFAULT_MAX_FILES_PER_REPO)
            ),
            urn_namespaces=namespaces if namespaces else (org,),
            urn_binding="enforce" if binding == "enforce" else "warn",
        )


class _Provider:
    """Read-only provider adapter (tree listing + raw file content)."""

    def __init__(self, settings: GitRepoSettings, http: SharedHttpClient) -> None:
        self._settings = settings
        self._http = http
        headers: dict[str, str] = {}
        if settings.token:
            if settings.provider == "github":
                headers["Authorization"] = f"Bearer {settings.token}"
            else:
                headers["PRIVATE-TOKEN"] = settings.token
        self._headers = headers

    def _get(
        self,
        url: str,
        *,
        params: Mapping[str, Any] | None = None,
        accept: str | None = None,
    ) -> httpx.Response:
        headers = self._headers if not accept else {**self._headers, "Accept": accept}
        return self._http.get(url, headers=headers, params=params)

    def _json(self, url: str, *, params: Mapping[str, Any] | None = None) -> Any:
        response = self._get(url, params=params)
        if response.status_code != 200:
            raise CollectorError(f"GET {url}: {response.status_code}")
        return response.json()

    def default_ref(self, repo: str) -> str:
        if self._settings.ref:
            return self._settings.ref
        if self._settings.provider == "github":
            data = self._json(f"{self._settings.base_url}/repos/{repo}")
            return str(data.get("default_branch") or "main")
        encoded = quote(repo, safe="")
        data = self._json(f"{self._settings.base_url}/api/v4/projects/{encoded}")
        return str(data.get("default_branch") or "main")

    def tree(self, repo: str, ref: str) -> tuple[list[RepoFile], bool]:
        """List all blobs; returns ``(files, truncated)``."""
        if self._settings.provider == "github":
            data = self._json(
                f"{self._settings.base_url}/repos/{repo}/git/trees/{quote(ref, safe='')}",
                params={"recursive": "1"},
            )
            files = [
                RepoFile(
                    path=str(entry["path"]),
                    size=int(entry["size"]) if entry.get("size") is not None else None,
                    blob_sha=str(entry.get("sha")) if entry.get("sha") else None,
                )
                for entry in data.get("tree", [])
                if entry.get("type") == "blob"
            ]
            return files, bool(data.get("truncated", False))
        encoded = quote(repo, safe="")
        files = []
        page: str | None = "1"
        while page:
            response = self._get(
                f"{self._settings.base_url}/api/v4/projects/{encoded}/repository/tree",
                params={"recursive": "true", "ref": ref, "per_page": 100, "page": page},
            )
            if response.status_code != 200:
                raise CollectorError(
                    f"gitlab tree {repo}@{ref}: {response.status_code}"
                )
            files.extend(
                RepoFile(
                    path=str(entry["path"]),
                    size=None,  # GitLab tree entries carry no size
                    blob_sha=str(entry.get("id")) if entry.get("id") else None,
                )
                for entry in response.json()
                if entry.get("type") == "blob"
            )
            page = response.headers.get("X-Next-Page") or None
        return files, False

    def raw(self, repo: str, ref: str, path: str) -> str | None:
        """Fetch one file's raw content; ``None`` when it exceeds the limit."""
        if self._settings.provider == "github":
            # The raw media type makes the Contents API return the file bytes;
            # without it GitHub returns a JSON envelope with base64 `content`
            # (audit 2A4). The envelope is itself valid YAML, so parsing it as
            # the manifest silently produces a nonsense asset — defend twice:
            # ask for raw, and refuse a JSON response if a proxy ignored that.
            response = self._get(
                f"{self._settings.base_url}/repos/{repo}/contents/{quote(path)}",
                params={"ref": ref},
                accept="application/vnd.github.raw+json",
            )
            if response.status_code != 200:
                raise CollectorError(f"GET {repo}:{path}: {response.status_code}")
            content_type = response.headers.get("content-type", "")
            if content_type.split(";")[0].strip().endswith("json"):
                raise CollectorError(
                    f"GET {repo}:{path}: server returned the JSON Contents envelope, "
                    f"not raw file content (content-type {content_type!r}); the raw "
                    "media type was not honored, refusing to parse the envelope"
                )
            body = response.text
        else:
            encoded_repo = quote(repo, safe="")
            encoded_path = quote(path, safe="")
            response = self._get(
                f"{self._settings.base_url}/api/v4/projects/{encoded_repo}"
                f"/repository/files/{encoded_path}/raw",
                params={"ref": ref},
            )
            if response.status_code != 200:
                raise CollectorError(f"GET {repo}:{path}: {response.status_code}")
            body = response.text
        if len(body.encode("utf-8")) > self._settings.max_file_bytes:
            return None
        return body


def _safe_yaml(text: str, *, raw_ref: str) -> Any | None:
    """``yaml.safe_load`` with drop-and-log semantics (never repaired)."""
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        log.warning(
            "gitrepo_unparseable_file_dropped",
            collector=COLLECTOR_NAME,
            raw_ref=raw_ref,
            error=str(exc),
        )
        return None


def _frontmatter(text: str) -> dict[str, Any]:
    """Parse a leading ``---`` YAML frontmatter block; ``{}`` when absent."""
    if not text.startswith("---"):
        return {}
    parts = text.split("---", 2)
    if len(parts) < 3:
        return {}
    parsed = _safe_yaml(parts[1], raw_ref="<frontmatter>")
    return parsed if isinstance(parsed, dict) else {}


class GitRepoCollector:
    """Declared inventory from Git repositories (read-only, no clone)."""

    name = COLLECTOR_NAME

    def __init__(
        self,
        settings: GitRepoSettings,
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

    def _source(self, collected_at: str, raw_ref: str) -> dict[str, Any]:
        return {
            "collector": self.name,
            "collected_at": collected_at,
            "raw_ref": raw_ref,  # <repo>@<ref>:<path> — pointer, never content
            "trust_class": "declared",
        }

    # -- mapping ------------------------------------------------------------------

    def _map_mcp(
        self, repo: str, path: str, parsed: Any, collected_at: str, raw_ref: str
    ) -> list[dict[str, Any]]:
        if not isinstance(parsed, dict):
            return []
        servers = parsed.get("mcpServers")
        if not isinstance(servers, dict):
            return []
        org = self._settings.org
        repo_slug = urn_name_segment(repo)
        documents = []
        for server_name, spec in sorted(servers.items()):
            spec_map = spec if isinstance(spec, dict) else {}
            endpoint = spec_map.get("url")
            documents.append(
                {
                    "id": f"agentspm:tool:{org}:{repo_slug}-{urn_name_segment(server_name)}",
                    "kind": "Tool",
                    "schema_version": "0.1",
                    "name": str(server_name),
                    "type": "mcp",
                    "endpoint": str(endpoint) if endpoint else None,
                    "publisher": {"type": "git", "repo": repo},
                    "source": self._source(collected_at, raw_ref),
                }
            )
        return documents

    def _map_skill(
        self,
        repo: str,
        file: RepoFile,
        text: str,
        collected_at: str,
        raw_ref: str,
    ) -> list[dict[str, Any]]:
        meta = _frontmatter(text)
        parent = file.path.rsplit("/", 2)[-2] if "/" in file.path else "root"
        name = str(meta.get("name") or parent)
        org = self._settings.org
        document: dict[str, Any] = {
            "id": f"agentspm:skill:{org}:{urn_name_segment(repo)}-{urn_name_segment(name)}",
            "kind": "Skill",
            "schema_version": "0.1",
            "name": name,
            "repo_path": file.path,
            "publisher": {"type": "git", "repo": repo},
            "source": self._source(collected_at, raw_ref),
        }
        if file.blob_sha:
            document["hash"] = file.blob_sha
        if meta.get("version") is not None:
            document["version"] = str(meta["version"])
        allowed = meta.get("allowed_tools")
        if isinstance(allowed, list):
            document["allowed_tools"] = [str(tool) for tool in allowed]
        return [document]

    def _map_agent(
        self,
        repo: str,
        file: RepoFile,
        parsed: Any,
        collected_at: str,
        raw_ref: str,
        stats: CollectorStats,
    ) -> list[dict[str, Any]]:
        if not isinstance(parsed, dict):
            log.warning(
                "gitrepo_agent_manifest_not_a_mapping",
                collector=self.name,
                raw_ref=raw_ref,
            )
            return []
        settings = self._settings
        org = self._settings.org
        stem = file.path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
        fallback = f"agentspm:agent:{org}:{urn_name_segment(repo)}-{urn_name_segment(stem)}"
        declared_id = parsed.get("id")
        urn = fallback
        if isinstance(declared_id, str) and declared_id.startswith("agentspm:agent:"):
            urn = str(declared_id)
            # Bind manifest-declared URNs to the configured namespace(s)
            # (audit 2A5): a scanned repo must not quietly declare documents
            # under another organisation's URN space. Same-namespace URNs stay
            # untouched — that is the intended gateway<->git join on URN
            # equality. Default is warn-and-keep (surgical); `urn_binding:
            # enforce` refuses the foreign URN and keeps the manifest visible
            # under its repo-derived URN instead.
            allowed = settings.urn_namespaces or (org,)
            namespace = urn.split(":")[2] if len(urn.split(":")) >= 4 else ""
            if namespace not in allowed:
                if settings.urn_binding == "enforce":
                    stats.warn(
                        f"urn-binding: {raw_ref} declared agent URN '{urn}' outside "
                        f"the allowed namespace(s) {sorted(allowed)}; replaced with "
                        f"'{fallback}' (urn_binding: enforce)",
                        repo=repo,
                    )
                    urn = fallback
                else:
                    stats.warn(
                        f"urn-binding: {raw_ref} declares agent URN '{urn}' outside "
                        f"the allowed namespace(s) {sorted(allowed)}; kept as "
                        "declared — set gitrepo.urn_binding: enforce to pin "
                        "manifests to their repo namespace",
                        repo=repo,
                    )
        document: dict[str, Any] = {
            "id": urn,
            "kind": "Agent",
            "schema_version": "0.1",
            "publisher": {"type": "git", "repo": repo},
            "source": self._source(collected_at, raw_ref),
        }
        for key in AGENT_MANIFEST_KEYS:
            if key in parsed:
                document[key] = parsed[key]
        return [document]

    # -- collect ------------------------------------------------------------------

    def collect(self, state: Mapping[str, Any] | None = None) -> CollectResult:
        del state  # the gitrepo collector keeps no incremental state
        stats = CollectorStats()
        collected_at = self._now().isoformat(timespec="seconds").replace("+00:00", "Z")
        provider = _Provider(self._settings, self._http)
        raw_documents: list[dict[str, Any]] = []
        complete = True
        reasons: list[str] = []
        for repo in self._settings.repos:
            try:
                raw_documents.extend(
                    self._collect_repo(provider, repo, collected_at, stats)
                )
            except (CollectorError, httpx.HTTPError, OSError) as exc:
                complete = False
                reasons.append(f"{repo}: {type(exc).__name__}: {exc}")
                log.warning("gitrepo_repo_failed", repo=repo, error=str(exc))
        # Same agent URN declared by TWO DIFFERENT repositories is a collision
        # worth seeing (audit 2A5): in-batch dedupe keeps the first manifest,
        # but which repository owns the URN is an operator decision.
        declared_by: dict[str, set[str]] = {}
        for document in raw_documents:
            if document.get("kind") != "Agent":
                continue
            repo_name = str((document.get("publisher") or {}).get("repo", ""))
            declared_by.setdefault(str(document["id"]), set()).add(repo_name)
        for urn in sorted(declared_by):
            repos_declaring = declared_by[urn]
            if len(repos_declaring) > 1:
                stats.warn(
                    f"urn-binding: agent URN '{urn}' is declared by multiple "
                    f"repositories ({', '.join(sorted(repos_declaring))}); the "
                    "first manifest in the batch wins — review which repository "
                    "owns the URN",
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
            documents=documents if complete else (),
            complete=complete,
            reason="; ".join(reasons) if reasons else None,
            dropped=self._validator.dropped_by_collector.get(self.name, 0),
            warnings=tuple(stats.warnings) + dedupe_warnings,
        )

    def _collect_repo(
        self,
        provider: _Provider,
        repo: str,
        collected_at: str,
        stats: CollectorStats,
    ) -> list[dict[str, Any]]:
        settings = self._settings
        ref = provider.default_ref(repo)
        files, truncated = provider.tree(repo, ref)
        if truncated:
            raise CollectorError(f"tree listing for {repo}@{ref} is truncated")
        matched = [
            file
            for file in files
            if MCP_FILE_RE.search(file.path)
            or SKILL_FILE_RE.search(file.path)
            or AGENT_FILE_RE.search(file.path)
        ]
        if len(matched) > settings.max_files_per_repo:
            stats.warn(
                f"{repo}: {len(matched)} matched files exceed the per-repo cap "
                f"({settings.max_files_per_repo}); excess files skipped",
                repo=repo,
            )
            matched = matched[: settings.max_files_per_repo]
        documents: list[dict[str, Any]] = []
        for file in matched:
            raw_ref = f"{repo}@{ref}:{file.path}"
            if file.size is not None and file.size > settings.max_file_bytes:
                stats.warn(
                    f"{raw_ref}: {file.size} bytes exceed the "
                    f"{settings.max_file_bytes}-byte limit; skipped",
                    repo=repo,
                )
                continue
            text = provider.raw(repo, ref, file.path)
            if text is None:
                stats.warn(f"{raw_ref}: content exceeds the size limit; skipped", repo=repo)
                continue
            if MCP_FILE_RE.search(file.path):
                parsed = _safe_yaml(text, raw_ref=raw_ref)
                documents.extend(self._map_mcp(repo, file.path, parsed, collected_at, raw_ref))
            elif SKILL_FILE_RE.search(file.path):
                documents.extend(self._map_skill(repo, file, text, collected_at, raw_ref))
            else:
                parsed = _safe_yaml(text, raw_ref=raw_ref)
                if parsed is None:
                    continue  # dropped + logged by _safe_yaml
                documents.extend(
                    self._map_agent(repo, file, parsed, collected_at, raw_ref, stats)
                )
        return documents


@register_collector(COLLECTOR_NAME)
def _gitrepo_factory(
    config: Mapping[str, Any], env: Mapping[str, str]
) -> GitRepoCollector:
    return GitRepoCollector(
        GitRepoSettings.from_config(config, env),
        http_settings=HttpSettings.from_env(env),
    )
