"""gitrepo collector: tree+raw listing, safe_load, limits, declared trust."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from structlog.testing import capture_logs

from agentspm.collectors.base import HttpSettings
from agentspm.collectors.gitrepo import (
    GitRepoCollector,
    GitRepoSettings,
)
from agentspm.graph.merge import CollectorBatch, merge_batch
from agentspm.graph.store import GraphStore
from agentspm.models import AssetDocument
from agentspm.validate import DocumentValidator

from .conftest import RecordingTransport, fixed_now

GITHUB_API = "https://api.github.com"
GITLAB = "https://gitlab.example.com"
REPO = "ai/agents-monorepo"

MCP_JSON = json.dumps(
    {
        "mcpServers": {
            "servicenow": {"url": "https://mcp.example.com/servicenow"},
            "local-files": {"command": "files-mcp"},
        }
    }
)
SKILL_MD = (
    "---\n"
    "name: claims-playbook\n"
    "version: 1.2.0\n"
    "allowed_tools:\n"
    "  - search\n"
    "---\n"
    "# Claims playbook\n"
)
AGENT_YAML = (
    "name: Repo triage agent\n"
    "owner: alice.admin@example.com\n"
    "lifecycle: dev\n"
    "framework: langgraph\n"
    "edges:\n"
    "  uses_model:\n"
    "    - agentspm:model:contoso:azure-gpt5-sweden\n"
)
BROKEN_YAML = "name: [unclosed\n  owner: {{bad\n"

FILES: dict[str, str] = {
    ".mcp.json": MCP_JSON,
    "skills/claims/SKILL.md": SKILL_MD,
    "agents/triage.yaml": AGENT_YAML,
    "agents/broken.yaml": BROKEN_YAML,
    "README.md": "# not collected\n",
}
BIG_FILE = "big/.mcp.json"


def _github_handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    if path == f"/repos/{REPO}":
        return httpx.Response(200, json={"default_branch": "main"})
    if path == f"/repos/{REPO}/git/trees/main":
        tree = [
            {"path": name, "type": "blob", "size": len(content), "sha": f"sha-{name}"}
            for name, content in FILES.items()
        ]
        tree.append(
            {"path": BIG_FILE, "type": "blob", "size": 2 * 1024 * 1024, "sha": "sha-big"}
        )
        tree.append({"path": "skills", "type": "tree", "sha": "sha-tree"})
        return httpx.Response(200, json={"tree": tree, "truncated": False})
    if path.startswith(f"/repos/{REPO}/contents/"):
        name = path.removeprefix(f"/repos/{REPO}/contents/")
        if name in FILES:
            return httpx.Response(200, text=FILES[name])
        return httpx.Response(404, json={"message": "not found"})
    return httpx.Response(404, json={"message": f"no route {path}"})


def _gitlab_handler(request: httpx.Request) -> httpx.Response:
    encoded = "ai%2Fagents-monorepo"
    # raw_path keeps %2F intact (unlike url.path) but includes the query string.
    path = request.url.raw_path.decode().split("?")[0]
    if path.startswith(f"/api/v4/projects/{encoded}/repository/tree"):
        page = request.url.params.get("page", "1")
        names = sorted(FILES)
        if page == "1":
            body = [
                {"id": f"sha-{name}", "path": name, "type": "blob"}
                for name in names[:3]
            ]
            return httpx.Response(200, json=body, headers={"X-Next-Page": "2"})
        body = [{"id": f"sha-{name}", "path": name, "type": "blob"} for name in names[3:]]
        return httpx.Response(200, json=body, headers={"X-Next-Page": ""})
    if path.startswith(f"/api/v4/projects/{encoded}/repository/files/"):
        rest = path.removeprefix(f"/api/v4/projects/{encoded}/repository/files/")
        name = rest.removesuffix("/raw").replace("%2F", "/")
        if name in FILES:
            return httpx.Response(200, text=FILES[name])
        return httpx.Response(404, json={})
    if path == f"/api/v4/projects/{encoded}":
        return httpx.Response(200, json={"default_branch": "main"})
    return httpx.Response(404, json={"message": f"no route {path}"})


def _collector(
    handler: Any,
    settings: GitRepoSettings,
) -> tuple[GitRepoCollector, RecordingTransport]:
    transport = RecordingTransport(handler)
    collector = GitRepoCollector(
        settings,
        http_settings=HttpSettings(timeout_seconds=5.0, max_attempts=2),
        transport=transport,
        validator=DocumentValidator(),
        sleep=lambda seconds: None,
        now=fixed_now,
    )
    return collector, transport


def _github_settings(**overrides: Any) -> GitRepoSettings:
    values: dict[str, Any] = {
        "provider": "github",
        "base_url": GITHUB_API,
        "repos": (REPO,),
        "org": "contoso",
        "token": "gh-tok",
    }
    values.update(overrides)
    return GitRepoSettings(**values)


def _dump(document: AssetDocument) -> dict[str, Any]:
    return document.model_dump(mode="json", exclude_unset=True)


def test_github_collect_maps_tool_skill_agent(store: GraphStore) -> None:
    collector, _ = _collector(_github_handler, _github_settings())
    with capture_logs() as logs:
        result = collector.collect()
    assert result.complete
    docs = {document.id: _dump(document) for document in result.documents}
    # .mcp.json -> Tool nodes with type=mcp (schema's MCP server representation)
    servicenow = docs["agentspm:tool:contoso:ai-agents-monorepo-servicenow"]
    assert servicenow["kind"] == "Tool" and servicenow["type"] == "mcp"
    assert servicenow["endpoint"] == "https://mcp.example.com/servicenow"
    local = docs["agentspm:tool:contoso:ai-agents-monorepo-local-files"]
    assert local["endpoint"] is None  # command-based server: endpoint unknown
    # SKILL.md -> Skill with frontmatter metadata + blob hash
    skill = docs["agentspm:skill:contoso:ai-agents-monorepo-claims-playbook"]
    assert skill["repo_path"] == "skills/claims/SKILL.md"
    assert skill["hash"] == "sha-skills/claims/SKILL.md"
    assert skill["version"] == "1.2.0"
    assert skill["allowed_tools"] == ["search"]
    # agents/*.yaml -> Agent with whitelisted declared attributes
    agent = docs["agentspm:agent:contoso:ai-agents-monorepo-triage"]
    assert agent["owner"] == "alice.admin@example.com"
    assert agent["lifecycle"] == "dev"
    assert agent["edges"]["uses_model"] == ["agentspm:model:contoso:azure-gpt5-sweden"]
    # provenance: declared trust, raw_ref = repo@ref:path pointer
    for doc in docs.values():
        assert doc["source"]["trust_class"] == "declared"
        assert doc["source"]["raw_ref"].startswith(f"{REPO}@main:")
    # the broken manifest was dropped+logged, never repaired
    assert "agentspm:agent:contoso:ai-agents-monorepo-broken" not in docs
    assert any(
        entry["event"] == "gitrepo_unparseable_file_dropped" for entry in logs
    )
    # the oversized .mcp.json was skipped with a warning
    assert any(BIG_FILE in warning for warning in result.warnings)
    # documents merge cleanly into the graph store
    merge = merge_batch(
        store,
        CollectorBatch(collector="gitrepo", documents=result.documents, complete=True),
    )
    assert merge.replaced and len(merge.merged_asset_ids) == len(docs)


def test_github_requests_are_read_only_with_token() -> None:
    collector, transport = _collector(_github_handler, _github_settings())
    collector.collect()
    assert all(request.method == "GET" for request in transport.requests)
    assert all(
        request.headers.get("Authorization") == "Bearer gh-tok"
        for request in transport.requests
    )


def test_per_repo_file_cap_is_enforced() -> None:
    collector, _ = _collector(
        _github_handler, _github_settings(max_files_per_repo=2)
    )
    result = collector.collect()
    assert result.complete
    assert any("per-repo cap" in warning for warning in result.warnings)


def test_repo_failure_degrades_to_partial() -> None:
    def failing_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"message": "forbidden"})

    collector, _ = _collector(failing_handler, _github_settings())
    result = collector.collect()
    assert not result.complete
    assert result.reason is not None and "403" in result.reason
    assert result.documents == ()


def _gitlab_settings(**overrides: Any) -> GitRepoSettings:
    values: dict[str, Any] = {
        "provider": "gitlab",
        "base_url": GITLAB,
        "repos": (REPO,),
        "org": "contoso",
        "token": "gl-tok",
    }
    values.update(overrides)
    return GitRepoSettings(**values)


def test_gitlab_variant_paginates_tree_and_reads_raw_files() -> None:
    collector, transport = _collector(_gitlab_handler, _gitlab_settings())
    result = collector.collect()
    assert result.complete
    docs = {document.id: _dump(document) for document in result.documents}
    assert "agentspm:tool:contoso:ai-agents-monorepo-servicenow" in docs
    assert "agentspm:skill:contoso:ai-agents-monorepo-claims-playbook" in docs
    assert "agentspm:agent:contoso:ai-agents-monorepo-triage" in docs
    assert all(request.method == "GET" for request in transport.requests)
    assert all(
        request.headers.get("PRIVATE-TOKEN") == "gl-tok"
        for request in transport.requests
    )
    for doc in docs.values():
        assert doc["source"]["trust_class"] == "declared"


def test_gitlab_size_limit_enforced_after_fetch() -> None:
    # GitLab tree entries carry no size -> the limit applies post-fetch.
    collector, _ = _collector(_gitlab_handler, _gitlab_settings(max_file_bytes=16))
    result = collector.collect()
    assert result.complete
    assert result.documents == ()
    assert any("size limit" in warning for warning in result.warnings)


def test_settings_require_repos() -> None:
    from agentspm.collectors.base import CollectorConfigError

    with pytest.raises(CollectorConfigError, match="repos"):
        GitRepoSettings.from_config(
            {"provider": "github", "base_url": GITHUB_API, "repos": []}, {}
        )


def test_settings_token_from_env() -> None:
    settings = GitRepoSettings.from_config(
        {
            "provider": "gitlab",
            "base_url": GITLAB,
            "repos": [REPO],
            "token_env": "AGENTSPM_GITREPO_TOKEN",
        },
        {"AGENTSPM_GITREPO_TOKEN": "gl-tok"},
    )
    assert settings.token == "gl-tok"
    assert settings.provider == "gitlab"


def test_github_json_envelope_is_refused_not_parsed() -> None:
    """Audit 2A4: when the Contents API returns the JSON+base64 envelope (the
    default without the raw media type) the collector must refuse it, not parse
    the envelope as a manifest — and it must request the raw media type."""
    import base64

    manifest = "name: Claims triage\nowner: team-claims\nlifecycle: prod\n"

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == f"/repos/{REPO}":
            return httpx.Response(200, json={"default_branch": "main"})
        if path == f"/repos/{REPO}/git/trees/main":
            return httpx.Response(200, json={"truncated": False, "tree": [
                {"path": "agents/claims.yaml", "type": "blob",
                 "size": len(manifest), "sha": "sha-claims"}]})
        if path.startswith(f"/repos/{REPO}/contents/"):
            return httpx.Response(
                200,
                headers={"content-type": "application/json; charset=utf-8"},
                json={"type": "file", "encoding": "base64", "name": "claims.yaml",
                      "content": base64.b64encode(manifest.encode()).decode() + "\n"},
            )
        return httpx.Response(404, json={"message": f"no route {path}"})

    collector, transport = _collector(handler, _github_settings())
    result = collector.collect()
    contents_req = [r for r in transport.requests if "/contents/" in r.url.path]
    assert contents_req, "the collector must have fetched file contents"
    assert contents_req[0].headers.get("accept") == "application/vnd.github.raw+json"
    # The base64 envelope must NEVER become an asset named after the file.
    names = [getattr(d, "name", None) for d in result.documents]
    assert "claims.yaml" not in names


# -- audit 2A5: manifest URN namespace binding --------------------------------

FOREIGN_NS_AGENT_YAML = "id: agentspm:agent:othercorp:foreign-bot\nname: Foreign bot\n"
OWN_NS_AGENT_YAML = "id: agentspm:agent:contoso:payments-bot\nname: Payments bot\n"
SECOND_REPO = "ai/second-repo"


def _manifest_handler(files_by_repo: dict[str, dict[str, str]]) -> Any:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        for repo, files in files_by_repo.items():
            if path == f"/repos/{repo}":
                return httpx.Response(200, json={"default_branch": "main"})
            if path == f"/repos/{repo}/git/trees/main":
                tree = [
                    {"path": n, "type": "blob", "size": len(c), "sha": f"sha-{n}"}
                    for n, c in files.items()
                ]
                return httpx.Response(200, json={"tree": tree, "truncated": False})
            prefix = f"/repos/{repo}/contents/"
            if path.startswith(prefix):
                name = path.removeprefix(prefix)
                if name in files:
                    return httpx.Response(200, text=files[name])
        return httpx.Response(404, json={"message": f"no route {path}"})

    return handler


def test_2a5_foreign_namespace_urn_is_flagged_and_kept_by_default() -> None:
    """Acceptance 2A5(b): a manifest declaring a URN outside the allowed
    namespace(s) is VISIBLE — default mode keeps the declaration (surgical,
    nothing is dropped) but flags it in the collector warnings."""
    handler = _manifest_handler({REPO: {"agents/foreign.yaml": FOREIGN_NS_AGENT_YAML}})
    collector, _ = _collector(handler, _github_settings())
    result = collector.collect()
    assert [d.id for d in result.documents] == ["agentspm:agent:othercorp:foreign-bot"]
    binding = [w for w in result.warnings if w.startswith("urn-binding:")]
    assert len(binding) == 1
    assert "othercorp" in binding[0] and "contoso" in binding[0]


def test_2a5_enforce_replaces_foreign_namespace_urn_with_repo_derived() -> None:
    """`urn_binding: enforce` refuses the foreign URN; the manifest stays
    visible under its repo-derived URN (never silently dropped)."""
    handler = _manifest_handler({REPO: {"agents/foreign.yaml": FOREIGN_NS_AGENT_YAML}})
    collector, _ = _collector(handler, _github_settings(urn_binding="enforce"))
    result = collector.collect()
    assert [d.id for d in result.documents] == [
        "agentspm:agent:contoso:ai-agents-monorepo-foreign"
    ]
    binding = [w for w in result.warnings if w.startswith("urn-binding:")]
    assert len(binding) == 1 and "enforce" in binding[0]


def test_2a5_same_namespace_urn_passes_unflagged_the_gateway_git_join_case() -> None:
    """A manifest declaring a URN in its OWN namespace is the intended
    gateway<->git join on URN equality — no flag, declaration kept verbatim."""
    handler = _manifest_handler({REPO: {"agents/payments.yaml": OWN_NS_AGENT_YAML}})
    collector, _ = _collector(handler, _github_settings())
    result = collector.collect()
    assert [d.id for d in result.documents] == ["agentspm:agent:contoso:payments-bot"]
    assert not [w for w in result.warnings if w.startswith("urn-binding:")]


def test_2a5_same_urn_declared_by_two_repositories_is_flagged() -> None:
    """Two different repositories declaring the SAME agent URN is a collision:
    in-batch dedupe keeps the first manifest, and the dispute is flagged."""
    handler = _manifest_handler(
        {
            REPO: {"agents/payments.yaml": OWN_NS_AGENT_YAML},
            SECOND_REPO: {"agents/payments.yaml": OWN_NS_AGENT_YAML},
        }
    )
    collector, _ = _collector(handler, _github_settings(repos=(REPO, SECOND_REPO)))
    result = collector.collect()
    assert [d.id for d in result.documents] == ["agentspm:agent:contoso:payments-bot"]
    collision = [
        w for w in result.warnings if "declared by multiple repositories" in w
    ]
    assert len(collision) == 1
    assert REPO in collision[0] and SECOND_REPO in collision[0]


def test_2a5_urn_binding_config_is_validated() -> None:
    from agentspm.collectors.base import CollectorConfigError

    with pytest.raises(CollectorConfigError):
        GitRepoSettings.from_config(
            {
                "provider": "github",
                "base_url": GITHUB_API,
                "repos": [REPO],
                "urn_binding": "drop",
            },
            {},
        )
    settings = GitRepoSettings.from_config(
        {
            "provider": "github",
            "base_url": GITHUB_API,
            "repos": [REPO],
            "org": "contoso",
            "urn_namespaces": ["contoso", "contoso-labs"],
            "urn_binding": "enforce",
        },
        {},
    )
    assert settings.urn_namespaces == ("contoso", "contoso-labs")
    assert settings.urn_binding == "enforce"
    defaulted = GitRepoSettings.from_config(
        {"provider": "github", "base_url": GITHUB_API, "repos": [REPO], "org": "contoso"},
        {},
    )
    assert defaulted.urn_namespaces == ("contoso",)
