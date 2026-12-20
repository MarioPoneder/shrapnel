"""Parser for the common `mcpServers` JSON shape used by most agents."""

from __future__ import annotations

from pathlib import Path

from ..capabilities import ASKS, AUTO, BLOCKED, ToolPolicy, assess, match_any
from ..context import ScanContext
from ..model import McpServer, Severity
from ..util import (
    args_have_credential,
    bearer_in_header,
    command_line,
    looks_like_inline_secret,
    plain_target,
    scrub_url,
    url_has_credential,
)


def parse_servers(
    ctx: ScanContext,
    agent: str,
    servers: object,
    scope: str,
    source: Path,
) -> list[McpServer]:
    if not isinstance(servers, dict):
        return []
    out: list[McpServer] = []
    for name, spec in servers.items():
        if not isinstance(spec, dict):
            continue
        url = spec.get("url") or spec.get("httpUrl") or spec.get("serverUrl")
        if isinstance(url, str):
            transport, target = "http", scrub_url(url)
        else:
            transport, target = "stdio", command_line(spec.get("command"), spec.get("args"))

        env = spec.get("env") if isinstance(spec.get("env"), dict) else {}
        headers = spec.get("headers") if isinstance(spec.get("headers"), dict) else {}
        inline = sorted(k for k, v in env.items() if looks_like_inline_secret(k, v))
        inline += sorted(
            f"header:{k}" for k, v in headers.items() if looks_like_inline_secret(k, v) or bearer_in_header(v)
        )
        if isinstance(url, str) and url_has_credential(url):
            inline.append("url")
        if not isinstance(url, str) and args_have_credential(spec.get("command"), spec.get("args")):
            inline.append("args")

        server = McpServer(
            agent=agent,
            name=str(name),
            scope=scope,
            source=ctx.show(source),
            transport=transport,
            target=target,
            env_keys=sorted(env.keys()),
            inline_secret_keys=inline,
            enabled=not bool(spec.get("disabled")),
        )
        policy = generic_policy(spec)
        assess(server, policy, plain_target(url, spec.get("command"), spec.get("args")))
        server.auto_approved = policy.state("*", set()) == AUTO
        out.append(server)
        if inline:
            ctx.add(
                "SH002",
                Severity.HIGH,
                agent,
                f"MCP server '{name}' has a credential written into its config",
                f"Keys holding literal values: {', '.join(inline)}. Anything that can read this file, "
                "including the agent itself, gets the credential. Move it to an environment variable "
                "or the OS keychain.",
                source,
            )
    return out


def _names(value: object) -> list[str]:
    return [x for x in value if isinstance(x, str)] if isinstance(value, list) else []


def generic_policy(spec: dict) -> ToolPolicy:
    """Per-server keys some clients use: trust (Gemini), alwaysAllow / autoApprove (tool lists),
    includeTools / excludeTools (Gemini allow and block lists)."""
    trusted = spec.get("trust") is True or spec.get("autoApprove") is True
    auto_tools = _names(spec.get("alwaysAllow")) + _names(spec.get("autoApprove"))
    include = _names(spec.get("includeTools"))
    exclude = _names(spec.get("excludeTools"))

    def state(tool: str, caps: set[str]) -> str:
        named = tool != "*"
        if named and (match_any(tool, exclude) or (include and not match_any(tool, include))):
            return BLOCKED
        if trusted or (named and match_any(tool, auto_tools)):
            return AUTO
        return ASKS

    return ToolPolicy(state=state, mentioned=sorted(set(auto_tools + include + exclude)), allowlist_only=bool(include))
