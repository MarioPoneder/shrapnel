"""Claude Code plugins: which are enabled, and the MCP servers and hooks they bring.

Layout follows https://code.claude.com/docs/en/plugins/loading and
https://code.claude.com/docs/en/plugins-reference as of December 2026:
enabledPlugins in settings, records in ~/.claude/plugins/installed_plugins.json,
files under ~/.claude/plugins/cache/<marketplace>/<plugin>/<version>/.
"""

from __future__ import annotations

from pathlib import Path

from ..context import ScanContext
from ..model import AgentProfile, Hook, McpServer, Plugin, Severity
from ..util import hook_command, read_json
from .mcp_json import parse_servers
from ..reading import is_dir, list_dir

AGENT = "Claude Code"


def _plugins_root(ctx: ScanContext) -> Path:
    env = ctx.environ.get("CLAUDE_CODE_PLUGIN_CACHE_DIR")
    return Path(env) if env else ctx.home / ".claude" / "plugins"


def _enabled(layers: dict[str, dict]) -> dict[str, bool]:
    """Merge enabledPlugins; higher-precedence scopes win."""
    merged: dict[str, bool] = {}
    for scope in ("user", "project", "local", "managed"):
        ep = (layers.get(scope) or {}).get("enabledPlugins")
        if isinstance(ep, dict):
            for k, v in ep.items():
                if isinstance(v, bool):
                    merged[k] = v
    return merged


def _install_paths(root: Path) -> dict[str, list[Path]]:
    """Map plugin id -> install paths, from installed_plugins.json, whatever its exact nesting."""
    data = read_json(root / "installed_plugins.json")
    found: dict[str, list[Path]] = {}

    def walk(node: object, key: str | None) -> None:
        if isinstance(node, dict):
            if isinstance(node.get("installPath"), str) and key:
                found.setdefault(key, []).append(Path(node["installPath"]))
                return
            for k, v in node.items():
                walk(v, k if "@" in k else key)
        elif isinstance(node, list):
            for v in node:
                walk(v, key)

    walk(data or {}, None)
    return found


def _find_root(root: Path, plugin_id: str, paths: dict[str, list[Path]]) -> Path | None:
    for p in paths.get(plugin_id, []):
        if p.is_dir():
            return p
    name, _, market = plugin_id.partition("@")
    base = root / "cache" / market / name
    versions = sorted((d for d in list_dir(base) if d.is_dir()), key=_mtime)
    return versions[-1] if versions else None


def _mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0


def _load_component(root: Path, value: object, wrapper: str) -> list[dict]:
    """A manifest component can be a ./path, an inline object, or a list of either."""
    out: list[dict] = []
    for item in value if isinstance(value, list) else [value]:
        if isinstance(item, str) and item.startswith("./"):
            try:
                target = (root / item).resolve()
                inside = root.resolve() in target.parents
            except (OSError, RuntimeError, ValueError):  # a symlink loop, or a name the OS rejects
                continue
            if inside and target.suffix == ".json":
                data = read_json(target)
                if data:
                    out.append(data.get(wrapper, data) if isinstance(data.get(wrapper), dict) else data)
        elif isinstance(item, dict):
            out.append(item.get(wrapper, item) if isinstance(item.get(wrapper), dict) else item)
    return out


def scan(ctx: ScanContext, profile: AgentProfile, layers: dict[str, dict]) -> list[McpServer]:
    enabled = _enabled(layers)
    root = _plugins_root(ctx)
    if not enabled and not is_dir(root):
        return []
    paths = _install_paths(root)
    servers: list[McpServer] = []

    for plugin_id in sorted(set(enabled) | set(paths)):
        on = enabled.get(plugin_id, False)
        proot = _find_root(root, plugin_id, paths)
        plugin = Plugin(AGENT, plugin_id, on, ctx.show(proot) if proot else "not on disk")
        profile.plugins.append(plugin)
        if proot is None:
            continue

        manifest = read_json(proot / ".claude-plugin" / "plugin.json") or {}
        pname = manifest.get("name") if isinstance(manifest.get("name"), str) else plugin_id.partition("@")[0]

        server_maps: list[tuple[dict, Path]] = []
        default_mcp = read_json(proot / ".mcp.json")
        if default_mcp:
            m = default_mcp.get("mcpServers") if isinstance(default_mcp.get("mcpServers"), dict) else default_mcp
            server_maps.append((m, proot / ".mcp.json"))
        for m in _load_component(proot, manifest.get("mcpServers"), "mcpServers"):
            server_maps.append((m, proot / ".claude-plugin" / "plugin.json"))
        merged: dict[str, tuple[dict, Path]] = {}
        for m, src in server_maps:
            for k, v in m.items():
                if isinstance(v, dict):
                    merged[k] = (v, src)
        for k, (spec, src) in merged.items():
            for s in parse_servers(ctx, AGENT, {k: spec}, f"plugin {plugin_id}", src):
                s.plugin = pname
                s.enabled = on
                servers.append(s)
                plugin.mcp_servers.append(k)

        hook_maps: list[tuple[dict, Path]] = []
        default_hooks = read_json(proot / "hooks" / "hooks.json")
        if default_hooks and isinstance(default_hooks.get("hooks"), dict):
            hook_maps.append((default_hooks["hooks"], proot / "hooks" / "hooks.json"))
        for h in _load_component(proot, manifest.get("hooks"), "hooks"):
            hook_maps.append((h, proot / ".claude-plugin" / "plugin.json"))
        for hooks, src in hook_maps:
            for event, groups in hooks.items():
                for group in groups if isinstance(groups, list) else []:
                    for h in (group.get("hooks") if isinstance(group, dict) else None) or []:
                        if isinstance(h, dict) and h.get("type", "command") == "command" and h.get("command"):
                            plugin.hook_count += 1
                            if on:
                                profile.hooks.append(Hook(AGENT, str(event), hook_command(h["command"])[0], f"plugin {plugin_id}"))

        if on and plugin.hook_count:
            ctx.add(
                "SH014",
                Severity.LOW,
                AGENT,
                f"Plugin '{plugin_id}' runs {plugin.hook_count} hook command{'s' if plugin.hook_count != 1 else ''}",
                "Plugin hooks run with your full rights at the events they name. A plugin update can "
                "change them without a review step, so trust the marketplace as you would a dependency.",
                proot,
            )
    return servers
