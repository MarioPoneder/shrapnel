"""Codex plugins: which are turned on, and the MCP servers and hooks they bring.

Follows the openai/codex source (codex-rs, December 2026):
- config.toml holds `[plugins."<name>@<marketplace>"]` tables with `enabled`, and
  `[plugins._default] enabled` as the fallback. A listed plugin is on unless one of those
  says false. A plugin in the cache that config.toml does not list is not loaded.
- Files live in $CODEX_HOME/plugins/cache/<marketplace>/<plugin>/<version>/. Codex uses the
  "local" version when there is one, otherwise the highest version number.
- The manifest is plugin.json (agent-plugins schema) at the root, or one of
  .codex-plugin/, .claude-plugin/ or .cursor-plugin/plugin.json.
- MCP servers come from .mcp.json and the manifest's mcpServers; hooks from
  hooks/hooks.json and the manifest's hooks.
- `[plugins."<id>".mcp_servers.<server>]` sets enabled, enabled_tools, disabled_tools,
  default_tools_approval_mode and tools.<tool>.approval_mode for a plugin's server.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..context import ScanContext
from ..model import AgentProfile, Hook, Plugin, Severity
from ..util import hook_command, read_json
from .plugins import _load_component
from ..reading import list_dir

AGENT = "Codex"
_MANIFESTS = (".codex-plugin/plugin.json", ".claude-plugin/plugin.json", ".cursor-plugin/plugin.json")
_POLICY_KEYS = ("enabled_tools", "disabled_tools", "default_tools_approval_mode", "tools")


def _config(layers: list[tuple[str, Path, dict]]) -> tuple[dict[str, dict], bool | None, Path | None]:
    """Merge [plugins.*] across layers; later (project) layers win, key by key."""
    merged: dict[str, dict] = {}
    default: bool | None = None
    src: Path | None = None
    for _, path, cfg in layers:
        table = cfg.get("plugins")
        if not isinstance(table, dict):
            continue
        src = path
        for pid, pcfg in table.items():
            if not isinstance(pcfg, dict):
                continue
            if pid == "_default":
                if isinstance(pcfg.get("enabled"), bool):
                    default = pcfg["enabled"]
                continue
            cur = merged.setdefault(pid, {"mcp_servers": {}})
            if isinstance(pcfg.get("enabled"), bool):
                cur["enabled"] = pcfg["enabled"]
            for sname, scfg in (pcfg.get("mcp_servers") or {}).items() if isinstance(pcfg.get("mcp_servers"), dict) else ():
                if isinstance(scfg, dict):
                    cur["mcp_servers"].setdefault(sname, {}).update(scfg)
    return merged, default, src


def _version_key(name: str) -> tuple:
    parts = re.split(r"[.\-+]", name)
    # isdigit() alone is true for characters int() rejects, such as a superscript two.
    return tuple((0, int(p), "") if p.isascii() and p.isdigit() else (1, 0, p) for p in parts)


def _plugin_root(cache: Path, plugin_id: str) -> Path | None:
    name, _, market = plugin_id.partition("@")
    base = cache / market / name
    if not base.is_dir():
        return None
    if (base / "local").is_dir():
        return base / "local"
    versions = [d for d in list_dir(base) if d.is_dir()]
    return max(versions, key=lambda d: _version_key(d.name)) if versions else None


def _manifest(root: Path) -> tuple[dict, Path]:
    top = read_json(root / "plugin.json")
    if isinstance(top, dict) and str(top.get("$schema", "")).startswith("https://agent-plugins.org/schemas/"):
        return top, root / "plugin.json"
    for rel in _MANIFESTS:
        data = read_json(root / rel)
        if isinstance(data, dict):
            return data, root / rel
    return {}, root


def _installed(cache: Path) -> list[str]:
    out = []
    for market in list_dir(cache):
        for plugin in list_dir(market) if market.is_dir() else ():
            if plugin.is_dir():
                out.append(f"{plugin.name}@{market.name}")
    return out


def scan(
    ctx: ScanContext,
    profile: AgentProfile,
    home: Path,
    layers: list[tuple[str, Path, dict]],
    never: bool,
    full: bool,
) -> None:
    from .codex import codex_server  # codex imports this module

    configured, default, cfg_src = _config(layers)
    cache = home / "plugins" / "cache"
    for plugin_id in sorted(set(configured) | set(_installed(cache))):
        pcfg = configured.get(plugin_id)
        if pcfg is None:
            on = False
        else:
            explicit = pcfg.get("enabled")
            on = explicit if isinstance(explicit, bool) else (default if default is not None else True)
        root = _plugin_root(cache, plugin_id)
        location = ctx.show(root) if root else "not in the local cache"
        if pcfg is None:
            location += " (not listed in config.toml, so not loaded)"
        plugin = Plugin(AGENT, plugin_id, on, location)
        profile.plugins.append(plugin)
        if root is None:
            continue

        manifest, manifest_path = _manifest(root)
        pname = manifest.get("name") if isinstance(manifest.get("name"), str) else plugin_id.partition("@")[0]

        specs: dict[str, tuple[dict, Path]] = {}
        default_mcp = read_json(root / ".mcp.json")
        if isinstance(default_mcp, dict):
            m = default_mcp.get("mcpServers") if isinstance(default_mcp.get("mcpServers"), dict) else default_mcp
            for k, v in m.items():
                if isinstance(v, dict):
                    specs[k] = (v, root / ".mcp.json")
        for m in _load_component(root, manifest.get("mcpServers"), "mcpServers"):
            for k, v in m.items():
                if isinstance(v, dict):
                    specs[k] = (v, manifest_path)

        overlays = (pcfg or {}).get("mcp_servers", {})
        for sname, (spec, src) in specs.items():
            overlay = overlays.get(sname, {})
            merged = dict(spec)
            for key in _POLICY_KEYS:
                if key in overlay:
                    merged[key] = overlay[key]
            server_on = spec.get("enabled", True) is not False and not spec.get("disabled")
            if isinstance(overlay.get("enabled"), bool):
                server_on = overlay["enabled"]
            merged["enabled"] = on and server_on
            server = codex_server(ctx, profile, sname, merged, f"plugin {plugin_id}", src, never, full)
            server.plugin = pname
            plugin.mcp_servers.append(sname)

        hook_maps: list[dict] = []
        default_hooks = read_json(root / "hooks" / "hooks.json")
        if isinstance(default_hooks, dict) and isinstance(default_hooks.get("hooks"), dict):
            hook_maps.append(default_hooks["hooks"])
        hook_maps += _load_component(root, manifest.get("hooks"), "hooks")
        for hooks in hook_maps:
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
                cfg_src or root,
            )
