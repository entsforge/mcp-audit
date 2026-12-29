"""Discover and parse MCP configuration files across popular AI clients."""

from __future__ import annotations

import json
import os
import platform
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from mcp_audit.models import ConfigFile, ServerConfig
from mcp_audit.redaction import redact_text

# Known workspace-relative MCP config paths
WORKSPACE_CANDIDATES: list[tuple[str, str]] = [
    (".mcp.json", "claude-code"),
    (".cursor/mcp.json", "cursor"),
    (".vscode/mcp.json", "vscode"),
    (".codex/config.toml", "codex"),
    (".gemini/settings.json", "gemini-cli"),
    (".zed/settings.json", "zed"),
    (".continue/config.json", "continue"),
    (".roo/mcp.json", "roo-code"),
    ("mcp.json", "generic"),
]


def strip_jsonc(text: str) -> str:
    """Strip // comments, /* */ block comments, and trailing commas outside string literals."""
    # Pass 1: strip // and /* */ comments while preserving string literals verbatim
    no_comments: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    escape = False

    while i < n:
        ch = text[i]
        if in_string:
            no_comments.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            no_comments.append(ch)
            i += 1
            continue

        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                i += 2
                while i < n and text[i] not in ("\n", "\r"):
                    i += 1
                continue
            if nxt == "*":
                i += 2
                while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                    i += 1
                i += 2
                continue

        no_comments.append(ch)
        i += 1

    # Pass 2: remove trailing commas before `}` or `]` strictly outside string literals
    s = "".join(no_comments)
    out: list[str] = []
    i = 0
    n = len(s)
    in_string = False
    escape = False

    while i < n:
        ch = s[i]
        if in_string:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue

        if ch == ",":
            j = i + 1
            while j < n and s[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if j < n and s[j] in ("}", "]"):
                i += 1
                continue

        out.append(ch)
        i += 1

    return "".join(out)


def user_config_candidates(home: Path | None = None) -> list[tuple[Path, str]]:
    """Return platform-aware candidate user-level MCP configuration files."""
    home_dir = home or Path.home()
    system = platform.system()
    candidates: list[tuple[Path, str]] = []

    if system == "Windows":
        appdata = Path(os.environ.get("APPDATA", home_dir / "AppData" / "Roaming"))
        vscode_user = appdata / "Code" / "User"
        candidates.extend(
            [
                (appdata / "Claude" / "claude_desktop_config.json", "claude-desktop"),
                (vscode_user / "mcp.json", "vscode"),
                (appdata / "Zed" / "settings.json", "zed"),
            ]
        )
    elif system == "Darwin":
        app_support = home_dir / "Library" / "Application Support"
        vscode_user = app_support / "Code" / "User"
        candidates.extend(
            [
                (app_support / "Claude" / "claude_desktop_config.json", "claude-desktop"),
                (vscode_user / "mcp.json", "vscode"),
                (home_dir / ".config" / "zed" / "settings.json", "zed"),
            ]
        )
    else:
        xdg = Path(os.environ.get("XDG_CONFIG_HOME", home_dir / ".config"))
        vscode_user = xdg / "Code" / "User"
        candidates.extend(
            [
                (xdg / "Claude" / "claude_desktop_config.json", "claude-desktop"),
                (vscode_user / "mcp.json", "vscode"),
                (xdg / "zed" / "settings.json", "zed"),
            ]
        )

    candidates.extend(
        [
            (vscode_user / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json", "cline"),
            (vscode_user / "globalStorage" / "rooveterinaryinc.roo-cline" / "settings" / "mcp_settings.json", "roo-code"),
            (home_dir / ".claude.json", "claude-code"),
            (home_dir / ".claude" / "settings.json", "claude-code"),
            (home_dir / ".cursor" / "mcp.json", "cursor"),
            (home_dir / ".codeium" / "windsurf" / "mcp_config.json", "windsurf"),
            (home_dir / ".codex" / "config.toml", "codex"),
            (home_dir / ".continue" / "config.json", "continue"),
            (home_dir / ".gemini" / "settings.json", "gemini-cli"),
            (home_dir / ".gemini" / "antigravity" / "mcp_config.json", "antigravity"),
        ]
    )
    return candidates


def infer_client_from_path(path: Path) -> str:
    """Infer AI client name from a config file path."""
    lower = str(path).replace("\\", "/").lower()
    if "claude_desktop_config" in lower:
        return "claude-desktop"
    if "cline_mcp_settings" in lower or "saoudrizwan.claude-dev" in lower:
        return "cline"
    if "roo-cline" in lower or "/.roo/" in lower:
        return "roo-code"
    if ".claude" in lower or lower.endswith("/.mcp.json") or path.name == ".mcp.json":
        return "claude-code"
    if ".cursor" in lower:
        return "cursor"
    if ".vscode" in lower or "/code/user/mcp.json" in lower:
        return "vscode"
    if "windsurf" in lower:
        return "windsurf"
    if "/zed/" in lower or "/.zed/" in lower:
        return "zed"
    if "/.continue/" in lower:
        return "continue"
    if ".codex" in lower or path.suffix.lower() == ".toml":
        return "codex"
    if "antigravity" in lower:
        return "antigravity"
    if ".gemini" in lower:
        return "gemini-cli"
    return "generic"


def _normalize_str_dict(obj: Any) -> dict[str, str]:
    if not isinstance(obj, dict):
        return {}
    return {str(k): str(v) for k, v in obj.items() if v is not None}


HEADER_FIELDS = ("headers", "httpHeaders", "http_headers")


def iter_config_headers(server: ServerConfig) -> Iterator[tuple[str, str]]:
    """Inspect every configured value, even when another field wins on the wire."""
    if any(field in server.raw for field in HEADER_FIELDS):
        for field in HEADER_FIELDS:
            yield from _normalize_str_dict(server.raw.get(field)).items()
    else:
        # CLI checks and manually constructed servers have no raw config.
        yield from server.headers.items()


def _normalize_server(
    name: str,
    entry: Any,
    source_file: Path,
    client: str,
    scope: str,
) -> ServerConfig:
    if not isinstance(entry, dict):
        return ServerConfig(
            name=name,
            source_file=source_file,
            client=client,
            scope=scope,
            transport="unknown",
            raw={"_invalid_entry": entry},
        )

    raw_cmd = entry.get("command")
    raw_args = entry.get("args", [])
    raw_env = entry.get("env")

    # Zed `context_servers` supports nested `command: { path, args, env }`
    if isinstance(raw_cmd, dict):
        command = str(raw_cmd["path"]) if raw_cmd.get("path") is not None else None
        if not raw_args and isinstance(raw_cmd.get("args"), list):
            raw_args = raw_cmd["args"]
        if raw_env is None and isinstance(raw_cmd.get("env"), dict):
            raw_env = raw_cmd["env"]
    elif raw_cmd is not None:
        command = str(raw_cmd)
    else:
        command = None

    args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []

    url = entry.get("url") or entry.get("serverUrl") or entry.get("httpUrl")
    if url is not None:
        url = str(url)

    env = _normalize_str_dict(raw_env)
    headers: dict[str, str] = {}
    for hdr_key in HEADER_FIELDS:
        headers.update(_normalize_str_dict(entry.get(hdr_key)))

    disabled = bool(entry.get("disabled", False))
    if "enabled" in entry and entry["enabled"] is False:
        disabled = True

    cwd = entry.get("cwd")
    if cwd is not None:
        cwd = str(cwd)

    explicit_type = str(entry.get("type") or entry.get("transport") or "").lower()
    if command:
        transport = "stdio"
    elif url or explicit_type in ("http", "sse", "streamable-http", "streamablehttp"):
        transport = "http"
    elif explicit_type == "stdio":
        transport = "stdio"
    else:
        transport = "unknown"

    return ServerConfig(
        name=name,
        source_file=source_file,
        client=client,
        scope=scope,
        transport=transport,
        command=command,
        args=args,
        env=env,
        url=url,
        headers=headers,
        disabled=disabled,
        cwd=cwd,
        raw=entry,
    )


def _extract_server_block(
    block: Any,
    container_id: str,
    source_file: Path,
    client: str,
    scope: str,
) -> list[ServerConfig]:
    servers: list[ServerConfig] = []
    if isinstance(block, dict):
        for name, entry in block.items():
            server = _normalize_server(str(name), entry, source_file, client, scope)
            server.container_id = container_id
            server.raw_key = str(name)
            servers.append(server)
    elif isinstance(block, list):
        # Keep malformed slots visible under the same positional name used by the editor.
        for idx, entry in enumerate(block):
            explicit = entry.get("name") if isinstance(entry, dict) else None
            name = str(explicit or f"server-{idx + 1}")
            server = _normalize_server(name, entry, source_file, client, scope)
            server.container_id = f"{container_id}[{idx}]"
            server.raw_key = name
            servers.append(server)
    return servers


def _extract_servers_from_mapping(
    data: dict[str, Any],
    source_file: Path,
    client: str,
    scope: str,
) -> list[ServerConfig]:
    servers: list[ServerConfig] = []

    # Primary top-level containers used across MCP clients (incl. Zed context_servers & Continue.dev list)
    for key in ("mcpServers", "mcp_servers", "servers", "context_servers"):
        if key in data:
            servers.extend(_extract_server_block(data.get(key), key, source_file, client, scope))

    # Continue.dev legacy `experimental.modelContextProtocolServers`
    experimental = data.get("experimental")
    if isinstance(experimental, dict):
        legacy = experimental.get("modelContextProtocolServers")
        if legacy is not None:
            servers.extend(_extract_server_block(legacy, "experimental.modelContextProtocolServers", source_file, client, scope))

    # Nested `mcp: { servers: { ... } }` (e.g. VS Code settings.json)
    mcp_block = data.get("mcp")
    if isinstance(mcp_block, dict):
        nested_key = "servers" if mcp_block.get("servers") else "mcpServers"
        nested = mcp_block.get(nested_key)
        if nested is not None:
            servers.extend(_extract_server_block(nested, f"mcp.{nested_key}", source_file, client, scope))

    # Claude Code ~/.claude.json per-project `projects.<path>.mcpServers`
    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj_path, proj_cfg in projects.items():
            if not isinstance(proj_cfg, dict):
                continue
            proj_servers = proj_cfg.get("mcpServers")
            if isinstance(proj_servers, dict):
                for name, entry in proj_servers.items():
                    srv = _normalize_server(
                        f"{name} ({Path(str(proj_path)).name})",
                        entry,
                        source_file,
                        client,
                        scope,
                    )
                    srv.container_id = f"projects[{proj_path}].mcpServers"
                    srv.raw_key = str(name)
                    servers.append(srv)

    return servers


def parse_config_file(
    path: Path,
    *,
    client: str | None = None,
    scope: str = "explicit",
) -> ConfigFile:
    """Parse a JSON, JSONC, or TOML MCP configuration file."""
    resolved = path.expanduser().resolve()
    detected_client = client or infer_client_from_path(resolved)

    try:
        raw_text = resolved.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError) as exc:
        return ConfigFile(
            path=resolved,
            client=detected_client,
            scope=scope,
            parse_error=f"Could not read file: {exc}",
        )

    suffix = resolved.suffix.lower()
    try:
        data = tomllib.loads(raw_text) if suffix == ".toml" else json.loads(strip_jsonc(raw_text))
    except Exception as exc:
        return ConfigFile(
            path=resolved,
            client=detected_client,
            scope=scope,
            parse_error=redact_text(f"Parse error: {exc}"),
        )

    if not isinstance(data, dict):
        return ConfigFile(
            path=resolved,
            client=detected_client,
            scope=scope,
            parse_error="Root configuration must be a JSON object or TOML table.",
        )

    servers = _extract_servers_from_mapping(data, resolved, detected_client, scope)
    return ConfigFile(
        path=resolved,
        client=detected_client,
        scope=scope,
        servers=servers,
    )


def discover_configs(
    *,
    paths: list[Path] | None = None,
    workspace: Path | None = None,
    include_user: bool = True,
    home: Path | None = None,
) -> list[ConfigFile]:
    """Discover and parse MCP configuration files.

    If `paths` is non-empty, only those files (or directories searched for known
    workspace configs) are parsed. Otherwise, both workspace and user configs are
    auto-discovered.
    """
    seen: set[Path] = set()
    results: list[ConfigFile] = []

    def _add(file_path: Path, client: str | None, scope: str) -> None:
        try:
            resolved = file_path.expanduser().resolve()
        except OSError:
            resolved = file_path
        if resolved in seen:
            return
        seen.add(resolved)
        results.append(parse_config_file(resolved, client=client, scope=scope))

    if paths:
        for item in paths:
            p = item.expanduser()
            if p.is_dir():
                for rel, client in WORKSPACE_CANDIDATES:
                    candidate = p / rel
                    if candidate.is_file():
                        _add(candidate, client, "workspace")
            else:
                scope = "workspace" if p.name in (".mcp.json", "mcp.json") else "explicit"
                _add(p, None, scope)
        return results

    ws = (workspace or Path.cwd()).expanduser().resolve()
    for rel, client in WORKSPACE_CANDIDATES:
        candidate = ws / rel
        if candidate.is_file():
            _add(candidate, client, "workspace")

    if include_user:
        for candidate, client in user_config_candidates(home=home):
            if candidate.is_file():
                cfg = parse_config_file(candidate, client=client, scope="user")
                # Skip unrelated global settings.json files that contain no MCP servers
                if cfg.servers or cfg.parse_error:
                    resolved = cfg.path
                    if resolved not in seen:
                        seen.add(resolved)
                        results.append(cfg)

    return results
