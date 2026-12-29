"""Safe config remediation helpers (`mcp-audit fix`, `disable`, `enable`)."""

from __future__ import annotations

import contextlib
import copy
import difflib
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp_audit.discovery import HEADER_FIELDS, iter_config_headers, strip_jsonc
from mcp_audit.models import ConfigFile
from mcp_audit.redaction import (
    SECRET_VALUE_PATTERNS,
    is_sensitive_key_name,
    redact_secret,
    redact_text,
)
from mcp_audit.rules import _is_env_reference, _is_placeholder

_AUTH_SCHEME_PREFIX_RE = re.compile(r"^(Bearer|Basic|Token|Digest|ApiKey)(\s+)(.+)$", re.IGNORECASE)
_TOP_LEVEL_CONTAINERS = ("mcpServers", "mcp_servers", "servers", "context_servers")


@dataclass
class FixChange:
    """Single secret migration or server toggle planned for a config file."""

    server_name: str
    location: str  # "env" | "header" | "toggle"
    key: str
    old_display: str  # Always redacted! Never store/render raw secrets here.
    new_value: str
    env_var: str | None = None


@dataclass
class AppliedBackupRecord:
    """Observed backup file paths and statuses recorded only after commit succeeds."""

    target: Path
    latest_backup: Path | None = None
    latest_status: str | None = None  # "created" | "updated"
    original_backup: Path | None = None
    original_status: str | None = None  # "created" | "preserved"


def sanitize_path_text(path: Path | str) -> str:
    """Redact known secrets and escape control characters in a displayed path."""
    raw = redact_text(str(path))
    return "".join(
        f"\\x{ord(ch):02x}" if (ord(ch) < 32 or ord(ch) == 127) else ch
        for ch in raw
    )


@dataclass
class FilePatch:
    """Planned modification for a single MCP configuration file."""

    path: Path
    client: str
    changes: list[FixChange] = field(default_factory=list)
    redacted_before: str = ""
    after_text: str = ""
    had_comments: bool = False
    skipped_reason: str | None = None
    skip_kind: str | None = None  # None | "unsupported_toml" | "parse_error" | "io_error"
    blocked_servers: list[str] = field(default_factory=list)

    def unified_diff(self) -> str:
        """Return a secret-safe unified diff (raw secrets are redacted in body AND path headers)."""
        if not self.changes or self.skipped_reason:
            return ""
        safe_path = sanitize_path_text(self.path)
        diff_lines = difflib.unified_diff(
            redact_text(self.redacted_before).splitlines(),
            redact_text(self.after_text).splitlines(),
            fromfile=f"a/{safe_path}",
            tofile=f"b/{safe_path}",
            lineterm="",
        )
        return "\n".join(diff_lines)


def _to_env_var_name(*parts: str) -> str:
    tokens: list[str] = []
    for part in parts:
        # Split camelCase then non-alnum
        spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", part)
        cleaned = re.sub(r"[^A-Za-z0-9]+", "_", spaced).strip("_").upper()
        if cleaned:
            tokens.append(cleaned)
    name = "_".join(tokens) or "MCP_SECRET"
    if name[0].isdigit():
        name = f"MCP_{name}"
    return name


def iter_config_server_entries(
    data: dict[str, Any],
) -> list[tuple[str, str, str, str, dict[str, Any]]]:
    """Return `(container_kind, container_id, raw_server_key, display_name, entry_dict)` tuples."""
    found: list[tuple[str, str, str, str, dict[str, Any]]] = []

    def _collect(container_kind: str, container_id: str, block: Any, suffix: str = "") -> None:
        if isinstance(block, dict):
            for name, entry in block.items():
                if isinstance(entry, dict):
                    key = str(name)
                    found.append((container_kind, container_id, key, f"{key}{suffix}", entry))
        elif isinstance(block, list):
            for idx, entry in enumerate(block):
                if isinstance(entry, dict):
                    key = str(entry.get("name") or f"server-{idx + 1}")
                    found.append((container_kind, f"{container_id}[{idx}]", key, f"{key}{suffix}", entry))

    for key in _TOP_LEVEL_CONTAINERS:
        if key in data:
            _collect(key, key, data[key])

    experimental = data.get("experimental")
    if isinstance(experimental, dict) and "modelContextProtocolServers" in experimental:
        _collect("mcpServers", "experimental.modelContextProtocolServers", experimental["modelContextProtocolServers"])

    mcp_block = data.get("mcp")
    if isinstance(mcp_block, dict):
        if mcp_block.get("servers"):
            _collect("servers", "mcp.servers", mcp_block["servers"])
        elif "mcpServers" in mcp_block:
            _collect("mcpServers", "mcp.mcpServers", mcp_block["mcpServers"])

    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj_path, proj_cfg in projects.items():
            if isinstance(proj_cfg, dict) and "mcpServers" in proj_cfg:
                proj_str = str(proj_path)
                _collect(
                    "mcpServers",
                    f"projects[{proj_str}].mcpServers",
                    proj_cfg["mcpServers"],
                    suffix=f" ({Path(proj_str).name})",
                )

    return found


def find_invalid_server_entries(data: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Return `(container_id, raw_key, display_name)` for any non-dict malformed server entries."""
    bad: list[tuple[str, str, str]] = []

    def _scan(container_id: str, block: Any, suffix: str = "") -> None:
        if isinstance(block, dict):
            for name, entry in block.items():
                if not isinstance(entry, dict):
                    key = str(name)
                    bad.append((container_id, key, f"{key}{suffix}"))
        elif isinstance(block, list):
            for idx, entry in enumerate(block):
                if not isinstance(entry, dict):
                    key = f"server-{idx + 1}"
                    bad.append((f"{container_id}[{idx}]", key, f"{key}{suffix}"))

    for key in _TOP_LEVEL_CONTAINERS:
        if key in data:
            _scan(key, data[key])

    experimental = data.get("experimental")
    if isinstance(experimental, dict) and "modelContextProtocolServers" in experimental:
        _scan("experimental.modelContextProtocolServers", experimental["modelContextProtocolServers"])

    mcp_block = data.get("mcp")
    if isinstance(mcp_block, dict):
        if mcp_block.get("servers") is not None:
            _scan("mcp.servers", mcp_block["servers"])
        elif "mcpServers" in mcp_block:
            _scan("mcp.mcpServers", mcp_block["mcpServers"])

    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj_path, proj_cfg in projects.items():
            if isinstance(proj_cfg, dict) and "mcpServers" in proj_cfg:
                proj_str = str(proj_path)
                _scan(
                    f"projects[{proj_str}].mcpServers",
                    proj_cfg["mcpServers"],
                    suffix=f" ({Path(proj_str).name})",
                )

    return bad


def _iter_mutable_server_entries(data: dict[str, Any]) -> list[tuple[str, str, str, dict[str, Any]]]:
    """Return `(container_kind, raw_key, display_name, entry_dict)` references inside parsed JSON."""
    return [
        (container_kind, raw_key, display_name, entry)
        for container_kind, _cid, raw_key, display_name, entry in iter_config_server_entries(data)
    ]


def inspect_json_server_entries(
    path: Path,
) -> tuple[list[tuple[str, str, str, bool]] | None, str | None]:
    """Return `([(container_id, raw_key, display_name, disabled), ...], skip_reason)` for a config."""
    data, _had_comments, skip_reason = _load_json_config(path)
    if skip_reason is not None or data is None:
        return None, skip_reason
    entries: list[tuple[str, str, str, bool]] = []
    for container_kind, container_id, raw_key, display_name, entry in iter_config_server_entries(data):
        if container_kind == "context_servers":
            is_disabled = entry.get("enabled") is False
        else:
            is_disabled = bool(entry.get("disabled", False)) or (entry.get("enabled") is False)
        entries.append((container_id, raw_key, display_name, is_disabled))
    return entries, None


def _load_json_config_with_kind(path: Path) -> tuple[dict[str, Any] | None, bool, str | None, str | None]:
    """Load JSON/JSONC config file. Returns `(data, had_comments, skip_reason, skip_kind)`."""
    if path.suffix.lower() == ".toml":
        return (
            None,
            False,
            "TOML files are not auto-edited yet (update manually to preserve comments).",
            "unsupported_toml",
        )
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        return None, False, f"Cannot read file: {exc}", "io_error"

    had_comments = False
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        try:
            parsed = json.loads(strip_jsonc(raw))
            had_comments = True
        except json.JSONDecodeError as exc:
            return None, False, f"Invalid JSON/JSONC: {exc}", "parse_error"

    if not isinstance(parsed, dict):
        return None, had_comments, "Root JSON value is not an object.", "parse_error"
    return parsed, had_comments, None, None


def _load_json_config(path: Path) -> tuple[dict[str, Any] | None, bool, str | None]:
    """Load JSON/JSONC config file. Returns `(data, had_comments, skip_reason)`."""
    data, had_comments, skip_reason, _kind = _load_json_config_with_kind(path)
    return data, had_comments, skip_reason


def _needs_secret_fix(key: str, val: str, *, is_header: bool) -> tuple[bool, str | None]:
    """Return `(should_replace, auth_scheme_or_none)` if `val` is a hardcoded secret."""
    if not isinstance(val, str):
        return False, None
    s = val.strip()
    if not s or _is_env_reference(s) or _is_placeholder(s):
        return False, None

    if is_header and key.lower() == "authorization":
        m = _AUTH_SCHEME_PREFIX_RE.match(s)
        if m:
            scheme, cred = m.group(1), m.group(3).strip()
            if len(cred) >= 6 and not _is_env_reference(cred) and not _is_placeholder(cred):
                return True, scheme
        if len(s) >= 6:
            return True, None

    if any(p.search(s) for _, p in SECRET_VALUE_PATTERNS):
        return True, None

    if is_sensitive_key_name(key) and len(s) >= 6:
        return True, None

    return False, None


def plan_secret_fixes(
    configs: list[ConfigFile],
    *,
    server_filter: set[str] | None = None,
) -> list[FilePatch]:
    """Plan secret migrations (hardcoded env/header literals -> `${ENV_VAR}`) without mutating files."""
    patches: list[FilePatch] = []
    seen_paths: set[Path] = set()

    for cfg in configs:
        resolved = cfg.path.resolve()
        if resolved in seen_paths:
            continue
        seen_paths.add(resolved)

        if cfg.parse_error:
            patches.append(
                FilePatch(
                    path=cfg.path,
                    client=cfg.client,
                    skipped_reason=f"Parse error: {cfg.parse_error}",
                    skip_kind="parse_error",
                )
            )
            continue

        data, had_comments, skip_reason, skip_kind = _load_json_config_with_kind(cfg.path)
        if skip_reason is not None or data is None:
            if skip_kind == "unsupported_toml":
                needed_servers: list[str] = []
                for srv in cfg.servers:
                    if server_filter and srv.name not in server_filter:
                        continue
                    env_hit = any(
                        _needs_secret_fix(str(k), v, is_header=False)[0]
                        for k, v in srv.env.items()
                        if isinstance(v, str)
                    )
                    hdr_hit = any(
                        _needs_secret_fix(str(k), v, is_header=True)[0]
                        for k, v in iter_config_headers(srv)
                        if isinstance(v, str)
                    )
                    if env_hit or hdr_hit:
                        needed_servers.append(srv.name)
                if needed_servers:
                    patches.append(
                        FilePatch(
                            path=cfg.path,
                            client=cfg.client,
                            skipped_reason=skip_reason,
                            skip_kind="unsupported_toml",
                            blocked_servers=needed_servers,
                        )
                    )
            else:
                patches.append(
                    FilePatch(
                        path=cfg.path,
                        client=cfg.client,
                        skipped_reason=skip_reason,
                        skip_kind=skip_kind or "parse_error",
                    )
                )
            continue

        invalid_entries = find_invalid_server_entries(data)
        relevant_invalid = [
            disp for _cid, rkey, disp in invalid_entries
            if not server_filter or rkey in server_filter or disp in server_filter
        ]
        if relevant_invalid:
            patches.append(
                FilePatch(
                    path=cfg.path,
                    client=cfg.client,
                    skipped_reason=f"Corrupted server entry (expected JSON object): {', '.join(relevant_invalid)}",
                    skip_kind="parse_error",
                    blocked_servers=relevant_invalid,
                )
            )
            continue

        redacted_data = copy.deepcopy(data)
        updated_data = copy.deepcopy(data)
        redacted_entries = _iter_mutable_server_entries(redacted_data)
        updated_entries = _iter_mutable_server_entries(updated_data)

        changes: list[FixChange] = []
        for (_, raw_key, srv_name, red_entry), (_, _, _, upd_entry) in zip(
            redacted_entries, updated_entries, strict=True
        ):
            if server_filter and srv_name not in server_filter and raw_key not in server_filter:
                continue

            # 1. Hardcoded env secrets (top-level `env` and Zed nested `command.env`)
            env_pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
            if isinstance(upd_entry.get("env"), dict) and isinstance(red_entry.get("env"), dict):
                env_pairs.append((upd_entry["env"], red_entry["env"]))
            upd_cmd = upd_entry.get("command")
            red_cmd = red_entry.get("command")
            if (
                isinstance(upd_cmd, dict)
                and isinstance(red_cmd, dict)
                and isinstance(upd_cmd.get("env"), dict)
                and isinstance(red_cmd.get("env"), dict)
            ):
                env_pairs.append((upd_cmd["env"], red_cmd["env"]))

            for env_map, red_env in env_pairs:
                for k, v in list(env_map.items()):
                    if not isinstance(v, str):
                        continue
                    should_fix, _ = _needs_secret_fix(str(k), v, is_header=False)
                    if should_fix:
                        env_var = _to_env_var_name(str(k))
                        replacement = f"${{{env_var}}}"
                        masked = redact_secret(v)
                        red_env[k] = masked
                        env_map[k] = replacement
                        changes.append(
                            FixChange(
                                server_name=srv_name,
                                location="env",
                                key=str(k),
                                old_display=masked,
                                new_value=replacement,
                                env_var=env_var,
                            )
                        )

            # 2. Hardcoded HTTP header secrets (`headers`, `httpHeaders`, `http_headers`)
            for hdr_field in HEADER_FIELDS:
                hdr_map = upd_entry.get(hdr_field)
                red_hdr = red_entry.get(hdr_field)
                if not (isinstance(hdr_map, dict) and isinstance(red_hdr, dict)):
                    continue
                for k, v in list(hdr_map.items()):
                    if not isinstance(v, str):
                        continue
                    should_fix, scheme = _needs_secret_fix(str(k), v, is_header=True)
                    if should_fix:
                        env_var = _to_env_var_name(
                            raw_key, "TOKEN" if str(k).lower() == "authorization" else str(k)
                        )
                        replacement = f"{scheme} ${{{env_var}}}" if scheme else f"${{{env_var}}}"
                        masked = redact_secret(v)
                        red_hdr[k] = masked
                        hdr_map[k] = replacement
                        changes.append(
                            FixChange(
                                server_name=srv_name,
                                location="header",
                                key=str(k),
                                old_display=masked,
                                new_value=replacement,
                                env_var=env_var,
                            )
                        )

        if changes:
            patches.append(
                FilePatch(
                    path=cfg.path,
                    client=cfg.client,
                    changes=changes,
                    redacted_before=json.dumps(redacted_data, indent=2, ensure_ascii=False) + "\n",
                    after_text=json.dumps(updated_data, indent=2, ensure_ascii=False) + "\n",
                    had_comments=had_comments,
                )
            )

    return patches


def _apply_entry_toggle(
    container_kind: str,
    srv_name: str,
    entry: dict[str, Any],
    *,
    disable: bool,
) -> FixChange | None:
    if container_kind == "context_servers":
        cur_enabled = entry.get("enabled", True)
        target_enabled = not disable
        if bool(cur_enabled) == target_enabled:
            return None
        entry["enabled"] = target_enabled
        return FixChange(
            server_name=srv_name,
            location="toggle",
            key="enabled",
            old_display=str(cur_enabled).lower(),
            new_value=str(target_enabled).lower(),
        )

    cur_disabled = bool(entry.get("disabled", False)) or (entry.get("enabled") is False)
    if disable:
        if cur_disabled:
            return None
        entry["disabled"] = True
        if "enabled" in entry:
            entry["enabled"] = False
        return FixChange(
            server_name=srv_name,
            location="toggle",
            key="disabled",
            old_display="false",
            new_value="true",
        )

    if not cur_disabled:
        return None
    entry.pop("disabled", None)
    if entry.get("enabled") is False:
        entry["enabled"] = True
    return FixChange(
        server_name=srv_name,
        location="toggle",
        key="disabled",
        old_display="true",
        new_value="false (removed)",
    )


def plan_scoped_server_states(
    configs: list[ConfigFile],
    desired_entries: dict[tuple[Path, str, str], bool],
    *,
    strict_disable_others: bool = False,
    rebind_lists: bool = True,
) -> list[FilePatch]:
    """Plan per-(resolved_file, container_id, raw_server_key) transitions without name collisions."""
    if not desired_entries and not strict_disable_others:
        return []

    patches: list[FilePatch] = []
    seen_paths: set[Path] = set()

    for cfg in configs:
        resolved = cfg.path.resolve()
        if resolved in seen_paths:
            continue
        seen_paths.add(resolved)

        file_targets = {
            (cid, rkey): dis for (p, cid, rkey), dis in desired_entries.items() if p == resolved
        }
        if not file_targets and not strict_disable_others:
            continue
        if cfg.parse_error:
            raise ValueError(f"Cannot restore entries from invalid configuration {cfg.path}.")

        data, had_comments, skip_reason, skip_kind = _load_json_config_with_kind(cfg.path)
        if skip_reason is not None or data is None:
            if skip_kind == "unsupported_toml":
                toml_map: dict[tuple[str, str], Any] = {}
                for srv in cfg.servers:
                    cid = srv.container_id or "mcp_servers"
                    rkey = srv.raw_key or srv.name
                    toml_map[(cid, rkey)] = srv
                blocked_servers: list[str] = []
                targeted_keys: set[tuple[str, str]] = set()
                for (cid, key), desired_dis in file_targets.items():
                    srv = toml_map.get((cid, key))
                    if srv is None:
                        raise ValueError(f"Missing or ambiguous entry {key!r} in {cfg.path} ({cid}).")
                    targeted_keys.add((cid, key))
                    if bool(srv.disabled) != bool(desired_dis):
                        blocked_servers.append(srv.name)
                if strict_disable_others:
                    for (cid, key), srv in toml_map.items():
                        if (cid, key) not in targeted_keys and not srv.disabled:
                            blocked_servers.append(srv.name)
                if blocked_servers:
                    patches.append(
                        FilePatch(
                            path=cfg.path,
                            client=cfg.client,
                            skipped_reason=skip_reason,
                            skip_kind="unsupported_toml",
                            blocked_servers=blocked_servers,
                        )
                    )
            elif file_targets or strict_disable_others:
                patches.append(
                    FilePatch(
                        path=cfg.path,
                        client=cfg.client,
                        skipped_reason=skip_reason,
                        skip_kind=skip_kind or "parse_error",
                    )
                )
            continue

        invalid_entries = find_invalid_server_entries(data)
        if invalid_entries and (
            strict_disable_others
            or any((cid, rkey) in file_targets for cid, rkey, _disp in invalid_entries)
        ):
            bad_names = ", ".join(disp for _cid, _rkey, disp in invalid_entries)
            raise ValueError(f"Corrupted server entry in {cfg.path} (expected JSON object): {bad_names}")

        before_text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        updated_data = copy.deepcopy(data)
        changes: list[FixChange] = []

        entries = iter_config_server_entries(updated_data)
        # Legacy list profiles include indices. Rebind by unique name within the same list.
        list_keys: dict[tuple[str, str], list[str]] = {}
        for _, cid, key, _, entry in entries:
            # A synthetic server-N key follows its position and cannot identify a reordered server.
            if cid.endswith("]") and entry.get("name"):
                list_keys.setdefault((cid.rsplit("[", 1)[0], key), []).append(cid)
        current = {(cid, key) for _, cid, key, _, _ in entries}
        rebound: dict[tuple[str, str], bool] = {}
        for (cid, key), state in file_targets.items():
            if rebind_lists and cid.endswith("]"):
                matches = list_keys.get((cid.rsplit("[", 1)[0], key), [])
                if len(matches) != 1:
                    raise ValueError(f"Missing or ambiguous list entry {key!r} in {cfg.path} ({cid}).")
                cid = matches[0]
            if (cid, key) not in current or (cid, key) in rebound:
                raise ValueError(f"Missing or ambiguous entry {key!r} in {cfg.path} ({cid}).")
            rebound[cid, key] = state

        for container_kind, container_id, raw_key, display_name, entry in entries:
            target_key = (container_id, raw_key)
            if target_key in rebound:
                disable = rebound[target_key]
            elif strict_disable_others:
                disable = True
            else:
                continue

            ch = _apply_entry_toggle(container_kind, display_name, entry, disable=disable)
            if ch is not None:
                changes.append(ch)

        if changes:
            patches.append(
                FilePatch(
                    path=cfg.path,
                    client=cfg.client,
                    changes=changes,
                    redacted_before=before_text,
                    after_text=json.dumps(updated_data, indent=2, ensure_ascii=False) + "\n",
                    had_comments=had_comments,
                )
            )

    return patches


ServerKey = tuple[Path, str, str]


def resolve_server_names(
    configs: list[ConfigFile], names: set[str], *, allow_bulk: bool = False
) -> dict[str, list[ServerKey]]:
    """Resolve each request globally. Only explicit toggles can fan out by exact key."""
    exact: dict[str, list[ServerKey]] = {}
    fallback: dict[str, list[ServerKey]] = {}
    seen: set[Path] = set()
    for cfg in configs:
        path = cfg.path.resolve()
        if path in seen:
            continue
        seen.add(path)
        if cfg.parse_error:
            raise ValueError(f"Cannot edit invalid configuration {sanitize_path_text(path)}.")
        for server in cfg.servers:
            raw = server.raw_key or server.name
            key = (path, server.container_id, raw)
            exact.setdefault(raw, []).append(key)
            for alias in {raw.strip(), server.name.strip()}:
                if alias:
                    fallback.setdefault(alias, []).append(key)

    matches = {}
    for name in sorted(names):
        targets = exact.get(name) or fallback.get(name.strip(), [])
        if len(targets) > 1 and not (allow_bulk and name in exact):
            locations = ", ".join(
                f"{sanitize_path_text(path)} ({sanitize_path_text(cid)}.{sanitize_path_text(raw)})"
                for path, cid, raw in targets
            )
            raise ValueError(
                f"Ambiguous server {sanitize_path_text(name)!r} matches multiple entries: {locations}. "
                "Select specific config paths or re-save a scoped profile."
            )
        matches[name] = targets
    return matches


def plan_server_states(
    configs: list[ConfigFile],
    desired_disabled: dict[str, bool],
) -> list[FilePatch]:
    """Plan explicit toggles from the current discovery, including list positions."""
    matches = resolve_server_names(configs, set(desired_disabled), allow_bulk=True)
    scoped: dict[ServerKey, bool] = {}
    for name, targets in matches.items():
        for key in targets:
            state = desired_disabled[name]
            if key in scoped and scoped[key] != state:
                raise ValueError(f"Conflicting states for {sanitize_path_text(name)!r}.")
            scoped[key] = state
    return plan_scoped_server_states(configs, scoped, rebind_lists=False)


def plan_server_toggle(
    configs: list[ConfigFile],
    server_names: list[str],
    *,
    disable: bool,
) -> list[FilePatch]:
    """Plan enabling or disabling named MCP server(s) across discovered JSON config files."""
    desired = {s: disable for s in server_names if s != ""}
    return plan_server_states(configs, desired)


def _stage_bytes(target: Path, data: bytes, role: str) -> Path:
    """Write a sibling temporary file and clean it up even when flushing or closing fails."""
    fd, name = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.{role}.", suffix=".tmp")
    path = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return path


def commit_files(files: list[tuple[Path, bytes]]) -> None:
    """Stage every write before replacing any file, including backups and profile stores."""
    staged: list[tuple[Path, Path, Path | None]] = []
    cleanup: set[Path] = set()
    destinations: set[Path] = set()
    committed = 0
    try:
        for target, data in files:
            resolved = target.resolve()
            if resolved in destinations or target.is_symlink():
                raise OSError(f"Conflicting or symbolic link destination: {target}")
            destinations.add(resolved)
            target.parent.mkdir(parents=True, exist_ok=True)
            snapshot = None
            if target.exists():
                snapshot = _stage_bytes(target, target.read_bytes(), "rollback")
                cleanup.add(snapshot)
            replacement = _stage_bytes(target, data, "new")
            cleanup.add(replacement)
            staged.append((target, replacement, snapshot))

        for target, replacement, _ in staged:
            os.replace(replacement, target)
            committed += 1
    except BaseException as exc:
        failures = []
        for target, _, snapshot in reversed(staged[:committed]):
            try:
                if snapshot is None:
                    target.unlink(missing_ok=True)
                else:
                    os.replace(snapshot, target)
            except OSError as error:
                recovery = ""
                if snapshot is not None:
                    cleanup.discard(snapshot)
                    recovery = f" (recovery snapshot kept at {sanitize_path_text(snapshot)})"
                failures.append(f"{sanitize_path_text(target)}{recovery}: {error}")
        if failures:
            raise OSError(f"Write failed ({exc}). Rollback failed for: {'; '.join(failures)}") from exc
        raise
    finally:
        for path in cleanup:
            with contextlib.suppress(OSError):
                path.unlink(missing_ok=True)


def apply_patches(
    patches: list[FilePatch],
    *,
    backup: bool = True,
    profile_store: tuple[Path, bytes] | None = None,
    backup_records: list[AppliedBackupRecord] | None = None,
) -> list[tuple[Path, Path | None]]:
    """Commit settings, original/latest backups and an optional profile as one recoverable batch."""
    writes = []
    backups = []
    applied = []
    planned_records: list[AppliedBackupRecord] = []
    for patch in patches:
        if patch.skipped_reason or not patch.changes:
            continue
        target = patch.path
        original = target.read_bytes()
        writes.append((target, patch.after_text.encode("utf-8")))
        latest = None
        if backup:
            latest = target.with_name(target.name + ".bak")
            first = target.with_name(target.name + ".orig.bak")
            if latest.is_dir() or latest.is_symlink():
                raise OSError(f"Invalid backup path: {sanitize_path_text(latest)}")
            if first.is_dir() or first.is_symlink():
                raise OSError(f"Invalid original backup path: {sanitize_path_text(first)}")
            latest_status = "updated" if latest.exists() else "created"
            orig_status = "preserved" if first.exists() else "created"
            if not first.exists():
                backups.append((first, original))
            backups.append((latest, original))
            planned_records.append(
                AppliedBackupRecord(
                    target=target,
                    latest_backup=latest,
                    latest_status=latest_status,
                    original_backup=first,
                    original_status=orig_status,
                )
            )
        else:
            planned_records.append(AppliedBackupRecord(target=target))
        applied.append((target, latest))

    writes.extend(backups)
    if profile_store is not None:
        writes.append(profile_store)
    commit_files(writes)
    if backup_records is not None:
        backup_records.extend(planned_records)
    return applied
