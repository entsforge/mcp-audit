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

from mcp_audit.discovery import strip_jsonc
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
class FilePatch:
    """Planned modification for a single MCP configuration file."""

    path: Path
    client: str
    changes: list[FixChange] = field(default_factory=list)
    redacted_before: str = ""
    after_text: str = ""
    had_comments: bool = False
    skipped_reason: str | None = None

    def unified_diff(self) -> str:
        """Return a secret-safe unified diff (raw secrets are redacted in body AND path headers)."""
        if not self.changes or self.skipped_reason:
            return ""
        safe_path = redact_text(str(self.path)).replace("\r", "\\r").replace("\n", "\\n")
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


def _iter_mutable_server_entries(data: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    """Return `(container_kind, display_name, entry_dict)` references inside parsed JSON."""
    return [
        (container_kind, display_name, entry)
        for container_kind, _cid, _raw_key, display_name, entry in iter_config_server_entries(data)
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


def _load_json_config(path: Path) -> tuple[dict[str, Any] | None, bool, str | None]:
    """Load JSON/JSONC config file. Returns `(data, had_comments, skip_reason)`."""
    if path.suffix.lower() == ".toml":
        return None, False, "TOML files are not auto-edited yet (update manually to preserve comments)."
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        return None, False, f"Cannot read file: {exc}"

    had_comments = False
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        try:
            parsed = json.loads(strip_jsonc(raw))
            had_comments = True
        except json.JSONDecodeError as exc:
            return None, False, f"Invalid JSON/JSONC: {exc}"

    if not isinstance(parsed, dict):
        return None, had_comments, "Root JSON value is not an object."
    return parsed, had_comments, None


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
        if resolved in seen_paths or cfg.parse_error:
            continue
        seen_paths.add(resolved)

        data, had_comments, skip_reason = _load_json_config(cfg.path)
        if skip_reason is not None or data is None:
            patches.append(FilePatch(path=cfg.path, client=cfg.client, skipped_reason=skip_reason))
            continue

        redacted_data = copy.deepcopy(data)
        updated_data = copy.deepcopy(data)
        redacted_entries = _iter_mutable_server_entries(redacted_data)
        updated_entries = _iter_mutable_server_entries(updated_data)

        changes: list[FixChange] = []
        for (_, srv_name, red_entry), (_, _, upd_entry) in zip(redacted_entries, updated_entries, strict=True):
            if server_filter and srv_name not in server_filter:
                continue

            # 1. Hardcoded env secrets
            env_map = upd_entry.get("env")
            red_env = red_entry.get("env")
            if isinstance(env_map, dict) and isinstance(red_env, dict):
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

            # 2. Hardcoded HTTP header secrets
            hdr_map = upd_entry.get("headers")
            red_hdr = red_entry.get("headers")
            if isinstance(hdr_map, dict) and isinstance(red_hdr, dict):
                for k, v in list(hdr_map.items()):
                    if not isinstance(v, str):
                        continue
                    should_fix, scheme = _needs_secret_fix(str(k), v, is_header=True)
                    if should_fix:
                        base_srv = srv_name.split(" (", 1)[0]
                        env_var = _to_env_var_name(base_srv, "TOKEN" if str(k).lower() == "authorization" else str(k))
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
        if bool(cur_enabled) == target_enabled and "enabled" in entry:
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
        if cur_disabled and entry.get("disabled") is True:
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

    if not cur_disabled and "disabled" not in entry:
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

        data, had_comments, skip_reason = _load_json_config(cfg.path)
        if skip_reason is not None or data is None:
            if file_targets or strict_disable_others:
                patches.append(FilePatch(path=cfg.path, client=cfg.client, skipped_reason=skip_reason))
            continue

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
            if cid.endswith("]"):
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


def plan_server_states(
    configs: list[ConfigFile],
    desired_disabled: dict[str, bool],
) -> list[FilePatch]:
    """Plan per-server enable/disable transitions across discovered JSON config files.

    `desired_disabled` maps server name -> True (disable) or False (enable).
    Exact raw server keys (including surrounding whitespace) are matched first, with
    stripped/display-name fallback for backwards compatibility.
    """
    exact_map = {k: bool(v) for k, v in desired_disabled.items() if k != ""}
    stripped_map = {k.strip(): bool(v) for k, v in desired_disabled.items() if k.strip()}
    if not exact_map:
        return []

    patches: list[FilePatch] = []
    seen_paths: set[Path] = set()

    for cfg in configs:
        resolved = cfg.path.resolve()
        if resolved in seen_paths or cfg.parse_error:
            continue
        seen_paths.add(resolved)

        data, had_comments, skip_reason = _load_json_config(cfg.path)
        if skip_reason is not None or data is None:
            if any(
                s.name in exact_map
                or s.name.strip() in stripped_map
                or s.name.split(" (", 1)[0] in exact_map
                or s.name.split(" (", 1)[0].strip() in stripped_map
                for s in cfg.servers
            ):
                patches.append(FilePatch(path=cfg.path, client=cfg.client, skipped_reason=skip_reason))
            continue

        before_text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        updated_data = copy.deepcopy(data)
        changes: list[FixChange] = []

        for container_kind, _cid, raw_key, display_name, entry in iter_config_server_entries(updated_data):
            base_name = display_name.split(" (", 1)[0]
            if raw_key in exact_map:
                disable = exact_map[raw_key]
            elif display_name in exact_map:
                disable = exact_map[display_name]
            elif base_name in exact_map:
                disable = exact_map[base_name]
            elif raw_key.strip() in stripped_map:
                disable = stripped_map[raw_key.strip()]
            elif base_name.strip() in stripped_map:
                disable = stripped_map[base_name.strip()]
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
                    recovery = f" (recovery snapshot kept at {snapshot})"
                failures.append(f"{target}{recovery}: {error}")
        if failures:
            raise OSError(f"Write failed ({exc}). Rollback failed for: {'; '.join(failures)}") from exc
        raise
    finally:
        for path in cleanup:
            with contextlib.suppress(OSError):
                path.unlink(missing_ok=True)


def apply_patches(
    patches: list[FilePatch], *, backup: bool = True, profile_store: tuple[Path, bytes] | None = None
) -> list[tuple[Path, Path | None]]:
    """Commit settings, original/latest backups and an optional profile as one recoverable batch."""
    writes = []
    backups = []
    applied = []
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
            if first.is_dir() or first.is_symlink():
                raise OSError(f"Invalid original backup path: {first}")
            if not first.exists():
                backups.append((first, original))
            backups.append((latest, original))
        applied.append((target, latest))

    writes.extend(backups)
    if profile_store is not None:
        writes.append(profile_store)
    commit_files(writes)
    return applied
