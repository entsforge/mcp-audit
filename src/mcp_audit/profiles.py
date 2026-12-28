"""MCP server profile presets (`save`/`list`/`use`/`delete`) and token-budget shrink planner."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mcp_audit.fixer import (
    FilePatch,
    commit_files,
    inspect_json_server_entries,
    plan_scoped_server_states,
    plan_server_states,
)
from mcp_audit.models import ConfigFile, ProbeResult

_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$")
_SUPPORTED_SCHEMA_VERSIONS = frozenset({1, 2})
_ALLOWED_ROOT_KEYS = frozenset({"schema_version", "profiles"})


def default_profiles_path() -> Path:
    """Return the default user-level path for storing MCP profiles."""
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "mcp-audit" / "profiles.json"
    return Path.home() / ".config" / "mcp-audit" / "profiles.json"


def validate_profile_name(name: str) -> str:
    cleaned = name.strip()
    if not _PROFILE_NAME_RE.match(cleaned):
        raise ValueError(
            f"Invalid profile name `{name}`. Use 1-48 characters: letters, digits, `.`, `_`, or `-`."
        )
    return cleaned


@dataclass
class ProfileTarget:
    """Single server state anchored to its exact config file, container, and raw server key."""

    path: str
    container: str
    server: str
    disabled: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "container": self.container,
            "server": self.server,
            "disabled": self.disabled,
        }


@dataclass
class ProfileEntry:
    """Saved MCP server activation preset (v2 scoped `entries` + legacy v1 `enabled`/`disabled`)."""

    name: str
    enabled: list[str] = field(default_factory=list)
    disabled: list[str] = field(default_factory=list)
    entries: list[ProfileTarget] = field(default_factory=list)
    description: str = ""
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "enabled": list(self.enabled),
            "disabled": list(self.disabled),
            "description": self.description,
            "updated_at": self.updated_at,
        }
        if self.entries:
            data["entries"] = [e.to_dict() for e in self.entries]
        return data


def _validate_str_list(value: Any, *, field_path: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise ValueError(f"Invalid profile field `{field_path}`: expected a list of strings.")
    return list(dict.fromkeys(value))


def _validate_entries(value: Any, *, field_path: str) -> list[ProfileTarget]:
    if not isinstance(value, list):
        raise ValueError(f"Invalid profile field `{field_path}`: expected a list of entry objects.")
    out: list[ProfileTarget] = []
    for idx, item in enumerate(value):
        ep = f"{field_path}[{idx}]"
        if not isinstance(item, dict):
            raise ValueError(f"Invalid profile field `{ep}`: expected a JSON object.")
        p = item.get("path")
        c = item.get("container")
        s = item.get("server")
        d = item.get("disabled")
        if not isinstance(p, str) or not p:
            raise ValueError(f"Invalid profile field `{ep}.path`: expected a non-empty string.")
        if not isinstance(c, str) or not c:
            raise ValueError(f"Invalid profile field `{ep}.container`: expected a non-empty string.")
        if not isinstance(s, str) or s == "":
            raise ValueError(f"Invalid profile field `{ep}.server`: expected a non-empty string.")
        if not isinstance(d, bool):
            raise ValueError(f"Invalid profile field `{ep}.disabled`: expected a boolean.")
        out.append(ProfileTarget(path=p, container=c, server=s, disabled=d))
    return out


def validate_profiles_store_path(store_path: Path, configs: list[ConfigFile]) -> None:
    """Refuse writing profiles over any discovered MCP configuration file."""
    resolved_store = store_path.expanduser().resolve()
    for cfg in configs:
        if cfg.path.expanduser().resolve() == resolved_store:
            raise ValueError(
                f"Refusing to use MCP config file `{store_path}` as the profile store. "
                "Pass a separate `--file` path (e.g. ~/.config/mcp-audit/profiles.json)."
            )


def load_profiles(path: Path) -> dict[str, ProfileEntry]:
    """Load and strictly validate saved profiles from a JSON store."""
    if not path.exists():
        return {}
    if path.is_dir():
        raise ValueError(f"Profiles path `{path}` is a directory, not a JSON file.")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to read profiles file `{path}`: {exc}") from exc

    if not isinstance(raw, dict):
        raise ValueError(f"Invalid profiles file `{path}`: expected a JSON object.")

    extra_keys = set(raw.keys()) - _ALLOWED_ROOT_KEYS
    if extra_keys or "profiles" not in raw:
        raise ValueError(
            f"Refusing to treat `{path}` as an mcp-audit profile store "
            "(expected root keys `schema_version` and `profiles`)."
        )

    schema_ver = raw.get("schema_version")
    if "schema_version" in raw and (
        type(schema_ver) is not int or schema_ver not in _SUPPORTED_SCHEMA_VERSIONS
    ):
        raise ValueError(
            f"Unsupported profile store `schema_version` ({schema_ver!r}) in `{path}`."
        )

    block = raw["profiles"]
    if not isinstance(block, dict):
        raise ValueError(f"Invalid profiles file `{path}`: `profiles` must be a JSON object.")

    out: dict[str, ProfileEntry] = {}
    for raw_name, item in block.items():
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise ValueError(f"Invalid profile name `{raw_name!r}` in `{path}`.")
        name = validate_profile_name(raw_name)
        if name in out:
            raise ValueError(f"Ambiguous profile names after trimming whitespace: {name!r}.")
        if not isinstance(item, dict):
            raise ValueError(f"Invalid profile entry `profiles.{raw_name}`: expected a JSON object.")

        enabled = (
            _validate_str_list(item["enabled"], field_path=f"profiles.{raw_name}.enabled")
            if "enabled" in item
            else []
        )
        disabled = (
            _validate_str_list(item["disabled"], field_path=f"profiles.{raw_name}.disabled")
            if "disabled" in item
            else []
        )
        entries = (
            _validate_entries(item["entries"], field_path=f"profiles.{raw_name}.entries")
            if "entries" in item
            else []
        )

        desc = item.get("description", "")
        if desc is None:
            desc = ""
        elif not isinstance(desc, str):
            raise ValueError(f"Invalid profile field `profiles.{raw_name}.description`: expected a string.")

        updated = item.get("updated_at", "")
        if updated is None:
            updated = ""
        elif not isinstance(updated, str):
            raise ValueError(f"Invalid profile field `profiles.{raw_name}.updated_at`: expected a string.")

        out[name] = ProfileEntry(
            name=name,
            enabled=enabled,
            disabled=disabled,
            entries=entries,
            description=desc,
            updated_at=updated,
        )
    return out


def encode_profiles(path: Path, profiles: dict[str, ProfileEntry]) -> bytes:
    if path.exists():
        load_profiles(path)
    payload = {
        "schema_version": 2,
        "profiles": {name: profiles[name].to_dict() for name in sorted(profiles)},
    }
    return (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def save_profiles(path: Path, profiles: dict[str, ProfileEntry]) -> None:
    commit_files([(path, encode_profiles(path, profiles))])


def capture_profile_state(
    configs: list[ConfigFile],
    name: str,
    *,
    description: str = "",
    disable: set[tuple[Path, str, str]] | None = None,
) -> ProfileEntry:
    """Capture exact per-file, per-container server states from discovered configs."""
    valid_name = validate_profile_name(name)
    entries: list[ProfileTarget] = []
    enabled_names: list[str] = []
    disabled_names: list[str] = []
    seen_files: set[Path] = set()

    for cfg in configs:
        resolved = cfg.path.resolve()
        if resolved in seen_files or cfg.parse_error:
            continue
        seen_files.add(resolved)

        inspected, skip_reason = inspect_json_server_entries(cfg.path)
        if inspected is not None and skip_reason is None:
            for container_id, raw_key, _display_name, is_disabled in inspected:
                if disable and (resolved, container_id, raw_key) in disable:
                    is_disabled = True
                entries.append(
                    ProfileTarget(
                        path=str(resolved),
                        container=container_id,
                        server=raw_key,
                        disabled=is_disabled,
                    )
                )
                if is_disabled:
                    if raw_key not in disabled_names:
                        disabled_names.append(raw_key)
                else:
                    if raw_key not in enabled_names:
                        enabled_names.append(raw_key)
        else:
            # Non-JSON (e.g. TOML) fallback: still record raw server names for visibility
            for srv in cfg.servers:
                entries.append(
                    ProfileTarget(
                        path=str(resolved),
                        container="mcp_servers",
                        server=srv.name,
                        disabled=srv.disabled,
                    )
                )
                if srv.disabled:
                    if srv.name not in disabled_names:
                        disabled_names.append(srv.name)
                else:
                    if srv.name not in enabled_names:
                        enabled_names.append(srv.name)

    return ProfileEntry(
        name=valid_name,
        enabled=sorted(enabled_names),
        disabled=sorted(d for d in disabled_names if d not in enabled_names),
        entries=entries,
        description=description.strip(),
        updated_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )


def _find_v1_name_collisions(
    configs: list[ConfigFile],
    target_names: set[str],
) -> dict[str, list[str]]:
    """Return `{server_name: [location_desc, ...]}` for any name matching >1 entry across configs."""
    matches: dict[str, list[str]] = {}
    seen_files: set[Path] = set()
    stripped_targets = {n.strip() for n in target_names if n.strip()}

    for cfg in configs:
        resolved = cfg.path.resolve()
        if resolved in seen_files or cfg.parse_error:
            continue
        seen_files.add(resolved)

        inspected, _skip = inspect_json_server_entries(cfg.path)
        if inspected is not None:
            for container_id, raw_key, display_name, _dis in inspected:
                base = display_name.split(" (", 1)[0]
                matched_key: str | None = None
                if raw_key in target_names:
                    matched_key = raw_key
                elif display_name in target_names:
                    matched_key = display_name
                elif base in target_names:
                    matched_key = base
                elif raw_key.strip() in stripped_targets:
                    matched_key = raw_key.strip()
                elif base.strip() in stripped_targets:
                    matched_key = base.strip()
                if matched_key is not None:
                    matches.setdefault(matched_key, []).append(f"{cfg.path} ({container_id}.{raw_key})")
        else:
            for srv in cfg.servers:
                if srv.name in target_names or srv.name.strip() in stripped_targets:
                    key = srv.name if srv.name in target_names else srv.name.strip()
                    matches.setdefault(key, []).append(f"{cfg.path} ({srv.name})")

    return {k: locs for k, locs in matches.items() if len(locs) > 1}


def plan_profile_apply(
    configs: list[ConfigFile],
    profile: ProfileEntry,
    *,
    strict: bool = False,
) -> list[FilePatch]:
    """Build FilePatches to switch discovered configs to `profile`.

    - v2 profiles (`profile.entries`): restore exact per-(file, container, server) states.
    - Legacy v1 name-based profiles: reject with ValueError if any referenced name matches
      multiple distinct server entries across configs (preventing silent cross-file overwrites).
    """
    if profile.entries:
        desired_scoped: dict[tuple[Path, str, str], bool] = {}
        for item in profile.entries:
            key = (Path(item.path).expanduser().resolve(), item.container, item.server)
            if key in desired_scoped:
                raise ValueError(f"Duplicate profile entry for {item.server!r} in {item.path}.")
            desired_scoped[key] = item.disabled
        selected = {cfg.path.resolve() for cfg in configs if not cfg.parse_error}
        if not any(path in selected for path, _, _ in desired_scoped):
            raise ValueError(f"No readable configuration selected for profile {profile.name!r}.")
        return plan_scoped_server_states(
            configs,
            desired_scoped,
            strict_disable_others=strict,
        )

    # Legacy v1 name-based profile
    desired: dict[str, bool] = {}
    for srv in profile.disabled:
        desired[srv] = True
    for srv in profile.enabled:
        desired[srv] = False

    collisions = _find_v1_name_collisions(configs, set(desired.keys()))
    if collisions:
        details = "; ".join(f"`{name}` -> [{', '.join(locs)}]" for name, locs in sorted(collisions.items()))
        raise ValueError(
            f"Ambiguous legacy name-based profile `{profile.name}` matches multiple server entries: "
            f"{details}. Re-save the profile with `mcp-audit profile save {profile.name}` to record exact file/container entries, "
            "or use `mcp-audit disable/enable` for explicit cross-client bulk toggles."
        )

    if strict:
        enabled_set = set(profile.enabled)
        for cfg in configs:
            if cfg.parse_error:
                continue
            for s in cfg.servers:
                if s.name not in enabled_set:
                    desired[s.name] = True

    return plan_server_states(configs, desired)


@dataclass
class BudgetShrinkPlan:
    """Recommended server disable plan to fit MCP schema overhead inside a token budget."""

    budget_tokens: int
    current_tokens: int
    projected_tokens: int
    to_disable: list[tuple[str, int]] = field(default_factory=list)
    kept: list[tuple[str, int]] = field(default_factory=list)
    pinned_kept: list[str] = field(default_factory=list)
    failed_probes: list[str] = field(default_factory=list)
    uneditable_servers: list[str] = field(default_factory=list)
    budget_met: bool = True
    disable_indices: list[int] = field(default_factory=list)

    @property
    def saved_tokens(self) -> int:
        return max(0, self.current_tokens - self.projected_tokens)

    def to_dict(self) -> dict[str, Any]:
        return {
            "budget_tokens": self.budget_tokens,
            "current_tokens": self.current_tokens,
            "projected_tokens": self.projected_tokens,
            "saved_tokens": self.saved_tokens,
            "budget_met": self.budget_met,
            "to_disable": [{"server": n, "tokens": t} for n, t in self.to_disable],
            "kept": [{"server": n, "tokens": t} for n, t in self.kept],
            "pinned_kept": list(self.pinned_kept),
            "failed_probes": list(self.failed_probes),
            "uneditable_servers": list(self.uneditable_servers),
        }


def compute_budget_shrink(
    probes: list[ProbeResult],
    *,
    budget_tokens: int,
    keep_servers: set[str] | None = None,
    uneditable_servers: set[str] | None = None,
    pinned_indices: set[int] | None = None,
) -> BudgetShrinkPlan:
    """Select the heaviest editable servers to disable until total schema tokens <= `budget_tokens`.

    - Any failed probe prevents confirming the total budget (`budget_met=False`).
    - Servers in `uneditable_servers` (e.g. TOML configs) cannot be auto-disabled and remain in
      `projected_tokens`.
    - Servers in `keep_servers` are never recommended for disabling.
    """
    if budget_tokens < 0:
        raise ValueError("Budget must be a non-negative integer.")

    keep_set = {k for k in (keep_servers or set()) if k != ""}
    keep_stripped = {k.strip() for k in keep_set if k.strip()}
    uneditable_set = set(uneditable_servers or set())

    failed_probes = sorted({p.server_name for p in probes if not p.ok})
    # Keep the probe index so the caller can select the exact originating config entry.
    ranked = sorted(
        ((i, p) for i, p in enumerate(probes) if p.ok),
        key=lambda item: (-item[1].total_schema_tokens, item[1].server_name.lower()),
    )
    current_total = sum(p.total_schema_tokens for _, p in ranked)
    disable_indices: list[int] = []
    remaining = current_total
    to_disable: list[tuple[str, int]] = []
    kept: list[tuple[str, int]] = []
    pinned_kept: list[str] = []
    recorded_uneditable: list[str] = []

    for index, probe in ranked:
        name = probe.server_name
        tok = probe.total_schema_tokens
        is_uneditable = name in uneditable_set or probe.source_file.suffix.lower() == ".toml"
        if name in keep_set or name.strip() in keep_stripped or (pinned_indices and index in pinned_indices):
            kept.append((name, tok))
            pinned_kept.append(name)
            continue
        if is_uneditable:
            kept.append((name, tok))
            if name not in recorded_uneditable:
                recorded_uneditable.append(name)
            continue
        if remaining > budget_tokens and tok > 0:
            disable_indices.append(index)
            to_disable.append((name, tok))
            remaining -= tok
        else:
            kept.append((name, tok))

    budget_met = (remaining <= budget_tokens) and (len(failed_probes) == 0)
    return BudgetShrinkPlan(
        budget_tokens=budget_tokens,
        current_tokens=current_total,
        projected_tokens=remaining,
        to_disable=to_disable,
        disable_indices=disable_indices,
        kept=kept,
        pinned_kept=sorted(set(pinned_kept)),
        failed_probes=failed_probes,
        uneditable_servers=sorted(set(recorded_uneditable)),
        budget_met=budget_met,
    )
