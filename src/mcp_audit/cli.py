"""Command-line interface for mcp-audit."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import stat
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

from mcp_audit import __version__
from mcp_audit.baseline import compare_baseline, load_baseline, save_baseline
from mcp_audit.capabilities import summarize_capabilities
from mcp_audit.discovery import discover_configs
from mcp_audit.fixer import (
    AppliedBackupRecord,
    FilePatch,
    apply_patches,
    commit_files,
    plan_scoped_server_states,
    plan_secret_fixes,
    plan_server_toggle,
    sanitize_path_text,
)
from mcp_audit.formatters import (
    format_check_json,
    format_check_markdown,
    format_check_table,
    format_discovery,
    format_json,
    format_markdown,
    format_rules,
    format_sarif,
    format_table,
    supports_color,
)
from mcp_audit.models import AuditReport, ConfigFile, ProbeResult, ServerConfig, Severity
from mcp_audit.probe import probe_server
from mcp_audit.profiles import (
    BudgetShrinkPlan,
    MissingProfileTargetError,
    ProfileEntry,
    capture_profile_state,
    compute_budget_shrink,
    default_profiles_path,
    encode_profiles,
    load_profiles,
    plan_profile_apply,
    save_profiles,
    validate_profile_name,
    validate_profiles_store_path,
)
from mcp_audit.redaction import (
    collect_server_known_secrets,
    redact_known_secrets,
    redact_text,
    redact_value,
)
from mcp_audit.rules import (
    AuditPolicy,
    evaluate_probe_results,
    filter_findings_with_policy,
    run_static_audit,
)
from mcp_audit.tokens import (
    DEFAULT_EXACT_MODEL,
    count_anthropic_tool_tokens,
    count_tiktoken_tool_tokens,
    load_tiktoken_encoding,
)


def _stdout_needs_ascii_json() -> bool:
    enc = (getattr(sys.stdout, "encoding", None) or "utf-8").lower().replace("_", "-")
    return not enc.startswith("utf-")


def _print_json_object(payload: object) -> None:
    """Serialize JSON safely even on non-UTF-8 streams (e.g. ascii:backslashreplace)."""
    text = json.dumps(payload, indent=2, ensure_ascii=_stdout_needs_ascii_json())
    _safe_print(text)


def _print_json_text(rendered: str) -> None:
    """Print pre-rendered JSON text safely on non-UTF-8 streams without invalid escapes."""
    if _stdout_needs_ascii_json():
        with contextlib.suppress(json.JSONDecodeError):
            rendered = json.dumps(json.loads(rendered), indent=2, ensure_ascii=True)
    _safe_print(rendered)


def _sanitize_name_display(name: str) -> str:
    """Redact known secrets and escape control characters in displayed server/profile names."""
    return sanitize_path_text(name)


def _safe_print(text: str, *, stream=None, end: str = "\n") -> None:
    """Write text to stdout/stderr without crashing on strict ASCII or legacy encodings."""
    target = sys.stdout if stream is None else stream
    if target is sys.stderr:
        text = redact_text(text)
    try:
        print(text, file=target, end=end)
    except UnicodeEncodeError:
        # Use JSON-compatible surrogate pairs even for non-BMP characters.
        safe = re.sub(r"[^\x00-\x7f]", lambda m: json.dumps(m[0], ensure_ascii=True)[1:-1], text)
        print(safe, file=target, end=end)


class _ArgumentParser(argparse.ArgumentParser):
    def _print_message(self, message, file=None):
        if message:
            _safe_print(message, stream=file if file is not None else sys.stderr, end="")


def _parse_severity(value: str) -> Severity | None:
    lowered = value.strip().lower()
    if lowered == "none":
        return None
    try:
        return Severity(lowered)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"Invalid severity '{value}'. Choose from: critical, high, medium, low, info, none."
        ) from exc


def _add_common_audit_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="Optional MCP config files or project directories to audit (defaults to auto-discovery).",
    )
    parser.add_argument(
        "--no-user",
        action="store_true",
        help="Skip user-level global MCP configs and scan workspace/explicit paths only.",
    )
    parser.add_argument(
        "--server",
        action="append",
        default=[],
        help="Filter audit/probe to specific server name(s) (repeatable).",
    )
    parser.add_argument(
        "--format",
        choices=("table", "json", "markdown", "sarif"),
        default="table",
        help="Output format (default: table).",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        default=None,
        help="Write formatted report to a file instead of stdout.",
    )
    parser.add_argument(
        "--summary-output", type=Path, help="Write a Markdown summary of this same audit."
    )
    parser.add_argument(
        "--fail-on",
        type=_parse_severity,
        default=Severity.HIGH,
        help="Exit with code 1 if any finding meets or exceeds this severity (default: high; use 'none' to disable).",
    )
    parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="Ignore a specific rule ID (e.g. --ignore MA002). Repeatable.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=8.0,
        help="Per-server live probe timeout in seconds (default: 8.0).",
    )
    parser.add_argument(
        "--max-server-tokens",
        type=int,
        default=None,
        help="Override per-server tool schema token warning threshold (default: 3000).",
    )
    parser.add_argument(
        "--max-total-tokens",
        type=int,
        default=None,
        help="Override combined MCP tool schema token budget (default: 12000).",
    )
    parser.add_argument(
        "--context-window",
        type=int,
        default=None,
        help="Context window size used for percentage calculations (default: 128000).",
    )
    parser.add_argument(
        "--sort",
        choices=("name", "tokens", "latency", "tools"),
        default=None,
        help="Sort live probe results by server name, estimated tokens, latency, or tool count.",
    )
    parser.add_argument(
        "--save-baseline",
        type=Path,
        default=None,
        metavar="FILE",
        help="Save live tool-schema hashes to a baseline JSON snapshot (implies --probe).",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        metavar="FILE",
        help="Compare live tool schemas against a saved baseline JSON to detect rug-pulls (implies --probe).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color output.",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="With --format table, print only the summary header and severity counts.",
    )
    parser.add_argument(
        "--no-config",
        action="store_true",
        help="Ignore local .mcp-audit.toml policy files (recommended when auditing untrusted repos).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview which MCP servers and commands would be executed by live probing without launching them.",
    )
    parser.add_argument(
        "--inherit-env",
        action="store_true",
        help="Pass full host environment variables to probed stdio servers (disabled by default to protect ambient secrets).",
    )
    parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=4,
        help="Maximum concurrent MCP servers to live-probe in parallel (default: 4).",
    )
    parser.add_argument(
        "--exact",
        action="store_true",
        help=(
            "Opt-in: count exact Claude tool-schema tokens via Anthropic count_tokens API "
            "(requires ANTHROPIC_API_KEY; sends tool schemas to api.anthropic.com)."
        ),
    )
    parser.add_argument(
        "--exact-model",
        default=DEFAULT_EXACT_MODEL,
        help=f"Anthropic model ID used with --exact (default: {DEFAULT_EXACT_MODEL}).",
    )
    parser.add_argument(
        "--tokenizer",
        choices=("estimate", "o200k_base", "cl100k_base"),
        default="estimate",
        help=(
            "Offline token counting backend: built-in zero-dep estimator (default) or exact "
            "BPE via optional `tiktoken` extra (`pip install 'mcp-audit-kit[tiktoken]'`)."
        ),
    )
    parser.add_argument(
        "--no-live-probe",
        action="store_true",
        help="Hard CI safety gate: refuse any live-probing or baseline operation with exit code 2.",
    )
    parser.add_argument(
        "--strict-token-budget",
        action="store_true",
        help=(
            "Fail with exit code 1 if measured total schema tokens exceed --max-total-tokens "
            "regardless of --fail-on (exits 2 if budget cannot be verified via live probing)."
        ),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="mcp-audit",
        allow_abbrev=False,
        description=(
            "Security auditor, config linter, and context-token budget profiler for "
            "Model Context Protocol (MCP) servers."
        ),
    )
    parser.add_argument("--version", action="version", version=f"mcp-audit {__version__}")

    subparsers = parser.add_subparsers(dest="command")

    # scan
    p_scan = subparsers.add_parser(
        "scan",
        allow_abbrev=False,
        help="Audit MCP config files for secrets, supply-chain risks, broken paths, and optional live probe.",
    )
    _add_common_audit_args(p_scan)
    p_scan.add_argument(
        "--probe",
        action="store_true",
        help="Also live-probe each enabled MCP server (measures latency, token bloat, and tool poisoning).",
    )

    # probe
    p_probe = subparsers.add_parser(
        "probe",
        allow_abbrev=False,
        help="Live-probe MCP servers via JSON-RPC to inspect latency, tool count, token bloat, and poisoning.",
    )
    _add_common_audit_args(p_probe)

    # check (pre-install MCP server X-Ray)
    p_check = subparsers.add_parser(
        "check",
        allow_abbrev=False,
        help="Pre-install X-Ray for a single MCP command or URL (tokens, capabilities, security, safe snippet).",
    )
    p_check.add_argument(
        "--name",
        default=None,
        help="Optional server name label used in the report and safe config snippet.",
    )
    p_check.add_argument(
        "-e",
        "--env",
        action="append",
        default=[],
        metavar="KEY=VAL",
        help="Environment variable to pass to a stdio server (repeatable; secrets are redacted in output).",
    )
    p_check.add_argument(
        "-H",
        "--header",
        action="append",
        default=[],
        metavar="KEY: VALUE",
        help="HTTP header to pass to a remote MCP URL (repeatable; secrets are redacted in output).",
    )
    p_check.add_argument(
        "--format",
        choices=("table", "json", "markdown"),
        default="table",
        help="Output format (default: table).",
    )
    p_check.add_argument(
        "--output",
        "-o",
        type=Path,
        default=None,
        help="Write formatted report to a file instead of stdout.",
    )
    p_check.add_argument(
        "--fail-on",
        type=_parse_severity,
        default=Severity.HIGH,
        help="Exit with code 1 if any finding meets or exceeds this severity (default: high; use 'none' to disable).",
    )
    p_check.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="Ignore a specific rule ID (e.g. --ignore MA002). Repeatable.",
    )
    p_check.add_argument(
        "--timeout",
        type=float,
        default=12.0,
        help="Live probe timeout in seconds (default: 12.0).",
    )
    p_check.add_argument(
        "--context-window",
        type=int,
        default=128_000,
        help="Context window size used for percentage calculations (default: 128000).",
    )
    p_check.add_argument(
        "--max-server-tokens",
        type=int,
        default=None,
        help="Override per-server tool schema token warning threshold (default: 3000).",
    )
    p_check.add_argument(
        "--top",
        type=int,
        default=8,
        help="Number of notable tools to display in the breakdown (default: 8).",
    )
    p_check.add_argument(
        "--dry-run",
        action="store_true",
        help="Run static checks only without executing the server or sending HTTP requests.",
    )
    p_check.add_argument(
        "--inherit-env",
        action="store_true",
        help="Pass full host environment variables to the probed stdio server (disabled by default).",
    )
    p_check.add_argument(
        "--exact",
        action="store_true",
        help=(
            "Opt-in: count exact Claude tool-schema tokens via Anthropic count_tokens API "
            "(requires ANTHROPIC_API_KEY; sends tool schemas to api.anthropic.com)."
        ),
    )
    p_check.add_argument(
        "--exact-model",
        default=DEFAULT_EXACT_MODEL,
        help=f"Anthropic model ID used with --exact (default: {DEFAULT_EXACT_MODEL}).",
    )
    p_check.add_argument(
        "--tokenizer",
        choices=("estimate", "o200k_base", "cl100k_base"),
        default="estimate",
        help=(
            "Offline token counting backend: built-in zero-dep estimator (default) or exact "
            "BPE via optional `tiktoken` extra (`pip install 'mcp-audit-kit[tiktoken]'`)."
        ),
    )
    p_check.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color output.",
    )
    p_check.add_argument(
        "target",
        nargs=argparse.REMAINDER,
        help="MCP server command + args (e.g. `npx -y @playwright/mcp`) or HTTP URL.",
    )

    # discover
    p_disc = subparsers.add_parser(
        "discover",
        allow_abbrev=False,
        help="List all discovered MCP configuration files and configured servers.",
    )
    p_disc.add_argument("paths", nargs="*", type=Path, help="Optional files or directories.")
    p_disc.add_argument("--no-user", action="store_true", help="Skip user-level global configs.")
    p_disc.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")

    # rules
    p_rules = subparsers.add_parser(
        "rules",
        allow_abbrev=False,
        help="List all built-in audit rules (MA001-MA011, MA101-MA107).",
    )
    p_rules.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")

    # init
    p_init = subparsers.add_parser(
        "init",
        allow_abbrev=False,
        help="Generate a starter .mcp-audit.toml policy file in the current directory.",
    )
    p_init.add_argument(
        "--path",
        type=Path,
        default=Path(".mcp-audit.toml"),
        help="Output path for the policy file (default: .mcp-audit.toml).",
    )
    p_init.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing policy file if present.",
    )

    # fix
    p_fix = subparsers.add_parser(
        "fix",
        allow_abbrev=False,
        help="Migrate hardcoded env/header secrets to ${ENV_VAR} placeholders (dry-run by default).",
    )
    p_fix.add_argument("paths", nargs="*", type=Path, help="Optional MCP config files or directories.")
    p_fix.add_argument("--no-user", action="store_true", help="Skip user-level global configs.")
    p_fix.add_argument(
        "--server",
        action="append",
        default=[],
        help="Limit fixes to specific server name(s) (repeatable).",
    )
    p_fix.add_argument(
        "--apply",
        action="store_true",
        help="Write changes to disk (default: preview redacted unified diff without modifying files).",
    )
    p_fix.add_argument(
        "--no-backup",
        action="store_true",
        help="Skip creating .bak backup files when --apply is set.",
    )

    # disable / enable
    for verb, desc in (
        ("disable", "Disable one or more MCP servers across discovered client configs."),
        ("enable", "Re-enable one or more disabled MCP servers across discovered client configs."),
    ):
        p_tog = subparsers.add_parser(verb, allow_abbrev=False, help=desc)
        p_tog.add_argument("servers", nargs="+", help="MCP server name(s) to toggle (e.g. excel aws-docs).")
        p_tog.add_argument(
            "--path",
            action="append",
            dest="paths",
            type=Path,
            default=[],
            help="Optional config file(s) or directory(ies) to target (defaults to auto-discovery).",
        )
        p_tog.add_argument("--no-user", action="store_true", help="Skip user-level global configs.")
        p_tog.add_argument(
            "--dry-run",
            action="store_true",
            help="Preview changes without modifying config files.",
        )
        p_tog.add_argument(
            "--no-backup",
            action="store_true",
            help="Skip creating .bak backup files when writing changes.",
        )

    # profile (save / list / use / delete / shrink)
    p_prof = subparsers.add_parser(
        "profile",
        allow_abbrev=False,
        help="Save/switch MCP server presets across clients or shrink servers to fit a token budget.",
    )
    prof_sub = p_prof.add_subparsers(dest="profile_action")

    def _add_profile_common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument(
            "--file",
            dest="profile_file",
            type=Path,
            default=None,
            help="Path to profiles JSON store (default: ~/.config/mcp-audit/profiles.json).",
        )
        sp.add_argument(
            "--path",
            action="append",
            dest="paths",
            type=Path,
            default=[],
            help="Optional config file(s) or directory(ies) to target (defaults to auto-discovery).",
        )
        sp.add_argument("--no-user", action="store_true", help="Skip user-level global configs.")

    p_psave = prof_sub.add_parser("save", allow_abbrev=False, help="Save current enabled/disabled MCP servers as a named profile.")
    p_psave.add_argument("name", help="Profile name (e.g. coding, web-debug, minimal).")
    p_psave.add_argument("-d", "--description", default="", help="Optional description for the profile.")
    _add_profile_common(p_psave)

    p_plist = prof_sub.add_parser("list", allow_abbrev=False, help="List saved MCP server profiles.")
    p_plist.add_argument(
        "--file",
        dest="profile_file",
        type=Path,
        default=None,
        help="Path to profiles JSON store (default: ~/.config/mcp-audit/profiles.json).",
    )
    p_plist.add_argument("--format", choices=("table", "json"), default="table", help="Output format.")

    p_puse = prof_sub.add_parser("use", allow_abbrev=False, help="Switch discovered client configs to a saved profile.")
    p_puse.add_argument("name", help="Saved profile name to activate.")
    _add_profile_common(p_puse)
    p_puse.add_argument(
        "--strict",
        action="store_true",
        help="Also disable any discovered server not listed in the profile's enabled list.",
    )
    p_puse.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview redacted unified diff without modifying config files.",
    )
    p_puse.add_argument(
        "--no-backup",
        action="store_true",
        help="Skip creating .bak backup files when writing changes.",
    )

    p_pdel = prof_sub.add_parser("delete", allow_abbrev=False, help="Delete a saved profile.")
    p_pdel.add_argument("name", help="Profile name to delete.")
    p_pdel.add_argument(
        "--file",
        dest="profile_file",
        type=Path,
        default=None,
        help="Path to profiles JSON store (default: ~/.config/mcp-audit/profiles.json).",
    )

    p_pshrink = prof_sub.add_parser(
        "shrink",
        allow_abbrev=False,
        help=(
            "Live-probe active servers (runs commands/HTTP even without --apply) "
            "and plan or apply disables to fit a token budget."
        ),
        description=(
            "Live-probe active MCP servers to measure tool-schema token budgets and recommend or apply disables. "
            "WARNING: This command executes configured stdio commands and contacts HTTP endpoints even without "
            "--apply. --apply updates supported JSON/JSONC config files, while --save-as writes the profile store "
            "independently of --apply. Requested --apply/--save-as writes still commit even if the target budget "
            "is not met (exit 1)."
        ),
    )
    p_pshrink.add_argument(
        "--budget",
        type=int,
        required=True,
        help="Target maximum combined MCP tool-schema token budget (e.g. 6000).",
    )
    p_pshrink.add_argument(
        "--keep",
        action="append",
        default=[],
        metavar="SERVER",
        help="Server name that must NOT be disabled (repeatable).",
    )
    p_pshrink.add_argument(
        "--path",
        action="append",
        dest="paths",
        type=Path,
        default=[],
        help="Optional config file(s) or directory(ies) to target (defaults to auto-discovery).",
    )
    p_pshrink.add_argument("--no-user", action="store_true", help="Skip user-level global configs.")
    p_pshrink.add_argument("--timeout", type=float, default=12.0, help="Per-server probe timeout (default: 12.0s).")
    p_pshrink.add_argument("-j", "--jobs", type=int, default=4, help="Concurrent probe workers (default: 4).")
    p_pshrink.add_argument("--inherit-env", action="store_true", help="Pass full host env to probed stdio servers.")
    p_pshrink.add_argument(
        "--tokenizer",
        choices=("estimate", "o200k_base", "cl100k_base"),
        default="estimate",
        help="Offline token counting backend (default: estimate; optional [tiktoken]).",
    )
    p_pshrink.add_argument(
        "--apply",
        action="store_true",
        help="Disable recommended servers in config files (omit to leave config files unchanged).",
    )
    p_pshrink.add_argument("--no-backup", action="store_true", help="Skip .bak backups when --apply is set.")
    p_pshrink.add_argument(
        "--save-as",
        default=None,
        metavar="NAME",
        help="Save the resulting server set as a named profile (writes profile store independently of --apply).",
    )
    p_pshrink.add_argument(
        "--file",
        dest="profile_file",
        type=Path,
        default=None,
        help="Path to profiles JSON store used with --save-as.",
    )
    p_pshrink.add_argument("--format", choices=("table", "json"), default="table", help="Output format.")

    return parser


def _render_report(
    report: AuditReport,
    fmt: str,
    *,
    color: bool,
    context_window: int,
    quiet: bool = False,
) -> str:
    if fmt == "json":
        return format_json(report, context_window=context_window)
    if fmt == "markdown":
        return format_markdown(report, context_window=context_window)
    if fmt == "sarif":
        return format_sarif(report)
    return format_table(report, color=color, context_window=context_window, quiet=quiet)


def _sort_probes(probes: list[ProbeResult], sort_by: str | None) -> list[ProbeResult]:
    if not sort_by:
        return probes
    if sort_by == "name":
        return sorted(probes, key=lambda p: p.server_name.lower())
    if sort_by == "tokens":
        return sorted(probes, key=lambda p: (not p.ok, -p.total_schema_tokens, p.server_name.lower()))
    if sort_by == "latency":
        return sorted(probes, key=lambda p: (not p.ok, -p.latency_ms, p.server_name.lower()))
    if sort_by == "tools":
        return sorted(probes, key=lambda p: (not p.ok, -len(p.tools), p.server_name.lower()))
    return probes


def _resolve_policy_workspace(paths: list[Path] | None) -> Path:
    if paths and len(paths) == 1:
        p = paths[0].expanduser()
        if p.is_dir():
            return p.resolve()
        if p.parent.is_dir():
            return p.parent.resolve()
    return Path.cwd()


def _validate_audit_destinations(
    args: argparse.Namespace, configs: list[ConfigFile], policy_file: Path | None
) -> None:
    protected: list[Path] = []
    for cfg in configs:
        protected.append(cfg.path)
        if str(cfg.path) != "<cli>":
            protected.append(cfg.path.with_name(cfg.path.name + ".bak"))
            protected.append(cfg.path.with_name(cfg.path.name + ".orig.bak"))
    if policy_file:
        protected.append(policy_file)
    if args.baseline:
        protected.append(args.baseline)
    for output in (args.output, args.summary_output, args.save_baseline):
        if output is None:
            continue
        for other in protected:
            if output.resolve() == other.resolve() or (
                output.exists() and other.exists() and output.samefile(other)
            ):
                raise ValueError(f"Audit input and output paths must be distinct: {sanitize_path_text(output)}")
        protected.append(output)


def _warn_backup_risk_before_write() -> None:
    _safe_print(
        "Warning: Backups (.bak and .orig.bak) preserve original file contents and may contain "
        "plaintext credentials. Do not commit or share backup files; rotate any exposed keys.",
        stream=sys.stderr,
    )


def _format_backup_summary(rec: AppliedBackupRecord) -> str:
    if rec.latest_backup is not None and rec.original_backup is not None:
        return (
            f"backups: {sanitize_path_text(rec.latest_backup)} ({rec.latest_status}), "
            f"{sanitize_path_text(rec.original_backup)} ({rec.original_status})"
        )
    return "no new backup created (existing backups, if any, were preserved)"


def _warn_adjacent_backups(configs: list[ConfigFile]) -> None:
    """Warn on stderr if exact adjacent .bak/.orig.bak regular files exist next to scanned JSON configs."""
    explicit_paths: set[Path] = set()
    for cfg in configs:
        if str(cfg.path) != "<cli>":
            try:
                explicit_paths.add(cfg.path.resolve())
            except OSError:
                continue

    seen_configs: set[Path] = set()
    seen_warned: set[Path] = set()
    for cfg in configs:
        if str(cfg.path) == "<cli>" or cfg.path.suffix.lower() == ".toml":
            continue
        try:
            resolved_cfg = cfg.path.resolve()
        except OSError:
            continue
        if resolved_cfg in seen_configs:
            continue
        seen_configs.add(resolved_cfg)

        for suffix in (".bak", ".orig.bak"):
            candidate = cfg.path.with_name(cfg.path.name + suffix)
            try:
                st = os.lstat(candidate)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            try:
                resolved_cand = candidate.resolve()
            except OSError:
                resolved_cand = candidate
            if resolved_cand in explicit_paths or resolved_cand in seen_warned:
                continue
            seen_warned.add(resolved_cand)
            _safe_print(
                f"Warning: Adjacent backup file detected (contents not scanned; may contain plaintext credentials): "
                f"{sanitize_path_text(candidate)}. Remove or exclude from Git before committing.",
                stream=sys.stderr,
            )


def _warn_jsonc_comments(patches: list[FilePatch]) -> None:
    """Warn on stderr before writing any JSONC file whose comments will be stripped."""
    for patch in patches:
        if patch.had_comments:
            _safe_print(
                f"Warning: {sanitize_path_text(patch.path)} contains JSONC comments that will be stripped when applying.",
                stream=sys.stderr,
            )


def _report_blocked_patches(
    blocked: list[FilePatch],
    actionable: list[FilePatch],
    *,
    uses_positional_path: bool = False,
) -> int:
    """Report unsupported TOML or parse/read errors without mutating any files and return exit 2."""
    toml_blocked = [p for p in blocked if p.skip_kind == "unsupported_toml"]
    other_blocked = [p for p in blocked if p.skip_kind != "unsupported_toml"]

    if toml_blocked:
        _safe_print(
            "Error: Unsupported TOML edit. No configuration files were changed.",
            stream=sys.stderr,
        )
        for sp in toml_blocked:
            srvs = (
                ", ".join(_sanitize_name_display(s) for s in sp.blocked_servers)
                if sp.blocked_servers
                else "(matched entries)"
            )
            _safe_print(
                f"  - {sanitize_path_text(sp.path)} (servers: {srvs}): {sp.skipped_reason}",
                stream=sys.stderr,
            )
        if uses_positional_path:
            _safe_print(
                "Hint: Update the TOML file manually, or pass only supported JSON/JSONC file path(s) directly "
                "(e.g. `mcp-audit fix .mcp.json --no-user`).",
                stream=sys.stderr,
            )
        else:
            _safe_print(
                "Hint: Update the TOML file manually, or re-run with `--path` targeting only supported JSON/JSONC files.",
                stream=sys.stderr,
            )

    for sp in other_blocked:
        _safe_print(
            f"Error: Cannot edit {sanitize_path_text(sp.path)}: {redact_text(sp.skipped_reason or '')}",
            stream=sys.stderr,
        )

    if actionable:
        unapplied = ", ".join(sanitize_path_text(p.path) for p in actionable)
        _safe_print(f"Unapplied plan (aborted before writing): {unapplied}", stream=sys.stderr)

    return 2


def _write_reports(args: argparse.Namespace, rendered: str, summary: str | None) -> None:
    files = []
    if args.output:
        files.append((args.output, (rendered + "\n").encode("utf-8")))
    if args.summary_output and summary is not None:
        files.append((args.summary_output, (summary + "\n").encode("utf-8")))
    commit_files(files)
    if not args.output:
        if getattr(args, "format", None) == "json":
            _print_json_text(rendered)
        else:
            _safe_print(rendered)


def _run_audit_command(args: argparse.Namespace, *, run_probe: bool) -> int:
    effective_probe = run_probe or bool(args.save_baseline) or bool(args.baseline)

    if getattr(args, "no_live_probe", False) and effective_probe:
        _safe_print(
            "Error: Refusing live probing / baseline operation because --no-live-probe is set.",
            stream=sys.stderr,
        )
        return 2

    if getattr(args, "strict_token_budget", False) and not effective_probe:
        _safe_print(
            "Error: --strict-token-budget requires live probing (`probe` or `scan --probe`).",
            stream=sys.stderr,
        )
        return 2

    if getattr(args, "strict_token_budget", False) and args.dry_run:
        _safe_print(
            "Error: --strict-token-budget cannot verify token budgets in --dry-run mode.",
            stream=sys.stderr,
        )
        return 2

    baseline_data = None
    if args.baseline:
        try:
            baseline_data = load_baseline(args.baseline)
        except Exception as exc:
            _safe_print(f"Error loading baseline `{args.baseline}`: {exc}", stream=sys.stderr)
            return 2

    if args.no_config:
        policy = AuditPolicy()
    else:
        try:
            policy = AuditPolicy.load(_resolve_policy_workspace(args.paths))
        except ValueError as exc:
            _safe_print(f"Error: {exc} (fix the file or pass --no-config)", stream=sys.stderr)
            return 2

    configs = discover_configs(
        paths=args.paths or None,
        include_user=not args.no_user,
    )

    if args.command == "scan" and not args.dry_run:
        _warn_adjacent_backups(configs)

    _validate_audit_destinations(args, configs, policy.source_file)
    if args.strict_token_budget and any(cfg.parse_error for cfg in configs):
        _safe_print("Error: Cannot verify --strict-token-budget due to unreadable or invalid configuration.", stream=sys.stderr)
        return 2

    if args.server:
        wanted = set(args.server)
        for cfg in configs:
            cfg.servers = [s for s in cfg.servers if s.name in wanted]

    policy.ignore_rules.update(r.upper() for r in args.ignore)
    if args.max_server_tokens is not None:
        policy.max_server_tokens = args.max_server_tokens
    if args.max_total_tokens is not None:
        policy.max_total_tokens = args.max_total_tokens
    if args.context_window is not None:
        policy.context_window = args.context_window

    raw_findings = run_static_audit(configs, policy=policy, apply_ignores=False)
    probes: list[ProbeResult] = []

    if effective_probe and args.dry_run:
        planned = []
        for cfg in configs:
            if cfg.parse_error:
                continue
            for srv in cfg.servers:
                if srv.disabled or srv.name in policy.ignore_servers:
                    continue
                planned.append(
                    {
                        "server_name": redact_text(srv.name),
                        "transport": srv.transport,
                        "target": redact_text(srv.target_summary),
                        "source_file": redact_text(str(srv.source_file)),
                    }
                )
        if args.format == "json":
            out_text = json.dumps({"dry_run": True, "servers": planned}, indent=2, ensure_ascii=False)
        else:
            lines = [
                f"Dry run: {len(planned)} server(s) would be probed (no processes launched or requests sent).",
                "",
            ]
            for item in planned:
                lines.append(
                    f"  - {_sanitize_name_display(item['server_name'])} ({item['transport']}): "
                    f"{_sanitize_name_display(item['target'])}  [{sanitize_path_text(item['source_file'])}]"
                )
            out_text = "\n".join(lines)
        _write_reports(args, out_text, f"Dry run. Planned servers: {len(planned)}.")
        return 0

    token_mode = "estimated"
    if effective_probe:
        api_key = ""
        tiktoken_enc = None
        if args.exact and args.tokenizer != "estimate":
            _safe_print("Error: --exact and --tokenizer cannot be combined; choose one.", stream=sys.stderr)
            return 2
        if args.exact:
            api_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
            if not api_key:
                _safe_print(
                    "Error: --exact requires ANTHROPIC_API_KEY to be set "
                    "(note: --exact sends probed tool schemas to api.anthropic.com).",
                    stream=sys.stderr,
                )
                return 2
        elif args.tokenizer != "estimate":
            try:
                tiktoken_enc = load_tiktoken_encoding(args.tokenizer)
            except RuntimeError as exc:
                _safe_print(f"Error: {exc}", stream=sys.stderr)
                return 2

        targets = [
            srv
            for cfg in configs
            if not cfg.parse_error
            for srv in cfg.servers
            if not srv.disabled and srv.name not in policy.ignore_servers
        ]
        if args.strict_token_budget and not targets:
            _safe_print("Error: No enabled servers to measure for --strict-token-budget.", stream=sys.stderr)
            return 2
        max_workers = max(1, int(args.jobs))
        if len(targets) > 1 and max_workers > 1:
            with ThreadPoolExecutor(max_workers=min(max_workers, len(targets))) as pool:
                probes = list(
                    pool.map(
                        lambda s: probe_server(s, timeout=args.timeout, inherit_env=args.inherit_env),
                        targets,
                    )
                )
        else:
            probes = [
                probe_server(srv, timeout=args.timeout, inherit_env=args.inherit_env)
                for srv in targets
            ]

        if args.exact:
            base_tokens: int | None = None
            for p in probes:
                if not p.ok or not p.tools:
                    continue
                try:
                    exact_total, base_tokens = count_anthropic_tool_tokens(
                        p.tools,
                        api_key=api_key,
                        model=args.exact_model,
                        timeout=max(10.0, args.timeout),
                        base_input_tokens=base_tokens,
                    )
                    p.total_schema_tokens = exact_total
                except RuntimeError as exc:
                    _safe_print(f"Error counting exact tokens for `{p.server_name}`: {exc}", stream=sys.stderr)
                    return 2
            token_mode = "anthropic-exact"
        elif tiktoken_enc is not None:
            for p in probes:
                if not p.ok or not p.tools:
                    continue
                srv_total, per_tool = count_tiktoken_tool_tokens(p.tools, encoding_obj=tiktoken_enc)
                for tool, tok in zip(p.tools, per_tool, strict=True):
                    tool.estimated_tokens = tok
                p.total_schema_tokens = srv_total
            token_mode = f"tiktoken:{args.tokenizer}"

        probes = _sort_probes(probes, args.sort)
        raw_findings.extend(evaluate_probe_results(probes, policy=policy, apply_ignores=False))

        if baseline_data is not None:
            raw_findings.extend(compare_baseline(probes, baseline_data))

        if args.save_baseline is not None:
            save_baseline(probes, args.save_baseline)

    findings, suppressed = filter_findings_with_policy(raw_findings, policy)

    report = AuditReport(
        configs=configs,
        findings=findings,
        probes=probes,
        policy_file=policy.source_file,
        suppressed_count=suppressed,
        ignored_rules=sorted(policy.ignore_rules),
        ignored_servers=sorted(policy.ignore_servers),
        token_counting_mode=token_mode,
    )
    over_budget = args.strict_token_budget and report.total_schema_tokens > policy.max_total_tokens
    if args.strict_token_budget and not over_budget and any(not p.ok for p in probes):
        _safe_print(
            "Error: Cannot verify --strict-token-budget because one or more MCP server probes failed.",
            stream=sys.stderr,
        )
        return 2

    color = supports_color(args.no_color) and args.output is None
    rendered = _render_report(
        report,
        args.format,
        color=color,
        context_window=policy.context_window,
        quiet=args.quiet,
    )

    summary = None
    if args.summary_output:
        summary = rendered if args.format == "markdown" else format_markdown(
            report, context_window=policy.context_window
        )
    _write_reports(args, rendered, summary)

    if over_budget:
        return 1
    return 1 if report.has_failure(args.fail_on) else 0


DEFAULT_POLICY_TEMPLATE = """# mcp-audit policy configuration
# See https://github.com/entsforge/mcp-audit for full documentation.

# Rule IDs to ignore (e.g. ["MA010"])
ignore_rules = []

# Server names to skip during audit and live probing
ignore_servers = []

# Token budget and runtime thresholds for live probing (`mcp-audit probe`)
max_server_tokens = 3000
max_total_tokens = 12000
max_tools_per_server = 25
max_latency_ms = 3000
context_window = 128000
"""


def _run_fix_command(args: argparse.Namespace) -> int:
    configs = discover_configs(paths=args.paths or None, include_user=not args.no_user)
    server_filter = set(args.server) if args.server else None
    if not configs:
        if server_filter:
            _safe_print(
                f"Server(s) not found (no MCP configuration files discovered): {', '.join(sorted(server_filter))}",
                stream=sys.stderr,
            )
            return 1
        _safe_print("No MCP configuration files found.")
        return 0

    patches = plan_secret_fixes(configs, server_filter=server_filter)

    blocked = [p for p in patches if p.skip_kind is not None]
    actionable = [p for p in patches if p.changes and p.skip_kind is None]

    if blocked:
        return _report_blocked_patches(blocked, actionable, uses_positional_path=True)

    if server_filter:
        discovered = {s.name for c in configs for s in c.servers} | {
            s.raw_key for c in configs for s in c.servers if s.raw_key
        }
        missing = sorted(server_filter - discovered)
        if missing:
            _safe_print(
                f"Server(s) not found in discovered configs: {', '.join(_sanitize_name_display(m) for m in missing)}",
                stream=sys.stderr,
            )
            return 1

    if not actionable:
        _safe_print("No hardcoded env/header secrets requiring migration were found.")
        return 0

    env_reminders: list[tuple[str, str, Path]] = []
    _warn_jsonc_comments(actionable)
    for patch in actionable:
        diff = patch.unified_diff()
        if diff:
            _safe_print(diff)
            _safe_print("")
        for ch in patch.changes:
            if ch.env_var:
                env_reminders.append((ch.env_var, ch.server_name, patch.path))

    if args.apply:
        if not args.no_backup:
            _warn_backup_risk_before_write()
        backup_records: list[AppliedBackupRecord] = []
        apply_patches(actionable, backup=not args.no_backup, backup_records=backup_records)
        for rec in backup_records:
            _safe_print(f"Updated {sanitize_path_text(rec.target)} ({_format_backup_summary(rec)})")
    else:
        _safe_print(f"Dry run: {sum(len(p.changes) for p in actionable)} secret(s) across {len(actionable)} file(s) would be migrated.")
        _safe_print("Re-run with --apply to write changes (creates .bak and .orig.bak backups by default).")

    if env_reminders:
        _safe_print("\nSet these environment variables before restarting your MCP client:")
        seen_vars: set[str] = set()
        for var, srv, path in env_reminders:
            if var not in seen_vars:
                seen_vars.add(var)
                _safe_print(
                    f'  export {var}="..."  # server={_sanitize_name_display(srv)} ({sanitize_path_text(path.name)})'
                )
    return 0


def _run_toggle_command(args: argparse.Namespace, *, disable: bool) -> int:
    configs = discover_configs(paths=args.paths or None, include_user=not args.no_user)
    if not configs:
        _safe_print("No MCP configuration files found.", stream=sys.stderr)
        return 1

    patches = plan_server_toggle(configs, args.servers, disable=disable)
    blocked = [p for p in patches if p.skip_kind is not None]
    actionable = [p for p in patches if p.changes and p.skip_kind is None]

    if blocked:
        return _report_blocked_patches(blocked, actionable, uses_positional_path=False)

    discovered_exact = {s.name for c in configs for s in c.servers} | {
        s.raw_key for c in configs for s in c.servers if s.raw_key
    }
    discovered_stripped = {n.strip() for n in discovered_exact if n.strip()}
    missing = [
        req for req in args.servers if req not in discovered_exact and req.strip() not in discovered_stripped
    ]
    if missing:
        _safe_print(
            f"Server(s) not found in discovered configs: {', '.join(_sanitize_name_display(m) for m in missing)}",
            stream=sys.stderr,
        )
        discovered = sorted({_sanitize_name_display(s.name) for c in configs for s in c.servers})
        if discovered:
            _safe_print(f"Discovered servers: {', '.join(discovered)}", stream=sys.stderr)
        return 1

    if not actionable:
        discovered = sorted({_sanitize_name_display(s.name) for c in configs for s in c.servers})
        verb = "disable" if disable else "enable"
        safe_reqs = ", ".join(_sanitize_name_display(s) for s in args.servers)
        _safe_print(f"No matching server changes needed to {verb} {safe_reqs}.")
        if discovered:
            _safe_print(f"Discovered servers: {', '.join(discovered)}")
        return 0

    verb_past = "Disabled" if disable else "Enabled"
    if args.dry_run:
        _warn_jsonc_comments(actionable)
        for patch in actionable:
            _safe_print(patch.unified_diff())
            _safe_print("")
        _safe_print(f"Dry run: would update {len(actionable)} file(s).")
        return 0

    _warn_jsonc_comments(actionable)
    if not args.no_backup:
        _warn_backup_risk_before_write()
    backup_records: list[AppliedBackupRecord] = []
    apply_patches(actionable, backup=not args.no_backup, backup_records=backup_records)
    for patch, rec in zip(actionable, backup_records, strict=True):
        names = ", ".join(_sanitize_name_display(c.server_name) for c in patch.changes)
        _safe_print(
            f"{verb_past} [{names}] in {sanitize_path_text(rec.target)} ({_format_backup_summary(rec)})"
        )
    return 0


_CHECK_RUNNER_VALUE_FLAGS = frozenset(
    {
        "--from",
        "--with",
        "--with-editable",
        "--with-requirements",
        "--python",
        "-p",
        "--package",
        "--prerelease",
        "--index-url",
        "--extra-index-url",
        "--registry",
        "--cache",
        "-c",
        "--cwd",
    }
)


def _slugify_server_name(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", raw.strip().lower()).strip("-._")
    return cleaned or "target-server"


def _infer_check_server_name(
    *,
    command: str | None,
    cmd_args: list[str],
    url: str | None,
) -> str:
    if url:
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower()
        for prefix in ("mcp.", "api.", "www."):
            if host.startswith(prefix) and len(host) > len(prefix):
                host = host[len(prefix) :]
        base = host.split(".")[0] if host else "remote-mcp"
        return _slugify_server_name(base)

    assert command is not None
    cmd_base = Path(command).stem.lower()
    if cmd_base in ("npx", "uvx", "bunx", "pnpx"):
        skip_next = False
        for tok in cmd_args:
            if skip_next:
                skip_next = False
                continue
            if tok in _CHECK_RUNNER_VALUE_FLAGS:
                skip_next = True
                continue
            if tok.startswith("-"):
                continue
            pkg = tok
            # Strip npm/python version specifiers
            if pkg.startswith("@") and "/" in pkg:
                scope_part, rest = pkg.split("/", 1)
                rest = rest.split("@", 1)[0]
                pkg = f"{scope_part.lstrip('@')}-{rest}" if rest == "mcp" else rest
            else:
                pkg = re.split(r"(?:==|>=|<=|~=|!=|@)", pkg, maxsplit=1)[0]
            return _slugify_server_name(pkg)

    if cmd_base in ("python", "python3", "py", "node", "deno", "bun"):
        for tok in cmd_args:
            if tok.startswith("-"):
                continue
            p = Path(tok)
            if p.suffix.lower() in (".py", ".js", ".mjs", ".cjs", ".ts"):
                return _slugify_server_name(p.stem)
            break

    return _slugify_server_name(cmd_base)


def _run_check_command(args: argparse.Namespace) -> int:
    target = list(args.target or [])
    if target and target[0] == "--":
        target = target[1:]
    if not target:
        _safe_print(
            "Error: `mcp-audit check` requires a server command or HTTP URL "
            "(e.g. `mcp-audit check npx -y @playwright/mcp` or `mcp-audit check https://example.com/mcp`).",
            stream=sys.stderr,
        )
        return 2

    env_map: dict[str, str] = {}
    for item in args.env:
        if "=" not in item:
            _safe_print("Error: --env entries must use KEY=VALUE format.", stream=sys.stderr)
            return 2
        k, v = item.split("=", 1)
        k = k.strip()
        if not k:
            _safe_print("Error: --env variable name cannot be empty.", stream=sys.stderr)
            return 2
        env_map[k] = v

    headers_map: dict[str, str] = {}
    for item in args.header:
        if ":" not in item:
            _safe_print("Error: --header entries must use 'Key: Value' format.", stream=sys.stderr)
            return 2
        k, v = item.split(":", 1)
        k = k.strip()
        if not k:
            _safe_print("Error: --header name cannot be empty.", stream=sys.stderr)
            return 2
        headers_map[k] = v.strip()

    is_url = len(target) == 1 and target[0].lower().startswith(("http://", "https://"))
    if is_url:
        transport = "http"
        command = None
        cmd_args: list[str] = []
        url: str | None = target[0]
    else:
        transport = "stdio"
        command = target[0]
        cmd_args = target[1:]
        url = None

    server_name = args.name or _infer_check_server_name(command=command, cmd_args=cmd_args, url=url)
    server = ServerConfig(
        name=server_name,
        source_file=Path("<cli>"),
        client="cli-check",
        scope="explicit",
        transport=transport,
        command=command,
        args=cmd_args,
        env=env_map,
        url=url,
        headers=headers_map,
    )
    cfg = ConfigFile(path=Path("<cli>"), client="cli-check", scope="explicit", servers=[server])

    policy = AuditPolicy()
    policy.ignore_rules.update(r.upper() for r in args.ignore)
    policy.context_window = args.context_window
    if args.max_server_tokens is not None:
        policy.max_server_tokens = args.max_server_tokens

    # Pre-probe token backend checks BEFORE launching any external process
    api_key = ""
    tiktoken_enc = None
    token_mode = "estimated"
    if not args.dry_run:
        if args.exact and args.tokenizer != "estimate":
            _safe_print("Error: --exact and --tokenizer cannot be combined; choose one.", stream=sys.stderr)
            return 2
        if args.exact:
            api_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
            if not api_key:
                _safe_print(
                    "Error: --exact requires ANTHROPIC_API_KEY to be set "
                    "(note: --exact sends probed tool schemas to api.anthropic.com).",
                    stream=sys.stderr,
                )
                return 2
        elif args.tokenizer != "estimate":
            try:
                tiktoken_enc = load_tiktoken_encoding(args.tokenizer)
            except RuntimeError as exc:
                _safe_print(f"Error: {exc}", stream=sys.stderr)
                return 2

    known_secrets = collect_server_known_secrets(server)
    raw_findings = run_static_audit([cfg], policy=policy, apply_ignores=False)
    probe: ProbeResult | None = None
    capabilities = None

    if not args.dry_run:
        probe = probe_server(server, timeout=args.timeout, inherit_env=args.inherit_env)
        if probe.error:
            probe.error = redact_known_secrets(probe.error, known_secrets)
        if probe.ok and probe.tools:
            if args.exact:
                try:
                    exact_total, _ = count_anthropic_tool_tokens(
                        probe.tools,
                        api_key=api_key,
                        model=args.exact_model,
                        timeout=max(10.0, args.timeout),
                    )
                    probe.total_schema_tokens = exact_total
                    token_mode = "anthropic-exact"
                except RuntimeError as exc:
                    _safe_print(f"Error counting exact tokens: {exc}", stream=sys.stderr)
                    return 2
            elif tiktoken_enc is not None:
                srv_total, per_tool = count_tiktoken_tool_tokens(probe.tools, encoding_obj=tiktoken_enc)
                for tool, tok in zip(probe.tools, per_tool, strict=True):
                    tool.estimated_tokens = tok
                probe.total_schema_tokens = srv_total
                token_mode = f"tiktoken:{args.tokenizer}"
            capabilities = summarize_capabilities(probe.tools)
        raw_findings.extend(evaluate_probe_results([probe], policy=policy, apply_ignores=False))

    findings, _ = filter_findings_with_policy(raw_findings, policy)

    color = supports_color(args.no_color) and args.output is None
    if args.format == "json":
        rendered = format_check_json(
            server,
            findings,
            probe,
            capabilities=capabilities,
            context_window=policy.context_window,
            token_counting_mode=token_mode,
            dry_run=args.dry_run,
            known_secrets=known_secrets,
        )
    elif args.format == "markdown":
        rendered = format_check_markdown(
            server,
            findings,
            probe,
            capabilities=capabilities,
            context_window=policy.context_window,
            token_counting_mode=token_mode,
            top_n=args.top,
            dry_run=args.dry_run,
            known_secrets=known_secrets,
        )
    else:
        rendered = format_check_table(
            server,
            findings,
            probe,
            capabilities=capabilities,
            color=color,
            context_window=policy.context_window,
            token_counting_mode=token_mode,
            top_n=args.top,
            dry_run=args.dry_run,
            known_secrets=known_secrets,
        )

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    elif args.format == "json":
        _print_json_text(rendered)
    else:
        _safe_print(rendered)

    report = AuditReport(configs=[cfg], findings=findings, probes=[probe] if probe else [])
    return 1 if report.has_failure(args.fail_on) else 0


def _profile_listing(profiles: dict[str, ProfileEntry]) -> dict[str, object]:
    """Mask keys as well as values, keeping distinct profiles after redaction."""
    listing = {}
    for name, entry in profiles.items():
        label = _sanitize_name_display(name)
        if label in listing:
            # Brackets cannot occur in stored profile names.
            label = f"{label} [{len(listing) + 1}]"
        listing[label] = redact_value(entry.to_dict())
    return listing


def _run_profile_command(args: argparse.Namespace) -> int:
    action = getattr(args, "profile_action", None)
    if not action:
        _safe_print(
            "Usage: mcp-audit profile {save|list|use|delete|shrink} ... (run `mcp-audit profile -h` for help)",
            stream=sys.stderr,
        )
        return 2

    store_path = (args.profile_file or default_profiles_path()).expanduser()
    safe_store = sanitize_path_text(store_path)

    if action == "list":
        profiles = load_profiles(store_path)
        if args.format == "json":
            _print_json_object({"profiles_file": safe_store, "profiles": _profile_listing(profiles)})
            return 0
        if not profiles:
            _safe_print(f"No saved profiles found in {safe_store}.")
            _safe_print("Create one with: mcp-audit profile save <name>")
            return 0
        _safe_print(f"Saved MCP Profiles ({len(profiles)}) — {safe_store}\n")
        for name, entry in profiles.items():
            desc = f" — {_sanitize_name_display(entry.description)}" if entry.description else ""
            _safe_print(f"  {_sanitize_name_display(name)}{desc}")
            enabled = ", ".join(map(_sanitize_name_display, entry.enabled)) or "(none)"
            disabled = ", ".join(map(_sanitize_name_display, entry.disabled)) or "(none)"
            _safe_print(f"    enabled ({len(entry.enabled)}):  {enabled}")
            _safe_print(f"    disabled ({len(entry.disabled)}): {disabled}")
        return 0

    if action == "delete":
        target_name = validate_profile_name(args.name)
        safe_target = _sanitize_name_display(target_name)
        profiles = load_profiles(store_path)
        if target_name not in profiles:
            _safe_print(f"Profile `{safe_target}` not found in {safe_store}.", stream=sys.stderr)
            return 1
        del profiles[target_name]
        save_profiles(store_path, profiles)
        _safe_print(f"Deleted profile `{safe_target}` from {safe_store}")
        return 0

    if action == "save":
        valid_name = validate_profile_name(args.name)
        configs = discover_configs(paths=args.paths or None, include_user=not args.no_user)
        if not configs:
            _safe_print("No MCP configuration files found.", stream=sys.stderr)
            return 1
        validate_profiles_store_path(store_path, configs)
        profiles = load_profiles(store_path)
        entry = capture_profile_state(configs, valid_name, description=args.description)
        profiles[valid_name] = entry
        save_profiles(store_path, profiles)
        _safe_print(
            f"Saved profile `{_sanitize_name_display(valid_name)}` to {safe_store} "
            f"(entries: {len(entry.entries)}, enabled: {len(entry.enabled)}, disabled: {len(entry.disabled)})"
        )
        return 0

    if action == "use":
        target_name = validate_profile_name(args.name)
        safe_target = _sanitize_name_display(target_name)
        profiles = load_profiles(store_path)
        if target_name not in profiles:
            available = ", ".join(map(_sanitize_name_display, sorted(profiles))) or "(none)"
            _safe_print(
                f"Profile `{safe_target}` not found in {safe_store}. Available: {available}",
                stream=sys.stderr,
            )
            return 1
        configs = discover_configs(paths=args.paths or None, include_user=not args.no_user)
        if not configs:
            _safe_print("No MCP configuration files found.", stream=sys.stderr)
            return 1

        try:
            patches = plan_profile_apply(configs, profiles[target_name], strict=bool(args.strict))
        except MissingProfileTargetError as exc:
            _safe_print(f"Error: {sanitize_path_text(str(exc))}", stream=sys.stderr)
            return 1

        blocked = [p for p in patches if p.skip_kind is not None]
        actionable = [p for p in patches if p.changes and p.skip_kind is None]

        if blocked:
            return _report_blocked_patches(blocked, actionable, uses_positional_path=False)

        if not actionable:
            _safe_print(f"Configs already match profile `{safe_target}` (no changes needed).")
            return 0

        if args.dry_run:
            _warn_jsonc_comments(actionable)
            for patch in actionable:
                _safe_print(patch.unified_diff())
                _safe_print("")
            _safe_print(f"Dry run: applying profile `{safe_target}` would update {len(actionable)} file(s).")
            return 0

        _warn_jsonc_comments(actionable)
        if not args.no_backup:
            _warn_backup_risk_before_write()
        backup_records: list[AppliedBackupRecord] = []
        apply_patches(actionable, backup=not args.no_backup, backup_records=backup_records)
        for patch, rec in zip(actionable, backup_records, strict=True):
            summary = ", ".join(
                f"{_sanitize_name_display(c.server_name)}->{c.new_value}" for c in patch.changes
            )
            _safe_print(
                f"Applied profile `{safe_target}` to {sanitize_path_text(rec.target)}: "
                f"[{summary}] ({_format_backup_summary(rec)})"
            )
        return 0

    if action == "shrink":
        if args.budget < 0:
            _safe_print("Error: --budget must be a non-negative integer.", stream=sys.stderr)
            return 2

        tiktoken_enc = None
        if args.tokenizer != "estimate":
            try:
                tiktoken_enc = load_tiktoken_encoding(args.tokenizer)
            except RuntimeError as exc:
                _safe_print(f"Error: {_sanitize_name_display(str(exc))}", stream=sys.stderr)
                return 2

        save_as_name: str | None = None
        existing_profiles: dict[str, ProfileEntry] | None = None
        if args.save_as is not None:
            save_as_name = validate_profile_name(args.save_as)

        configs = discover_configs(paths=args.paths or None, include_user=not args.no_user)
        if not configs:
            _safe_print("No MCP configuration files found.", stream=sys.stderr)
            return 1

        if any(cfg.parse_error for cfg in configs):
            _safe_print("Error: Cannot plan a budget with unreadable or invalid configuration.", stream=sys.stderr)
            return 2
        if save_as_name is not None:
            validate_profiles_store_path(store_path, configs)
            existing_profiles = load_profiles(store_path)

        targets = [
            srv
            for cfg in configs
            if not cfg.parse_error
            for srv in cfg.servers
            if not srv.disabled
        ]
        if not targets:
            wants_write = bool(args.apply or save_as_name)
            empty_plan = BudgetShrinkPlan(
                budget_tokens=args.budget,
                current_tokens=0,
                projected_tokens=0,
                budget_met=not wants_write,
            )
            if wants_write:
                _safe_print(
                    "Error: No enabled MCP servers to probe; skipping --apply/--save-as. "
                    "Use `mcp-audit profile save <name>` to snapshot an all-disabled state.",
                    stream=sys.stderr,
                )
            if args.format == "json":
                _print_json_object(
                    {
                        **empty_plan.to_dict(),
                        "applied": bool(args.apply),
                        "updated_files": [],
                        "saved_profile": None,
                        "saved_profile_path": None,
                    }
                )
                return 1 if wants_write else 0
            if not wants_write:
                _safe_print("No enabled MCP servers to probe. Plan only. No config or profile written.")
            return 1 if wants_write else 0

        safe_name = _sanitize_name_display(save_as_name) if save_as_name else None
        actions_desc: list[str] = []
        if args.apply:
            actions_desc.append("update config files (--apply)")
        if save_as_name:
            actions_desc.append(f"save profile `{safe_name}` (--save-as)")
        write_summary = ", ".join(actions_desc) if actions_desc else "no config or profile writes (plan only)"
        _safe_print(
            f"Live probing {len(targets)} enabled MCP server(s) (may run local commands or contact HTTP endpoints); "
            f"requested actions: {write_summary}.",
            stream=sys.stderr,
        )
        if args.apply or save_as_name:
            _safe_print(
                "Note: Requested --apply/--save-as writes will still be committed even if the token budget is not met (exit 1).",
                stream=sys.stderr,
            )

        max_workers = max(1, int(args.jobs))
        if len(targets) > 1 and max_workers > 1:
            with ThreadPoolExecutor(max_workers=min(max_workers, len(targets))) as pool:
                probes = list(
                    pool.map(
                        lambda s: probe_server(s, timeout=args.timeout, inherit_env=args.inherit_env),
                        targets,
                    )
                )
        else:
            probes = [
                probe_server(srv, timeout=args.timeout, inherit_env=args.inherit_env)
                for srv in targets
            ]

        if tiktoken_enc is not None:
            for p in probes:
                if p.ok and p.tools:
                    srv_total, per_tool = count_tiktoken_tool_tokens(p.tools, encoding_obj=tiktoken_enc)
                    for tool, tok in zip(p.tools, per_tool, strict=True):
                        tool.estimated_tokens = tok
                    p.total_schema_tokens = srv_total

        keep = {name.strip() for name in args.keep if name.strip()}
        # Per-project displays include a suffix. Also honor the exact underlying server key.
        pinned = {i for i, srv in enumerate(targets) if srv.raw_key.strip() in keep}
        plan = compute_budget_shrink(
            probes, budget_tokens=args.budget, keep_servers=keep, pinned_indices=pinned
        )
        selected = {
            (targets[i].source_file.resolve(), targets[i].container_id, targets[i].raw_key)
            for i in plan.disable_indices
        }
        patches = plan_scoped_server_states(configs, dict.fromkeys(selected, True))
        if any(p.skipped_reason for p in patches) or sum(len(p.changes) for p in patches) != len(selected):
            _safe_print("Error: Cannot apply the exact shrink plan. Check the selected configurations.", stream=sys.stderr)
            return 2
        actionable = patches

        profile_store = None
        if save_as_name is not None and existing_profiles is not None:
            existing_profiles[save_as_name] = capture_profile_state(
                configs, save_as_name, disable=selected,
                description=f"Shrink plan for a budget of {args.budget:,} tokens",
            )
            profile_store = (store_path, encode_profiles(store_path, existing_profiles))

        if args.apply and actionable:
            _warn_jsonc_comments(actionable)
            if not args.no_backup:
                _warn_backup_risk_before_write()

        backup_records: list[AppliedBackupRecord] = []
        written = apply_patches(
            actionable if args.apply else [],
            backup=not args.no_backup,
            profile_store=profile_store,
            backup_records=backup_records,
        )
        applied_files = [redact_text(str(path)) for path, _ in written]
        saved_profile_path_str = safe_store if save_as_name else None

        if args.format == "json":
            if args.apply and backup_records:
                for rec in backup_records:
                    _safe_print(
                        f"Updated {sanitize_path_text(rec.target)} ({_format_backup_summary(rec)})",
                        stream=sys.stderr,
                    )
            _print_json_object(
                {
                    **plan.to_dict(),
                    "applied": bool(args.apply),
                    "updated_files": applied_files,
                    "saved_profile": safe_name,
                    "saved_profile_path": saved_profile_path_str,
                }
            )
            return 0 if plan.budget_met else 1

        prefix = "" if tiktoken_enc is not None else "~"
        _safe_print(
            f"Token Budget Shrink Plan (target: <= {args.budget:,} tokens)\n"
            f"  Current active overhead:   {prefix}{plan.current_tokens:,} tokens\n"
            f"  Projected after disables:  {prefix}{plan.projected_tokens:,} tokens "
            f"(saves {prefix}{plan.saved_tokens:,}t)"
        )
        if plan.failed_probes:
            _safe_print(
                f"  Failed probes (unmeasured): {', '.join(_sanitize_name_display(n) for n in plan.failed_probes)}",
                stream=sys.stderr,
            )
        if plan.uneditable_servers:
            _safe_print(
                f"  Uneditable servers (e.g. TOML): {', '.join(_sanitize_name_display(n) for n in plan.uneditable_servers)}",
                stream=sys.stderr,
            )
        if not plan.to_disable:
            if plan.budget_met:
                _safe_print("  Status: Already within budget (no servers need to be disabled).")
            else:
                _safe_print("  Status: Budget cannot be met (check failed probes, uneditable TOML configs, or --keep servers).")
        else:
            _safe_print("\n  Recommended to disable:")
            for name, tok in plan.to_disable:
                _safe_print(f"    - {_sanitize_name_display(name):<22} (-{prefix}{tok:,}t)")
            if plan.kept:
                _safe_print("\n  Kept active:")
                for name, tok in plan.kept:
                    pin = " [pinned]" if name in plan.pinned_kept else ""
                    _safe_print(f"    + {_sanitize_name_display(name):<22} ({prefix}{tok:,}t){pin}")
            if not args.apply:
                for patch in actionable:
                    diff = patch.unified_diff()
                    if diff:
                        _safe_print("\n" + diff)

        # Report actual config & profile store outcomes clearly for all 4 flag combinations
        if args.apply:
            if backup_records:
                for rec in backup_records:
                    _safe_print(
                        f"\nUpdated {sanitize_path_text(rec.target)} ({_format_backup_summary(rec)})"
                    )
            else:
                _safe_print("\nConfig apply requested: no config changes needed.")
            if save_as_name:
                _safe_print(f"Saved shrunk profile `{safe_name}` to {safe_store}")
        elif save_as_name:
            _safe_print(
                f"\nConfigs unchanged. Saved shrunk profile `{safe_name}` to {safe_store}"
            )
        else:
            _safe_print("\nPlan only. No config or profile written.")

        if not plan.budget_met:
            _safe_print(
                f"Warning: Budget ({args.budget:,}t) not confirmed met "
                f"(projected={plan.projected_tokens:,}t, failed={len(plan.failed_probes)}, "
                f"uneditable={len(plan.uneditable_servers)}).",
                stream=sys.stderr,
            )
            return 1
        return 0

    return 2


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    # Allow `mcp-audit` with no subcommand to default to `scan`
    if not raw_argv:
        raw_argv = ["scan"]
    elif raw_argv[0] not in (
        "scan",
        "probe",
        "check",
        "profile",
        "discover",
        "rules",
        "init",
        "fix",
        "disable",
        "enable",
        "-h",
        "--help",
        "--version",
    ):
        # If first arg looks like a path or flag for scan, default to scan
        raw_argv = ["scan", *raw_argv]

    args = parser.parse_args(raw_argv)
    try:
        return _dispatch(args)
    except (OSError, ValueError) as exc:
        message = _sanitize_name_display(str(exc)) if args.command == "profile" else str(exc)
        _safe_print(f"Error: {message}", stream=sys.stderr)
        return 2


def _dispatch(args: argparse.Namespace) -> int:

    if args.command == "rules":
        _safe_print(format_rules(color=supports_color(args.no_color)))
        return 0

    if args.command == "init":
        target: Path = args.path
        if target.exists() and not args.force:
            _safe_print(f"Policy file already exists: {target} (use --force to overwrite)", stream=sys.stderr)
            return 1
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(DEFAULT_POLICY_TEMPLATE, encoding="utf-8")
        _safe_print(f"Created {target}")
        return 0

    if args.command == "discover":
        configs = discover_configs(
            paths=args.paths or None,
            include_user=not args.no_user,
        )
        _safe_print(format_discovery(configs, color=supports_color(args.no_color)))
        return 0

    if args.command == "fix":
        return _run_fix_command(args)

    if args.command == "disable":
        return _run_toggle_command(args, disable=True)

    if args.command == "enable":
        return _run_toggle_command(args, disable=False)

    if args.command == "check":
        return _run_check_command(args)

    if args.command == "profile":
        return _run_profile_command(args)

    if args.command == "probe":
        return _run_audit_command(args, run_probe=True)

    if args.command == "scan":
        return _run_audit_command(args, run_probe=bool(args.probe))

    build_parser().print_help()
    return 0
