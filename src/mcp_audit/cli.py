"""Command-line interface for mcp-audit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from mcp_audit import __version__
from mcp_audit.baseline import compare_baseline, load_baseline, save_baseline
from mcp_audit.discovery import discover_configs
from mcp_audit.formatters import (
    format_discovery,
    format_json,
    format_markdown,
    format_rules,
    format_sarif,
    format_table,
    supports_color,
)
from mcp_audit.models import AuditReport, ProbeResult, Severity
from mcp_audit.probe import probe_server
from mcp_audit.rules import AuditPolicy, evaluate_probe_results, run_static_audit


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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-audit",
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
        help="Live-probe MCP servers via JSON-RPC to inspect latency, tool count, token bloat, and poisoning.",
    )
    _add_common_audit_args(p_probe)

    # discover
    p_disc = subparsers.add_parser(
        "discover",
        help="List all discovered MCP configuration files and configured servers.",
    )
    p_disc.add_argument("paths", nargs="*", type=Path, help="Optional files or directories.")
    p_disc.add_argument("--no-user", action="store_true", help="Skip user-level global configs.")
    p_disc.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")

    # rules
    p_rules = subparsers.add_parser("rules", help="List all built-in audit rules (MA001-MA105).")
    p_rules.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")

    # init
    p_init = subparsers.add_parser(
        "init",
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
        return format_json(report)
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


def _run_audit_command(args: argparse.Namespace, *, run_probe: bool) -> int:
    effective_probe = run_probe or bool(args.save_baseline) or bool(args.baseline)

    baseline_data = None
    if args.baseline:
        try:
            baseline_data = load_baseline(args.baseline)
        except Exception as exc:
            print(f"Error loading baseline `{args.baseline}`: {exc}", file=sys.stderr)
            return 2

    configs = discover_configs(
        paths=args.paths or None,
        include_user=not args.no_user,
    )

    if args.server:
        wanted = set(args.server)
        for cfg in configs:
            cfg.servers = [s for s in cfg.servers if s.name in wanted]

    policy = AuditPolicy.load()
    policy.ignore_rules.update(r.upper() for r in args.ignore)
    if args.max_server_tokens is not None:
        policy.max_server_tokens = args.max_server_tokens
    if args.max_total_tokens is not None:
        policy.max_total_tokens = args.max_total_tokens
    if args.context_window is not None:
        policy.context_window = args.context_window

    findings = run_static_audit(configs, policy=policy)
    probes: list[ProbeResult] = []

    if effective_probe:
        for cfg in configs:
            if cfg.parse_error:
                continue
            for srv in cfg.servers:
                if srv.disabled or srv.name in policy.ignore_servers:
                    continue
                probes.append(probe_server(srv, timeout=args.timeout))

        probes = _sort_probes(probes, args.sort)
        findings.extend(evaluate_probe_results(probes, policy=policy))

        if baseline_data is not None and "MA106" not in policy.ignore_rules:
            findings.extend(compare_baseline(probes, baseline_data))

        if args.save_baseline is not None:
            save_baseline(probes, args.save_baseline)

        findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.server_name or ""))

    report = AuditReport(configs=configs, findings=findings, probes=probes)
    color = supports_color(args.no_color) and args.output is None
    rendered = _render_report(
        report,
        args.format,
        color=color,
        context_window=policy.context_window,
        quiet=args.quiet,
    )

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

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


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    # Allow `mcp-audit` with no subcommand to default to `scan`
    if not raw_argv:
        raw_argv = ["scan"]
    elif raw_argv[0] not in ("scan", "probe", "discover", "rules", "init", "-h", "--help", "--version"):
        # If first arg looks like a path or flag for scan, default to scan
        raw_argv = ["scan", *raw_argv]

    args = parser.parse_args(raw_argv)

    if args.command == "rules":
        print(format_rules(color=supports_color(args.no_color)))
        return 0

    if args.command == "init":
        target: Path = args.path
        if target.exists() and not args.force:
            print(f"Policy file already exists: {target} (use --force to overwrite)", file=sys.stderr)
            return 1
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(DEFAULT_POLICY_TEMPLATE, encoding="utf-8")
        print(f"Created {target}")
        return 0

    if args.command == "discover":
        configs = discover_configs(
            paths=args.paths or None,
            include_user=not args.no_user,
        )
        print(format_discovery(configs, color=supports_color(args.no_color)))
        return 0

    if args.command == "probe":
        return _run_audit_command(args, run_probe=True)

    if args.command == "scan":
        return _run_audit_command(args, run_probe=bool(args.probe))

    parser.print_help()
    return 0
