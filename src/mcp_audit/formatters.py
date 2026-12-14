"""Output formatters (Terminal Table, JSON, Markdown, SARIF 2.1.0) for mcp-audit."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from mcp_audit import __version__
from mcp_audit.models import AuditReport, ConfigFile, Severity
from mcp_audit.rules import RULES_REGISTRY
from mcp_audit.tokens import context_window_percent

_ANSI_RESET = "\033[0m"
_ANSI_BOLD = "\033[1m"
_ANSI_DIM = "\033[2m"
_ANSI_RED = "\033[31m"
_ANSI_BRIGHT_RED = "\033[91m"
_ANSI_YELLOW = "\033[33m"
_ANSI_CYAN = "\033[36m"
_ANSI_GREEN = "\033[32m"
_ANSI_GRAY = "\033[90m"


def supports_color(no_color_flag: bool = False) -> bool:
    if no_color_flag or os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return sys.stdout.isatty()


def _style(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{_ANSI_RESET}" if enabled else text


def _severity_badge(sev: Severity, color: bool) -> str:
    label = f"{sev.value.upper():<8}"
    if not color:
        return f"[{label.strip()}]"
    palette = {
        Severity.CRITICAL: _ANSI_BOLD + _ANSI_BRIGHT_RED,
        Severity.HIGH: _ANSI_RED,
        Severity.MEDIUM: _ANSI_YELLOW,
        Severity.LOW: _ANSI_CYAN,
        Severity.INFO: _ANSI_GRAY,
    }
    return _style(f"[{sev.value.upper()}]", palette[sev], True)


def _short_path(path: Path | None) -> str:
    if path is None:
        return "<global>"
    try:
        return str(path.relative_to(Path.cwd()))
    except ValueError:
        return str(path)


def format_table(
    report: AuditReport,
    *,
    color: bool = True,
    context_window: int = 128_000,
    quiet: bool = False,
) -> str:
    """Render a human-friendly terminal report."""
    lines: list[str] = []
    lines.append(
        _style(f"mcp-audit v{__version__}", _ANSI_BOLD + _ANSI_CYAN, color)
        + _style(" — MCP Security & Token Budget Auditor", _ANSI_DIM, color)
    )
    lines.append("")

    counts = report.count_by_severity()
    summary_parts = [
        f"Configs: {len(report.configs)}",
        f"Servers: {len(report.servers)}",
        f"Findings: {len(report.findings)}",
    ]
    if report.probes:
        pct = context_window_percent(report.total_schema_tokens, context_window)
        summary_parts.append(
            f"Schema tokens: ~{report.total_schema_tokens:,} ({pct:.1f}% of {context_window // 1000}k)"
        )
    lines.append("  " + "  |  ".join(summary_parts))

    sev_bar = (
        f"  CRITICAL: {counts['critical']}   "
        f"HIGH: {counts['high']}   "
        f"MEDIUM: {counts['medium']}   "
        f"LOW: {counts['low']}   "
        f"INFO: {counts['info']}"
    )
    lines.append(_style(sev_bar, _ANSI_DIM, color))

    if quiet:
        return "\n".join(lines)

    lines.append("")

    if not report.configs:
        lines.append(_style("No MCP configuration files found.", _ANSI_YELLOW, color))
        return "\n".join(lines)

    # Live probe breakdown
    if report.probes:
        lines.append(_style("Live Probe & Token Budget", _ANSI_BOLD, color))
        lines.append(
            f"  {'SERVER':<22} {'STATUS':<7} {'LATENCY':>9} {'TOOLS':>6} {'TOKENS':>9} {'CTX %':>7}"
        )
        lines.append("  " + "-" * 66)
        for p in report.probes:
            status = _style("OK", _ANSI_GREEN, color) if p.ok else _style("FAIL", _ANSI_RED, color)
            status_pad = "OK     " if p.ok else "FAIL   "
            status_cell = status + status_pad[len("OK" if p.ok else "FAIL") :]
            lat = f"{p.latency_ms:.0f}ms"
            tools_str = str(len(p.tools)) if p.ok else "-"
            tok_str = f"~{p.total_schema_tokens:,}" if p.ok else "-"
            pct_str = f"{context_window_percent(p.total_schema_tokens, context_window):.1f}%" if p.ok else "-"
            name = p.server_name if len(p.server_name) <= 22 else p.server_name[:19] + "..."
            lines.append(
                f"  {name:<22} {status_cell} {lat:>9} {tools_str:>6} {tok_str:>9} {pct_str:>7}"
            )
            if p.ok and p.tools:
                heaviest = sorted(p.tools, key=lambda t: -t.estimated_tokens)[:3]
                top_str = ", ".join(f"{t.name} (~{t.estimated_tokens}t)" for t in heaviest)
                lines.append(_style(f"    top tools: {top_str}", _ANSI_DIM, color))
            elif not p.ok and p.error:
                lines.append(_style(f"    error: {p.error}", _ANSI_RED, color))
        lines.append("")

    # Findings list
    if not report.findings:
        lines.append(_style("No issues detected. Your MCP configuration looks clean!", _ANSI_GREEN + _ANSI_BOLD, color))
        return "\n".join(lines)

    lines.append(_style("Findings", _ANSI_BOLD, color))
    for f in report.findings:
        badge = _severity_badge(f.severity, color)
        loc_parts = []
        if f.server_name:
            loc_parts.append(f"server={f.server_name}")
        if f.source_file:
            loc_parts.append(_short_path(f.source_file))
        loc = f" ({', '.join(loc_parts)})" if loc_parts else ""
        lines.append(f"  {badge} {_style(f.rule_id, _ANSI_BOLD, color)}{_style(loc, _ANSI_DIM, color)}")
        lines.append(f"    {f.message}")
        lines.append(_style(f"    Fix: {f.remediation}", _ANSI_DIM, color))

    return "\n".join(lines)


def format_json(report: AuditReport) -> str:
    """Render report as formatted JSON."""
    payload = {
        "tool": "mcp-audit",
        "version": __version__,
        **report.to_dict(),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def format_markdown(report: AuditReport, *, context_window: int = 128_000) -> str:
    """Render report as GitHub-flavored Markdown (ideal for PR comments)."""
    counts = report.count_by_severity()
    lines: list[str] = [
        f"## mcp-audit Report (`v{__version__}`)",
        "",
        (
            f"- **Configs scanned:** {len(report.configs)} | "
            f"**Servers:** {len(report.servers)} | "
            f"**Findings:** {len(report.findings)}"
        ),
        (
            f"- **Severity:** Critical `{counts['critical']}` · High `{counts['high']}` · "
            f"Medium `{counts['medium']}` · Low `{counts['low']}` · Info `{counts['info']}`"
        ),
    ]
    if report.probes:
        pct = context_window_percent(report.total_schema_tokens, context_window)
        lines.append(
            f"- **Estimated MCP Schema Budget:** ~{report.total_schema_tokens:,} tokens "
            f"({pct:.1f}% of {context_window:,}-token context window)"
        )
    lines.append("")

    if report.probes:
        lines.extend(
            [
                "### Live Probe & Token Budget",
                "",
                "| Server | Status | Latency | Tools | Est. Tokens | Context % |",
                "| --- | --- | ---: | ---: | ---: | ---: |",
            ]
        )
        for p in report.probes:
            status = "OK" if p.ok else f"FAIL (`{p.error}`)"
            pct = context_window_percent(p.total_schema_tokens, context_window)
            lines.append(
                f"| `{p.server_name}` | {status} | {p.latency_ms:.0f}ms | "
                f"{len(p.tools) if p.ok else '-'} | "
                f"{f'~{p.total_schema_tokens:,}' if p.ok else '-'} | "
                f"{f'{pct:.1f}%' if p.ok else '-'} |"
            )
        lines.append("")

    if not report.findings:
        lines.append("No issues detected.")
        return "\n".join(lines)

    lines.extend(
        [
            "### Findings",
            "",
            "| Severity | Rule | Server | Location | Message |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for f in report.findings:
        msg = f.message.replace("|", "\\|")
        srv = f"`{f.server_name}`" if f.server_name else "-"
        loc = f"`{_short_path(f.source_file)}`" if f.source_file else "-"
        lines.append(f"| **{f.severity.value.upper()}** | `{f.rule_id}` | {srv} | {loc} | {msg} |")

    return "\n".join(lines)


def format_sarif(report: AuditReport) -> str:
    """Render report as SARIF 2.1.0 for GitHub Code Scanning & CI tools."""
    rules: list[dict[str, Any]] = []
    for spec in RULES_REGISTRY.values():
        rules.append(
            {
                "id": spec.rule_id,
                "name": spec.rule_id,
                "shortDescription": {"text": spec.title},
                "fullDescription": {"text": spec.description},
                "help": {
                    "text": f"{spec.description}\n\nRemediation: {spec.remediation}",
                },
                "defaultConfiguration": {"level": spec.default_severity.sarif_level},
                "properties": {
                    "tags": ["mcp", spec.category],
                    "security-severity": (
                        "9.5"
                        if spec.default_severity == Severity.CRITICAL
                        else "7.5"
                        if spec.default_severity == Severity.HIGH
                        else "5.0"
                        if spec.default_severity == Severity.MEDIUM
                        else "2.5"
                    ),
                },
            }
        )

    results: list[dict[str, Any]] = []
    for f in report.findings:
        uri = _short_path(f.source_file).replace("\\", "/") if f.source_file else "mcp-config"
        result: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": f.severity.sarif_level,
            "message": {
                "text": (
                    f"[{f.server_name}] {f.message} Fix: {f.remediation}"
                    if f.server_name
                    else f"{f.message} Fix: {f.remediation}"
                )
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": 1},
                    }
                }
            ],
        }
        results.append(result)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-audit",
                        "version": __version__,
                        "informationUri": "https://github.com/entsforge/mcp-audit",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def format_discovery(configs: list[ConfigFile], *, color: bool = True) -> str:
    """Format discovered MCP configs and servers."""
    if not configs:
        return _style("No MCP configuration files discovered.", _ANSI_YELLOW, color)

    lines = [_style(f"Discovered {len(configs)} MCP config file(s)", _ANSI_BOLD + _ANSI_CYAN, color), ""]
    for cfg in configs:
        header = f"  {_short_path(cfg.path)}  [{cfg.client}, {cfg.scope}]"
        lines.append(_style(header, _ANSI_BOLD, color))
        if cfg.parse_error:
            lines.append(_style(f"    parse error: {cfg.parse_error}", _ANSI_RED, color))
            continue
        if not cfg.servers:
            lines.append(_style("    (no servers defined)", _ANSI_DIM, color))
            continue
        for srv in cfg.servers:
            disabled = " [disabled]" if srv.disabled else ""
            lines.append(
                f"    - {srv.name} ({srv.transport}){disabled}: {_style(srv.target_summary, _ANSI_DIM, color)}"
            )
    return "\n".join(lines)


def format_rules(*, color: bool = True) -> str:
    """Format all registered audit rules."""
    lines = [
        _style(f"mcp-audit Rules ({len(RULES_REGISTRY)} total)", _ANSI_BOLD + _ANSI_CYAN, color),
        "",
        f"  {'ID':<7} {'SEVERITY':<10} {'CATEGORY':<13} TITLE",
        "  " + "-" * 72,
    ]
    for spec in RULES_REGISTRY.values():
        lines.append(
            f"  {spec.rule_id:<7} {spec.default_severity.value.upper():<10} "
            f"{spec.category:<13} {spec.title}"
        )
    return "\n".join(lines)
