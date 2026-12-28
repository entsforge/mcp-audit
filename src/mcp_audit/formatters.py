"""Output formatters (Terminal Table, JSON, Markdown, SARIF 2.1.0) for mcp-audit."""

from __future__ import annotations

import json
import os
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any

from mcp_audit import __version__
from mcp_audit.capabilities import (
    CAPABILITY_LABELS,
    CAPABILITY_ORDER,
    CapabilitySummary,
    summarize_capabilities,
)
from mcp_audit.models import AuditReport, ConfigFile, Finding, ProbeResult, ServerConfig, Severity
from mcp_audit.redaction import (
    collect_server_known_secrets,
    is_sensitive_key_name,
    redact_args,
    redact_known_secrets,
    redact_text,
    redact_url,
    redact_value,
)
from mcp_audit.rules import RULES_REGISTRY, _is_env_reference
from mcp_audit.tokens import build_token_profile, context_window_percent, render_share_bar


def _report_secrets(report: AuditReport) -> list[str]:
    return [secret for server in report.servers for secret in collect_server_known_secrets(server)]


def _scrub_nested(obj: Any, known_secrets: list[str] | None, *, keys: bool = False) -> Any:
    if isinstance(obj, str):
        return redact_known_secrets(obj, known_secrets)
    if isinstance(obj, dict):
        return {
            (redact_known_secrets(str(k), known_secrets) if keys else str(k)):
            _scrub_nested(v, known_secrets, keys=keys)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_scrub_nested(v, known_secrets, keys=keys) for v in obj]
    return obj


def _safe_finding(finding: Finding, known_secrets: list[str] | None = None) -> Finding:
    """Defense-in-depth choke point ensuring no finding ever renders raw secrets."""
    return Finding(
        rule_id=finding.rule_id,
        severity=finding.severity,
        title=finding.title,
        message=redact_known_secrets(finding.message, known_secrets),
        remediation=finding.remediation,
        source_file=finding.source_file,
        server_name=finding.server_name,
        detail=_scrub_nested(redact_value(finding.detail), known_secrets),
    )


def _safe_server_info(server_info: dict[str, Any] | None, known_secrets: list[str] | None = None) -> dict[str, str]:
    """Select only safe standard MCP serverInfo fields and scrub them through central redaction."""
    if not isinstance(server_info, dict):
        return {}
    out: dict[str, str] = {}
    for key in ("name", "title", "version"):
        val = server_info.get(key)
        if val is not None:
            cleaned = redact_known_secrets(str(val).strip(), known_secrets)
            if cleaned:
                out[key] = cleaned
    return out

_ANSI_RESET = "\033[0m"
_ANSI_BOLD = "\033[1m"
_ANSI_DIM = "\033[2m"
_ANSI_RED = "\033[31m"
_ANSI_BRIGHT_RED = "\033[91m"
_ANSI_BG_RED_WHITE = "\033[1;97;41m"
_ANSI_YELLOW = "\033[33m"
_ANSI_CYAN = "\033[36m"
_ANSI_BRIGHT_CYAN = "\033[96m"
_ANSI_GREEN = "\033[32m"
_ANSI_BRIGHT_GREEN = "\033[92m"
_ANSI_GRAY = "\033[90m"
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")


def supports_color(no_color_flag: bool = False) -> bool:
    if no_color_flag or os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return sys.stdout.isatty()


def supports_unicode(stream: Any | None = None) -> bool:
    """Return True when the output stream encoding supports box-drawing and block glyphs."""
    target = sys.stdout if stream is None else stream
    encoding = getattr(target, "encoding", None) or ""
    if not encoding:
        return False
    try:
        "╭─│╰├▸█░·✓✕".encode(encoding)
        return True
    except (LookupError, UnicodeEncodeError):
        return False


def _style(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{_ANSI_RESET}" if enabled else text


def _display_clusters(text: str):
    """Group combining marks, emoji modifiers, regional pairs and ZWJ sequences."""
    start = 0
    width = 0
    regional = False
    for i, ch in enumerate(text):
        flag = "\U0001f1e6" <= ch <= "\U0001f1ff"
        if ch in ("\ufe0f", "\u20e3") and width:
            width = 2
            continue
        if unicodedata.category(ch) in {"Mn", "Me", "Cf"} or "\U0001f3fb" <= ch <= "\U0001f3ff":
            continue
        cells = 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
        if flag and regional:
            width = 2
            regional = False
            continue
        regional = flag
        if i and text[i - 1] == "\u200d":
            width = max(width, cells)
            continue
        if i:
            yield text[start:i], width
        start = i
        width = cells
    if text:
        yield text[start:], width


def _visible_len(text: str) -> int:
    return sum(width for _, width in _display_clusters(_ANSI_ESCAPE_RE.sub("", text)))


def _truncate_display(text: str, max_width: int) -> str:
    if _visible_len(text) <= max_width:
        return text
    if max_width <= 3:
        return "." * max(0, max_width)
    out: list[str] = []
    used = 0
    limit = max_width - 3
    for ch, w in _display_clusters(text):
        if used + w > limit:
            break
        out.append(ch)
        used += w
    return "".join(out) + "..."


def _pad_display(text: str, width: int) -> str:
    trimmed = _truncate_display(text, width)
    pad = max(0, width - _visible_len(trimmed))
    return trimmed + (" " * pad)


def _section_heading(title: str, *, color: bool, use_unicode: bool, subtitle: str = "") -> str:
    glyph = "▸" if use_unicode else ">"
    lead = _style(glyph, _ANSI_BRIGHT_CYAN, color)
    main = _style(title, _ANSI_BOLD, color)
    extra = f"  {_style(subtitle, _ANSI_DIM, color)}" if subtitle else ""
    return f"{lead} {main}{extra}"


def _rule_line(width: int, *, color: bool, use_unicode: bool, indent: str = "  ") -> str:
    char = "─" if use_unicode else "-"
    return indent + _style(char * width, _ANSI_DIM, color)


def _style_bar(
    share_pct: float,
    *,
    width: int,
    fill_color: str,
    color: bool,
    use_unicode: bool,
) -> str:
    raw = render_share_bar(share_pct, width=width, unicode=use_unicode)
    if not color:
        return raw
    if use_unicode:
        filled_cnt = raw.count("█")
        empty_cnt = len(raw) - filled_cnt
        return _style("█" * filled_cnt, fill_color, True) + _style("░" * empty_cnt, _ANSI_GRAY, True)
    return _style(raw, fill_color, True)


def _render_panel(
    title: str,
    subtitle: str,
    body_lines: list[str],
    *,
    color: bool,
    use_unicode: bool,
    min_width: int = 76,
) -> list[str]:
    """Render a rounded Unicode (or ASCII fallback) summary card with ANSI-safe alignment."""
    tl, tr, bl, br, hz, vt = (
        ("╭", "╮", "╰", "╯", "─", "│") if use_unicode else ("+", "+", "+", "+", "-", "|")
    )
    header_min = _visible_len(title) + (_visible_len(subtitle) + 5 if subtitle else 2)
    max_body = max((_visible_len(ln) for ln in body_lines), default=0)
    inner = max(min_width, max_body, header_min)

    title_styled = _style(title, _ANSI_BOLD + _ANSI_BRIGHT_CYAN, color)
    if subtitle:
        sub_styled = _style(subtitle, _ANSI_DIM, color)
        fill_len = max(1, inner - _visible_len(title) - _visible_len(subtitle) - 4)
        top = (
            _style(f"{tl}{hz} ", _ANSI_DIM, color)
            + title_styled
            + _style(f" {hz * fill_len} ", _ANSI_DIM, color)
            + sub_styled
            + _style(f" {hz}{tr}", _ANSI_DIM, color)
        )
    else:
        fill_len = max(1, inner - _visible_len(title) - 1)
        top = (
            _style(f"{tl}{hz} ", _ANSI_DIM, color)
            + title_styled
            + _style(f" {hz * fill_len}{tr}", _ANSI_DIM, color)
        )

    out = [top]
    border_l = _style(f"{vt} ", _ANSI_DIM, color)
    border_r = _style(f" {vt}", _ANSI_DIM, color)
    for ln in body_lines:
        pad = max(0, inner - _visible_len(ln))
        out.append(f"{border_l}{ln}{' ' * pad}{border_r}")
    out.append(_style(f"{bl}{hz * (inner + 2)}{br}", _ANSI_DIM, color))
    return out


def _severity_badge(sev: Severity, color: bool) -> str:
    label = f"[{sev.value.upper()}]"
    if not color:
        return label
    palette = {
        Severity.CRITICAL: _ANSI_BG_RED_WHITE,
        Severity.HIGH: _ANSI_BOLD + _ANSI_BRIGHT_RED,
        Severity.MEDIUM: _ANSI_BOLD + _ANSI_YELLOW,
        Severity.LOW: _ANSI_CYAN,
        Severity.INFO: _ANSI_GRAY,
    }
    return _style(label, palette[sev], True)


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
    unicode: bool | None = None,
) -> str:
    """Render a modern, zero-dependency terminal audit report."""
    use_unicode = supports_unicode() if unicode is None else unicode
    sep = " · " if use_unicode else "  |  "
    branch_v = "│" if use_unicode else "|"
    branch_end = "╰─" if use_unicode else "`-"

    counts = report.count_by_severity()
    summary_parts = [
        f"Configs: {len(report.configs)}",
        f"Servers: {len(report.servers)}",
        f"Findings: {len(report.findings)}",
    ]
    if report.probes:
        pct = context_window_percent(report.total_schema_tokens, context_window)
        is_exact = report.token_counting_mode != "estimated"
        prefix = "" if is_exact else "~"
        mode_tag = (
            report.token_counting_mode.split(":", 1)[1]
            if report.token_counting_mode.startswith("tiktoken:")
            else ("exact" if is_exact else "est")
        )
        summary_parts.append(
            f"Schema tokens: {prefix}{report.total_schema_tokens:,} ({pct:.1f}% of {context_window // 1000}k, {mode_tag})"
        )

    sev_items = [
        _style(
            f"CRITICAL: {counts['critical']}",
            _ANSI_BOLD + _ANSI_BRIGHT_RED if counts["critical"] else _ANSI_DIM,
            color,
        ),
        _style(
            f"HIGH: {counts['high']}",
            _ANSI_BOLD + _ANSI_RED if counts["high"] else _ANSI_DIM,
            color,
        ),
        _style(
            f"MEDIUM: {counts['medium']}",
            _ANSI_YELLOW if counts["medium"] else _ANSI_DIM,
            color,
        ),
        _style(
            f"LOW: {counts['low']}",
            _ANSI_CYAN if counts["low"] else _ANSI_DIM,
            color,
        ),
        _style(f"INFO: {counts['info']}", _ANSI_DIM, color),
    ]

    panel_body = [
        sep.join(summary_parts),
        "   ".join(sev_items),
    ]
    if report.policy_file or report.suppressed_count or report.ignored_rules or report.ignored_servers:
        notes: list[str] = []
        if report.policy_file:
            notes.append(f"policy={_short_path(report.policy_file)}")
        if report.suppressed_count:
            notes.append(f"suppressed={report.suppressed_count}")
        if report.ignored_rules:
            notes.append(f"ignored_rules={','.join(report.ignored_rules)}")
        if report.ignored_servers:
            notes.append(f"ignored_servers={','.join(report.ignored_servers)}")
        notice = "Note: " + "; ".join(notes) + " (pass --no-config to ignore local policy)"
        panel_body.append(_style(notice, _ANSI_YELLOW, color))

    lines = _render_panel(
        f"mcp-audit v{__version__}",
        "MCP Security & Token Budget Auditor",
        panel_body,
        color=color,
        use_unicode=use_unicode,
    )

    if quiet:
        return redact_known_secrets("\n".join(lines), _report_secrets(report))

    lines.append("")

    if not report.configs:
        lines.append(_style("No MCP configuration files found.", _ANSI_YELLOW, color))
        return redact_known_secrets("\n".join(lines), _report_secrets(report))

    # Live probe breakdown
    if report.probes:
        is_exact = report.token_counting_mode != "estimated"
        per_tool_exact = report.token_counting_mode.startswith("tiktoken:")
        tok_prefix = "" if is_exact else "~"
        total_mcp_tokens = report.total_schema_tokens
        lines.append(_section_heading("Live Probe & Token Budget", color=color, use_unicode=use_unicode))
        lines.append(
            _style(
                f"  {'SERVER':<22} {'STATUS':<7} {'LATENCY':>9} {'TOOLS':>6} {'TOKENS':>9} {'CTX %':>7} {'MCP %':>7}",
                _ANSI_DIM,
                color,
            )
        )
        lines.append(_rule_line(74, color=color, use_unicode=use_unicode))
        for p in report.probes:
            ok_txt = "✓ OK" if use_unicode else "OK"
            fail_txt = "✕ FAIL" if use_unicode else "FAIL"
            raw_status = ok_txt if p.ok else fail_txt
            status_styled = (
                _style(raw_status, _ANSI_BRIGHT_GREEN, color)
                if p.ok
                else _style(raw_status, _ANSI_BRIGHT_RED, color)
            )
            status_cell = status_styled + " " * max(0, 7 - len(raw_status))
            lat = f"{p.latency_ms:.0f}ms"
            tools_str = str(len(p.tools)) if p.ok else "-"
            tok_str = f"{tok_prefix}{p.total_schema_tokens:,}" if p.ok else "-"
            pct_str = f"{context_window_percent(p.total_schema_tokens, context_window):.1f}%" if p.ok else "-"
            share_str = (
                f"{(p.total_schema_tokens / total_mcp_tokens * 100.0):.1f}%"
                if p.ok and total_mcp_tokens > 0
                else ("0.0%" if p.ok else "-")
            )
            name_cell = _pad_display(p.server_name, 22)
            lines.append(
                f"  {name_cell} {status_cell} {lat:>9} {tools_str:>6} {tok_str:>9} {pct_str:>7} {share_str:>7}"
            )
            if p.ok and p.tools:
                heaviest = sorted(p.tools, key=lambda t: -t.estimated_tokens)[:3]
                tool_prefix = "" if per_tool_exact else "~"
                top_str = ", ".join(f"{t.name} ({tool_prefix}{t.estimated_tokens}t)" for t in heaviest)
                top_label = "top tools (est)" if (is_exact and not per_tool_exact) else "top tools"
                lines.append(_style(f"    {branch_end} {top_label}: {top_str}", _ANSI_DIM, color))
            elif not p.ok and p.error:
                lines.append(_style(f"    {branch_end} error: {redact_text(p.error)}", _ANSI_RED, color))
        lines.append("")

        profile = build_token_profile(report.probes, context_window=context_window)
        ranked_servers = [s for s in profile["servers"] if s["tokens"] > 0]
        if ranked_servers:
            ctx_label = f"{context_window // 1000}k" if context_window >= 1000 else str(context_window)
            lines.append(
                _section_heading(
                    f"Token Budget Savings ({ctx_label} context)",
                    color=color,
                    use_unicode=use_unicode,
                )
            )
            total_ctx_pct = context_window_percent(profile["total_schema_tokens"], context_window)
            lines.append(
                f"  Total MCP overhead: {tok_prefix}{profile['total_schema_tokens']:,} tokens "
                f"({total_ctx_pct:.1f}% of {ctx_label}) "
                f"across {profile['probed_ok_servers']} server(s)"
            )
            for idx, entry in enumerate(ranked_servers[:5], start=1):
                share_pct = entry["mcp_share_pct"]
                bar_col = (
                    _ANSI_BRIGHT_RED
                    if share_pct >= 35.0
                    else (_ANSI_YELLOW if share_pct >= 15.0 else _ANSI_CYAN)
                )
                bar = _style_bar(share_pct, width=20, fill_color=bar_col, color=color, use_unicode=use_unicode)
                sname_cell = _pad_display(entry["server_name"], 16)
                sav = entry["savings_if_disabled"]
                red_str = f"-{sav['mcp_overhead_reduction_pct']:.1f}%"
                freed_ctx = context_window_percent(sav["tokens"], context_window)
                lines.append(
                    f"  #{idx} {sname_cell} {bar} "
                    f"{red_str:>7} MCP "
                    f"(-{sav['tokens']:,}t, frees {freed_ctx:.1f}% ctx)"
                )
            top = ranked_servers[0]
            top_sav = top["savings_if_disabled"]
            top_freed_ctx = context_window_percent(top_sav["tokens"], context_window)
            tip = (
                f"  Tip: Disabling `{top['server_name']}` cuts MCP schema tokens by "
                f"{top_sav['mcp_overhead_reduction_pct']:.1f}% "
                f"(-{top_sav['tokens']:,}t, freeing {top_freed_ctx:.1f}% of {ctx_label} context)."
            )
            lines.append(_style(tip, _ANSI_CYAN, color))
            lines.append("")

    # Findings list
    if not report.findings:
        ok_icon = "✓ " if use_unicode else ""
        lines.append(
            _style(
                f"{ok_icon}No issues detected. Your MCP configuration looks clean!",
                _ANSI_BRIGHT_GREEN + _ANSI_BOLD,
                color,
            )
        )
        return redact_known_secrets("\n".join(lines), _report_secrets(report))

    lines.append(
        _section_heading(f"Findings ({len(report.findings)})", color=color, use_unicode=use_unicode)
    )
    dot = "·" if use_unicode else "-"
    for raw_f in report.findings:
        f = _safe_finding(raw_f)
        badge = _severity_badge(f.severity, color)
        loc_parts = []
        if f.server_name:
            loc_parts.append(f"server={f.server_name}")
        if f.source_file:
            loc_parts.append(_short_path(f.source_file))
        loc = f" ({', '.join(loc_parts)})" if loc_parts else ""
        lines.append(
            f"  {badge} {_style(f.rule_id, _ANSI_BOLD, color)} {dot} {f.title}{_style(loc, _ANSI_DIM, color)}"
        )
        lines.append(f"  {_style(branch_v, _ANSI_DIM, color)} {f.message}")
        lines.append(
            f"  {_style(branch_end, _ANSI_DIM, color)} {_style(f'Fix: {f.remediation}', _ANSI_DIM, color)}"
        )

    return redact_known_secrets("\n".join(lines), _report_secrets(report))


def format_json(report: AuditReport, *, context_window: int = 128_000) -> str:
    """Render report as formatted JSON."""
    data = report.to_dict()
    data["findings"] = [_safe_finding(f).to_dict() for f in report.findings]
    payload: dict[str, Any] = {
        "tool": "mcp-audit",
        "version": __version__,
        **data,
    }
    if report.probes:
        payload["token_profile"] = build_token_profile(report.probes, context_window=context_window)
    return json.dumps(_scrub_nested(payload, _report_secrets(report)), indent=2, ensure_ascii=False)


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
    is_exact = report.token_counting_mode != "estimated"
    tok_prefix = "" if is_exact else "~"
    if report.probes:
        pct = context_window_percent(report.total_schema_tokens, context_window)
        budget_label = "Exact MCP Schema Budget" if is_exact else "Estimated MCP Schema Budget"
        lines.append(
            f"- **{budget_label}:** {tok_prefix}{report.total_schema_tokens:,} tokens "
            f"({pct:.1f}% of {context_window:,}-token context window)"
        )
    if report.policy_file or report.suppressed_count:
        lines.append(
            f"- **Policy Active:** `{_short_path(report.policy_file)}` "
            f"(suppressed `{report.suppressed_count}` finding(s); ignored rules: `{', '.join(report.ignored_rules) or 'none'}`)"
        )
    lines.append("")

    if report.probes:
        total_mcp_tokens = report.total_schema_tokens
        tok_col = "Exact Tokens" if is_exact else "Est. Tokens"
        lines.extend(
            [
                "### Live Probe & Token Budget",
                "",
                f"| Server | Status | Latency | Tools | {tok_col} | Context % | MCP % |",
                "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for p in report.probes:
            status = "OK" if p.ok else f"FAIL (`{p.error}`)"
            pct = context_window_percent(p.total_schema_tokens, context_window)
            share_pct = (p.total_schema_tokens / total_mcp_tokens * 100.0) if total_mcp_tokens > 0 else 0.0
            lines.append(
                f"| `{p.server_name}` | {status} | {p.latency_ms:.0f}ms | "
                f"{len(p.tools) if p.ok else '-'} | "
                f"{f'{tok_prefix}{p.total_schema_tokens:,}' if p.ok else '-'} | "
                f"{f'{pct:.1f}%' if p.ok else '-'} | "
                f"{f'{share_pct:.1f}%' if p.ok else '-'} |"
            )
        lines.append("")

        profile = build_token_profile(report.probes, context_window=context_window)
        ranked_servers = [s for s in profile["servers"] if s["tokens"] > 0]
        if ranked_servers:
            ctx_label = f"{context_window // 1000}k" if context_window >= 1000 else str(context_window)
            lines.extend(["### Token Budget Savings", ""])
            for entry in ranked_servers[:5]:
                sav = entry["savings_if_disabled"]
                freed_ctx = context_window_percent(sav["tokens"], context_window)
                lines.append(
                    f"- Disable `{entry['server_name']}` -> saves **{tok_prefix}{sav['tokens']:,} tokens** "
                    f"(**-{sav['mcp_overhead_reduction_pct']:.1f}%** of MCP overhead, "
                    f"frees **{freed_ctx:.1f}%** of {ctx_label} context)"
                )
            lines.append("")

    if not report.findings:
        lines.append("No issues detected.")
        return redact_known_secrets("\n".join(lines), _report_secrets(report))

    lines.extend(
        [
            "### Findings",
            "",
            "| Severity | Rule | Server | Location | Message |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for raw_f in report.findings:
        f = _safe_finding(raw_f)
        msg = f.message.replace("|", "\\|")
        srv = f"`{f.server_name}`" if f.server_name else "-"
        loc = f"`{_short_path(f.source_file)}`" if f.source_file else "-"
        lines.append(f"| **{f.severity.value.upper()}** | `{f.rule_id}` | {srv} | {loc} | {msg} |")

    return redact_known_secrets("\n".join(lines), _report_secrets(report))


def _find_server_line(
    source_file: Path | None,
    server_name: str | None,
    file_cache: dict[Path, list[str]],
) -> int:
    """Locate the 1-based line number where `server_name` is defined in `source_file`."""
    if not source_file or not server_name:
        return 1
    lines = file_cache.get(source_file)
    if lines is None:
        try:
            lines = source_file.read_text(encoding="utf-8-sig").splitlines()
        except OSError:
            lines = []
        file_cache[source_file] = lines

    if not lines:
        return 1

    escaped = re.escape(server_name)
    json_key_re = re.compile(rf'"{escaped}"\s*:')
    toml_tbl_re = re.compile(rf'^\s*\[mcp_servers\.(?:"{escaped}"|{escaped})\]')
    name_prop_re = re.compile(rf'"name"\s*:\s*"{escaped}"')

    for idx, line in enumerate(lines, start=1):
        if json_key_re.search(line) or toml_tbl_re.search(line) or name_prop_re.search(line):
            return idx
    return 1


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

    file_cache: dict[Path, list[str]] = {}
    results: list[dict[str, Any]] = []
    for raw_f in report.findings:
        f = _safe_finding(raw_f)
        uri = _short_path(f.source_file).replace("\\", "/") if f.source_file else "mcp-config"
        start_line = _find_server_line(f.source_file, f.server_name, file_cache)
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
                        "region": {"startLine": start_line},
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
    return json.dumps(_scrub_nested(sarif, _report_secrets(report)), indent=2, ensure_ascii=False)


def format_discovery(
    configs: list[ConfigFile],
    *,
    color: bool = True,
    unicode: bool | None = None,
) -> str:
    """Format discovered MCP configs and servers."""
    use_unicode = supports_unicode() if unicode is None else unicode
    if not configs:
        return _style("No MCP configuration files discovered.", _ANSI_YELLOW, color)

    total_servers = sum(len(c.servers) for c in configs if not c.parse_error)
    lines = _render_panel(
        f"mcp-audit v{__version__}",
        "MCP Config Discovery",
        [f"Discovered {len(configs)} MCP config file(s)  |  {total_servers} server(s) total"],
        color=color,
        use_unicode=use_unicode,
    )
    lines.append("")
    mid_branch = "├─" if use_unicode else "|-"
    end_branch = "└─" if use_unicode else "`-"
    for cfg in configs:
        tag = _style(f"[{cfg.client}, {cfg.scope}]", _ANSI_DIM, color)
        lines.append(_section_heading(_short_path(cfg.path), color=color, use_unicode=use_unicode, subtitle=f"[{cfg.client}, {cfg.scope}]") if not color else f"{_style('▸' if use_unicode else '>', _ANSI_BRIGHT_CYAN, True)} {_style(_short_path(cfg.path), _ANSI_BOLD, True)}  {tag}")
        if cfg.parse_error:
            lines.append(_style(f"  {end_branch} parse error: {cfg.parse_error}", _ANSI_RED, color))
            continue
        if not cfg.servers:
            lines.append(_style(f"  {end_branch} (no servers defined)", _ANSI_DIM, color))
            continue
        for idx, srv in enumerate(cfg.servers):
            conn = end_branch if idx == len(cfg.servers) - 1 else mid_branch
            disabled = _style(" [disabled]", _ANSI_YELLOW, color) if srv.disabled else ""
            lines.append(
                f"  {_style(conn, _ANSI_DIM, color)} {_style(srv.name, _ANSI_BOLD, color)} "
                f"({srv.transport}){disabled}: {_style(srv.target_summary, _ANSI_DIM, color)}"
            )
    return "\n".join(lines)


def format_rules(*, color: bool = True, unicode: bool | None = None) -> str:
    """Format all registered audit rules."""
    use_unicode = supports_unicode() if unicode is None else unicode
    lines = _render_panel(
        f"mcp-audit v{__version__}",
        f"Audit Rules ({len(RULES_REGISTRY)} total)",
        ["Static rules (MA001-MA011) run offline; live probe rules (MA101-MA107) inspect JSON-RPC schemas."],
        color=color,
        use_unicode=use_unicode,
    )
    lines.extend(
        [
            "",
            _style(f"  {'ID':<7} {'SEVERITY':<12} {'CATEGORY':<14} TITLE", _ANSI_DIM, color),
            _rule_line(76, color=color, use_unicode=use_unicode),
        ]
    )
    for spec in RULES_REGISTRY.values():
        badge = _severity_badge(spec.default_severity, color)
        pad = " " * max(1, 12 - _visible_len(badge))
        lines.append(
            f"  {_style(f'{spec.rule_id:<7}', _ANSI_BOLD, color)} {badge}{pad} "
            f"{_style(f'{spec.category:<14}', _ANSI_DIM, color)} {spec.title}"
        )
    return "\n".join(lines)


_HIGH_RISK_RULES = frozenset({"MA001", "MA003", "MA004", "MA011", "MA101"})


def compute_check_verdict(
    findings: list[Finding],
    probe: ProbeResult | None,
    capabilities: CapabilitySummary | None,
    *,
    context_window: int = 128_000,
    dry_run: bool = False,
) -> tuple[str, list[str]]:
    """Compute pre-install X-Ray verdict (`PASS`, `CAUTION`, `HIGH RISK`) and reasons."""
    reasons: list[str] = []

    critical_rules = sorted({f.rule_id for f in findings if f.severity == Severity.CRITICAL})
    high_risk_hits = sorted(
        {
            f.rule_id
            for f in findings
            if f.severity in (Severity.CRITICAL, Severity.HIGH) and f.rule_id in _HIGH_RISK_RULES
        }
    )

    if critical_rules:
        reasons.append(f"critical finding(s): {', '.join(critical_rules)}")
    if high_risk_hits:
        extra = [r for r in high_risk_hits if r not in critical_rules]
        if extra:
            reasons.append(f"high-risk finding(s): {', '.join(extra)}")
    if probe is not None and not probe.ok:
        reasons.append("live probe failed")

    if reasons:
        return "HIGH RISK", reasons

    caution_reasons: list[str] = []
    other_high_med = sorted(
        {f.rule_id for f in findings if f.severity in (Severity.HIGH, Severity.MEDIUM)}
    )
    if other_high_med:
        caution_reasons.append(f"findings: {', '.join(other_high_med)}")

    if capabilities is not None:
        if capabilities.counts.get("shell_exec", 0) > 0:
            caution_reasons.append(f"{capabilities.counts['shell_exec']} shell/exec tool(s)")
        if capabilities.counts.get("destructive", 0) > 0:
            caution_reasons.append(f"{capabilities.counts['destructive']} destructive tool(s)")

    if probe is not None and probe.ok and context_window > 0:
        pct = context_window_percent(probe.total_schema_tokens, context_window)
        if pct >= 5.0:
            caution_reasons.append(f"high token footprint ({pct:.1f}% of {context_window // 1000}k)")

    if caution_reasons:
        return "CAUTION", caution_reasons

    if dry_run:
        return "PASS", ["static checks clean (dry-run; server not executed)"]
    return "PASS", ["no high-risk findings or exec/destructive tools detected"]


def _env_var_placeholder(server_name: str, key: str) -> str:
    raw = f"{server_name}_{key}".upper()
    cleaned = re.sub(r"[^A-Z0-9]+", "_", raw).strip("_")
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"MCP_{cleaned}"
    return f"${{{cleaned}}}"


def build_safe_config_snippet(server: ServerConfig) -> dict[str, Any]:
    """Build a secret-safe `mcpServers` JSON snippet for copy-pasting into client configs."""
    entry: dict[str, Any] = {}
    if server.transport == "stdio" and server.command:
        entry["command"] = server.command
        if server.args:
            entry["args"] = redact_args(server.args)
        if server.env:
            safe_env: dict[str, str] = {}
            for k, v in server.env.items():
                if _is_env_reference(v):
                    safe_env[k] = v
                elif is_sensitive_key_name(k) or redact_text(v) != v:
                    safe_env[k] = f"${{{k}}}"
                else:
                    safe_env[k] = redact_text(v)
            entry["env"] = safe_env
    elif server.url:
        entry["url"] = redact_url(server.url)
        if server.headers:
            safe_headers: dict[str, str] = {}
            for k, v in server.headers.items():
                if _is_env_reference(v):
                    safe_headers[k] = v
                elif is_sensitive_key_name(k) or redact_text(v) != v:
                    scheme_match = re.match(r"^(Bearer|Basic|Token|ApiKey)\s+", v, re.IGNORECASE)
                    placeholder = _env_var_placeholder(server.name, k)
                    if scheme_match:
                        safe_headers[k] = f"{scheme_match.group(1)} {placeholder}"
                    else:
                        safe_headers[k] = placeholder
                else:
                    safe_headers[k] = redact_text(v)
            entry["headers"] = safe_headers

    return {"mcpServers": {server.name: entry}}


_STRICT_PIN_VERSION_RE = re.compile(r"^[0-9]+(?:\.[0-9]+){1,3}(?:-[A-Za-z0-9.]{1,24})?$")


def _protocol_version(probe: ProbeResult, secrets: list[str]) -> str | None:
    version = probe.protocol_version
    if isinstance(version, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", version):
        return version if redact_known_secrets(version, secrets) == version else None
    return None


def _check_pin_hint(server: ServerConfig, probe: ProbeResult | None) -> str | None:
    if server.transport != "stdio" or not server.command or probe is None or not probe.ok:
        return None
    cmd = Path(server.command).name.lower()
    if cmd not in ("npx", "npx.cmd", "uvx", "uvx.exe"):
        return None
    version = str(probe.server_info.get("version", "") or "").strip()
    if not version or not _STRICT_PIN_VERSION_RE.match(version):
        return None
    op = "@" if cmd.startswith("npx") else "=="
    return f"Server reported version {version}; consider pinning your package argument with `{op}{version}`."


def format_check_table(
    server: ServerConfig,
    findings: list[Finding],
    probe: ProbeResult | None,
    *,
    capabilities: CapabilitySummary | None = None,
    color: bool = True,
    context_window: int = 128_000,
    token_counting_mode: str = "estimated",
    top_n: int = 8,
    dry_run: bool = False,
    unicode: bool | None = None,
    known_secrets: list[str] | None = None,
) -> str:
    """Render a pre-install MCP X-Ray report for terminal output."""
    secrets = list(known_secrets) if known_secrets is not None else collect_server_known_secrets(server)
    use_unicode = supports_unicode() if unicode is None else unicode
    dot = "·" if use_unicode else "-"
    sep = " · " if use_unicode else " | "
    branch_v = "│" if use_unicode else "|"
    branch_end = "╰─" if use_unicode else "`-"

    if capabilities is None and probe is not None and probe.ok:
        capabilities = summarize_capabilities(probe.tools)

    verdict, reasons = compute_check_verdict(
        findings, probe, capabilities, context_window=context_window, dry_run=dry_run
    )
    verdict_colors = {
        "PASS": _ANSI_BOLD + _ANSI_BRIGHT_GREEN,
        "CAUTION": _ANSI_BOLD + _ANSI_YELLOW,
        "HIGH RISK": _ANSI_BG_RED_WHITE,
    }

    safe_target = redact_known_secrets(server.target_summary, secrets)
    card_lines: list[str] = [
        f"{_style('Target', _ANSI_DIM, color)}   {_style(redact_known_secrets(server.name, secrets), _ANSI_BOLD, color)} ({server.transport}) {dot} {safe_target}",
        f"{_style('Verdict', _ANSI_DIM, color)}  {_style(f'[{verdict}]', verdict_colors[verdict], color)}  {'; '.join(reasons)}",
    ]

    if dry_run:
        card_lines.append(
            f"{_style('Mode', _ANSI_DIM, color)}     "
            + _style("Dry run (static checks only; server process was NOT executed)", _ANSI_YELLOW, color)
        )
    elif probe is not None:
        if probe.ok:
            pct = context_window_percent(probe.total_schema_tokens, context_window)
            is_exact = token_counting_mode != "estimated"
            prefix = "" if is_exact else "~"
            mode_tag = (
                token_counting_mode.split(":", 1)[1]
                if token_counting_mode.startswith("tiktoken:")
                else ("exact" if is_exact else "est")
            )
            safe_info = _safe_server_info(probe.server_info, secrets)
            srv_label = safe_info.get("name", "")
            srv_ver = safe_info.get("version", "")
            if srv_label:
                id_text = f"{srv_label} {srv_ver}".strip()
                card_lines.append(
                    f"{_style('Server', _ANSI_DIM, color)}   {id_text}{sep}protocol {_protocol_version(probe, secrets) or 'unknown'}{sep}{probe.latency_ms:.0f}ms"
                )
            card_lines.append(
                f"{_style('Budget', _ANSI_DIM, color)}   "
                f"{len(probe.tools)} tool(s){sep}{probe.resources_count} resource(s){sep}{probe.prompts_count} prompt(s){sep}"
                f"{_style(f'{prefix}{probe.total_schema_tokens:,} tokens', _ANSI_BOLD, color)} "
                f"({pct:.1f}% of {context_window // 1000}k, {mode_tag})"
            )
        else:
            card_lines.append(
                f"{_style('Error', _ANSI_DIM, color)}    "
                + _style(redact_known_secrets(probe.error or "unknown error", secrets), _ANSI_RED, color)
            )

    lines = _render_panel(
        f"mcp-audit v{__version__}",
        "Pre-Install MCP Server X-Ray",
        card_lines,
        color=color,
        use_unicode=use_unicode,
    )

    if capabilities is not None and capabilities.tools:
        lines.append("")
        source_note = (
            f"({capabilities.annotated_tools} annotated, {capabilities.inferred_tools} inferred)"
        )
        lines.append(
            _section_heading("Capability Profile", subtitle=source_note, color=color, use_unicode=use_unicode)
        )
        total_tools = len(capabilities.tools)
        for cap in CAPABILITY_ORDER:
            cnt = capabilities.counts.get(cap, 0)
            if cnt == 0:
                continue
            label = CAPABILITY_LABELS[cap]
            pct_share = (cnt / total_tools) * 100.0
            cap_color = (
                _ANSI_BRIGHT_RED
                if cap in ("shell_exec", "destructive")
                else (_ANSI_YELLOW if cap in ("file_write", "network") else _ANSI_BRIGHT_GREEN)
            )
            bar = _style_bar(pct_share, width=16, fill_color=cap_color, color=color, use_unicode=use_unicode)
            lines.append(
                f"  {_style(f'{label:<20}', cap_color, color)} {cnt:>3}  {bar}  "
                f"{_style(f'{pct_share:>4.0f}%', _ANSI_DIM, color)}"
            )

        ranked_tools = sorted(
            capabilities.tools,
            key=lambda t: (
                0 if t.risk == "high" else (1 if t.risk == "medium" else 2),
                -t.estimated_tokens,
                t.name,
            ),
        )
        shown = ranked_tools[: max(1, top_n)]
        lines.append("")
        lines.append(
            _section_heading(
                "Notable Tools",
                subtitle=f"(top {len(shown)} of {total_tools} by risk & tokens)",
                color=color,
                use_unicode=use_unicode,
            )
        )
        lines.append(
            _style(
                f"  {'TOOL':<32} {'RISK':<8} {'TOKENS':>8}  {'CAPABILITIES':<26} SOURCE",
                _ANSI_DIM,
                color,
            )
        )
        lines.append(_rule_line(86, color=color, use_unicode=use_unicode))
        is_exact_tool = token_counting_mode.startswith("tiktoken:")
        t_prefix = "" if is_exact_tool else "~"
        for tc in shown:
            tname_cell = _pad_display(redact_known_secrets(tc.name, secrets), 32)
            risk_col = (
                _ANSI_BRIGHT_RED
                if tc.risk == "high"
                else (_ANSI_YELLOW if tc.risk == "medium" else _ANSI_BRIGHT_GREEN)
            )
            tags_str = ", ".join(tc.tags)
            if len(tags_str) > 26:
                tags_str = tags_str[:23] + "..."
            src_label = f"{tc.source} (!)" if tc.annotation_conflicts else tc.source
            lines.append(
                f"  {tname_cell} {_style(f'{tc.risk.upper():<8}', risk_col, color)} "
                f"{f'{t_prefix}{tc.estimated_tokens:,}':>8}  {tags_str:<26} "
                f"{_style(src_label, _ANSI_YELLOW if tc.annotation_conflicts else _ANSI_DIM, color)}"
            )

    lines.append("")
    if not findings:
        ok_icon = "✓ " if use_unicode else ""
        lines.append(_style(f"{ok_icon}Security Findings: none.", _ANSI_BRIGHT_GREEN + _ANSI_BOLD, color))
    else:
        lines.append(
            _section_heading(
                f"Security Findings ({len(findings)})",
                color=color,
                use_unicode=use_unicode,
            )
        )
        for raw_f in sorted(findings, key=lambda item: (-item.severity.rank, item.rule_id)):
            f = _safe_finding(raw_f, secrets)
            badge = _severity_badge(f.severity, color)
            lines.append(f"  {badge} {_style(f.rule_id, _ANSI_BOLD, color)} {dot} {f.title}")
            lines.append(f"  {_style(branch_v, _ANSI_DIM, color)} {f.message}")
            lines.append(
                f"  {_style(branch_end, _ANSI_DIM, color)} {_style(f'Fix: {f.remediation}', _ANSI_DIM, color)}"
            )

    snippet_json = json.dumps(
        _scrub_nested(build_safe_config_snippet(server), secrets, keys=True), indent=2, ensure_ascii=False
    )
    lines.append("")
    lines.append(
        _section_heading(
            "Safe Config Snippet",
            subtitle="(secrets redacted)",
            color=color,
            use_unicode=use_unicode,
        )
    )
    for sl in snippet_json.splitlines():
        lines.append(f"  {_style(branch_v, _ANSI_DIM, color)} {sl}")
    pin_hint = _check_pin_hint(server, probe)
    if pin_hint:
        lines.append(f"  {_style(f'Tip: {redact_known_secrets(pin_hint, secrets)}', _ANSI_CYAN, color)}")

    return "\n".join(lines)


def format_check_markdown(
    server: ServerConfig,
    findings: list[Finding],
    probe: ProbeResult | None,
    *,
    capabilities: CapabilitySummary | None = None,
    context_window: int = 128_000,
    token_counting_mode: str = "estimated",
    top_n: int = 8,
    dry_run: bool = False,
    known_secrets: list[str] | None = None,
) -> str:
    """Render a pre-install MCP X-Ray report as Markdown."""
    secrets = list(known_secrets) if known_secrets is not None else collect_server_known_secrets(server)
    if capabilities is None and probe is not None and probe.ok:
        capabilities = summarize_capabilities(probe.tools)

    verdict, reasons = compute_check_verdict(
        findings, probe, capabilities, context_window=context_window, dry_run=dry_run
    )
    safe_target = redact_known_secrets(server.target_summary, secrets)
    lines = [
        f"# mcp-audit check — `{redact_known_secrets(server.name, secrets)}`",
        "",
        f"- **Target:** `{safe_target}` (`{server.transport}`)",
        f"- **Verdict:** **{verdict}** ({'; '.join(reasons)})",
    ]
    if dry_run:
        lines.append("- **Mode:** Dry run (static checks only; server not executed)")
    elif probe is not None and probe.ok:
        pct = context_window_percent(probe.total_schema_tokens, context_window)
        prefix = "" if token_counting_mode != "estimated" else "~"
        safe_info = _safe_server_info(probe.server_info, secrets)
        if safe_info.get("name"):
            id_text = f"{safe_info.get('name', '')} {safe_info.get('version', '')}".strip()
            lines.append(f"- **Server:** `{id_text}` (protocol `{_protocol_version(probe, secrets) or 'unknown'}`)")
        lines.append(
            f"- **Footprint:** {len(probe.tools)} tools, {prefix}{probe.total_schema_tokens:,} tokens "
            f"({pct:.1f}% of {context_window // 1000}k), {probe.latency_ms:.0f}ms"
        )
    elif probe is not None and probe.error:
        lines.append(f"- **Probe Error:** `{redact_known_secrets(probe.error, secrets)}`")

    if capabilities is not None and capabilities.tools:
        lines.extend(
            [
                "",
                f"## Capability Profile ({capabilities.annotated_tools} annotated, {capabilities.inferred_tools} inferred)",
                "",
                "| Capability | Tools |",
                "|---|---:|",
            ]
        )
        for cap in CAPABILITY_ORDER:
            cnt = capabilities.counts.get(cap, 0)
            if cnt:
                lines.append(f"| {CAPABILITY_LABELS[cap]} | {cnt} |")

        ranked = sorted(
            capabilities.tools,
            key=lambda t: (
                0 if t.risk == "high" else (1 if t.risk == "medium" else 2),
                -t.estimated_tokens,
                t.name,
            ),
        )[: max(1, top_n)]
        lines.extend(
            [
                "",
                "## Notable Tools",
                "",
                "| Tool | Risk | Tokens | Capabilities | Source |",
                "|---|---|---:|---|---|",
            ]
        )
        t_prefix = "" if token_counting_mode.startswith("tiktoken:") else "~"
        for tc in ranked:
            src_label = f"{tc.source} (conflict)" if tc.annotation_conflicts else tc.source
            lines.append(
                f"| `{redact_known_secrets(tc.name, secrets)}` | {tc.risk.upper()} | {t_prefix}{tc.estimated_tokens:,} | "
                f"{', '.join(tc.tags)} | {src_label} |"
            )

    lines.extend(["", "## Security Findings", ""])
    if not findings:
        lines.append("No security findings.")
    else:
        lines.extend(["| Severity | Rule | Message | Fix |", "|---|---|---|---|"])
        for raw_f in sorted(findings, key=lambda item: (-item.severity.rank, item.rule_id)):
            f = _safe_finding(raw_f, secrets)
            msg = f.message.replace("|", "\\|")
            fix = f.remediation.replace("|", "\\|")
            lines.append(f"| **{f.severity.value.upper()}** | `{f.rule_id}` | {msg} | {fix} |")

    snippet_json = json.dumps(
        _scrub_nested(build_safe_config_snippet(server), secrets, keys=True), indent=2, ensure_ascii=False
    )
    lines.extend(["", "## Safe Config Snippet", "", "```json", snippet_json, "```"])
    pin_hint = _check_pin_hint(server, probe)
    if pin_hint:
        lines.extend(["", f"> {redact_known_secrets(pin_hint, secrets)}"])
    return "\n".join(lines)


def format_check_json(
    server: ServerConfig,
    findings: list[Finding],
    probe: ProbeResult | None,
    *,
    capabilities: CapabilitySummary | None = None,
    context_window: int = 128_000,
    token_counting_mode: str = "estimated",
    dry_run: bool = False,
    known_secrets: list[str] | None = None,
) -> str:
    """Render a pre-install MCP X-Ray report as machine-readable JSON."""
    secrets = list(known_secrets) if known_secrets is not None else collect_server_known_secrets(server)
    if capabilities is None and probe is not None and probe.ok:
        capabilities = summarize_capabilities(probe.tools)

    verdict, reasons = compute_check_verdict(
        findings, probe, capabilities, context_window=context_window, dry_run=dry_run
    )
    safe_findings = [_safe_finding(f, secrets).to_dict() for f in findings]
    snippet = _scrub_nested(build_safe_config_snippet(server), secrets, keys=True)

    safe_probe_dict: dict[str, Any] | None = None
    if probe is not None:
        raw_p = probe.to_dict()
        raw_p["protocol_version"] = _protocol_version(probe, secrets)
        raw_p["server_info"] = _safe_server_info(probe.server_info, secrets)
        raw_p["error"] = redact_known_secrets(probe.error, secrets) if probe.error else None
        raw_p["context_window_percent"] = round(
            context_window_percent(probe.total_schema_tokens, context_window), 2
        )
        safe_probe_dict = raw_p

    payload: dict[str, Any] = {
        "tool": "mcp-audit",
        "command": "check",
        "version": __version__,
        "dry_run": dry_run,
        "target": {
            "name": server.name,
            "transport": server.transport,
            "summary": redact_known_secrets(server.target_summary, secrets),
        },
        "verdict": verdict,
        "verdict_reasons": reasons,
        "context_window": context_window,
        "token_counting_mode": token_counting_mode,
        "probe": safe_probe_dict,
        "capabilities": capabilities.to_dict() if capabilities is not None else None,
        "findings": safe_findings,
        "safe_config_snippet": snippet,
        "pin_hint": _check_pin_hint(server, probe),
    }
    return json.dumps(_scrub_nested(payload, secrets), indent=2, ensure_ascii=False)
