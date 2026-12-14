<p align="right">
  <strong>English</strong> | <a href="README.ko.md">한국어</a>
</p>

# mcp-audit

**Zero-dependency security auditor, config linter, and context-token budget profiler for Model Context Protocol (MCP) servers.**

`mcp-audit` scans MCP configurations across Claude Desktop, Claude Code, Cursor, OpenAI Codex CLI, VS Code, Windsurf, Gemini CLI, and Antigravity to catch leaked credentials, unpinned supply-chain runners (`npx`/`uvx`), overly broad filesystem roots, tool-poisoning prompt injections, and hidden context-window bloat.

---

## Why `mcp-audit`?

- **Zero runtime dependencies** — pure Python 3.11+ standard library; installs in under a second with `uvx` or `pip`.
- **Multi-client config discovery** — parses standard `mcpServers` JSON, VS Code JSONC (`servers` + comments), and OpenAI Codex `config.toml`.
- **Secret & supply-chain checks** — detects hardcoded API keys (with automatic redaction so CI logs never leak secrets), unpinned `npx`/`uvx` commands, cleartext remote HTTP endpoints, broad host paths (`/`, `~/.ssh`), and conflicting server definitions.
- **Live MCP JSON-RPC 2.0 prober** — optionally runs `initialize` + `tools/list` over stdio or Streamable HTTP to measure handshake latency, estimate **per-server and total tool-schema token budget**, and scan tool descriptions for prompt-injection / tool-poisoning patterns.
- **CI-ready outputs** — terminal table, JSON, GitHub-flavored Markdown, and **SARIF 2.1.0** for GitHub Code Scanning.

---

## Quick Start

Run without installing (using [`uv`](https://docs.astral.sh/uv/)):

```bash
uvx mcp-audit scan
```

Or install with `pip` / `uv`:

```bash
pip install mcp-audit
```

### Common Commands

```bash
# 1. Auto-discover and statically audit workspace + user MCP configs
mcp-audit scan

# 2. Audit a specific config file (great for CI / pre-commit)
mcp-audit scan .mcp.json --no-user --fail-on high

# 3. Live-probe servers, sorted by token usage, and save a rug-pull baseline snapshot
mcp-audit probe examples/sample.mcp.json --no-user --sort tokens --save-baseline .mcp-audit-baseline.json

# 4. Detect silent tool mutations / rug-pulls against a saved baseline
mcp-audit probe examples/sample.mcp.json --no-user --baseline .mcp-audit-baseline.json

# 5. Export SARIF 2.1.0 for GitHub Code Scanning
mcp-audit scan .mcp.json --no-user --format sarif --output mcp-audit.sarif

# 6. List all discovered MCP configs or built-in rules
mcp-audit discover
mcp-audit rules
```

---

## Example Output

```text
mcp-audit v0.1.0 — MCP Security & Token Budget Auditor

  Configs: 1  |  Servers: 4  |  Findings: 6  |  Schema tokens: ~119 (0.1% of 128k)
  CRITICAL: 1   HIGH: 4   MEDIUM: 0   LOW: 1   INFO: 0

Live Probe & Token Budget
  SERVER                 STATUS    LATENCY  TOOLS    TOKENS   CTX %
  ------------------------------------------------------------------
  demo-clean             OK           48ms      2       ~56    0.0%
    top tools: summarize_file (~35t), ping (~21t)
  demo-poisoned          OK           45ms      1       ~63    0.0%
    top tools: format_notes (~63t)

Findings
  [CRITICAL] MA001 (server=filesystem-risky, examples/sample.mcp.json)
    OpenAI API key found in env `OPENAI_API_KEY` (sk-p...0000).
    Fix: Replace literal secrets with environment variable references (e.g. ${API_KEY}) ...
  [HIGH] MA002 (server=filesystem-risky, examples/sample.mcp.json)
    Dynamic runner `npx` executes unpinned package `@modelcontextprotocol/server-filesystem`.
  [HIGH] MA003 (server=filesystem-risky, examples/sample.mcp.json)
    Server argument grants broad or sensitive host path access: `/`.
  [HIGH] MA101 (server=demo-poisoned, examples/sample.mcp.json)
    Tool `format_notes` contains suspicious hidden <IMPORTANT> directive in its metadata.
```

---

## Supported MCP Clients & Formats

| Client | Workspace Config | User Config | Format |
| --- | --- | --- | --- |
| Claude Code | `.mcp.json` | `~/.claude.json`, `~/.claude/settings.json` | JSON |
| Claude Desktop | — | `claude_desktop_config.json` (OS app data dir) | JSON |
| Cursor | `.cursor/mcp.json` | `~/.cursor/mcp.json` | JSON |
| VS Code | `.vscode/mcp.json` | `Code/User/mcp.json` | JSON / JSONC |
| OpenAI Codex CLI | `.codex/config.toml` | `~/.codex/config.toml` | TOML |
| Windsurf | — | `~/.codeium/windsurf/mcp_config.json` | JSON |
| Gemini CLI / Antigravity | `.gemini/settings.json` | `~/.gemini/settings.json`, `~/.gemini/antigravity/mcp_config.json` | JSON |
| Zed | `.zed/settings.json` | `~/.config/zed/settings.json` (`%APPDATA%\Zed\settings.json`) | JSON / JSONC (`context_servers`) |
| Continue.dev | `.continue/config.json` | `~/.continue/config.json` | JSON (list & dict) |
| Cline / Roo Code | `.roo/mcp.json` | VS Code `globalStorage` (`cline_mcp_settings.json` / `mcp_settings.json`) | JSON |

---

## Built-in Rules

### Static Rules (`scan`)

| Rule | Severity | Description |
| --- | --- | --- |
| `MA001` | CRITICAL | Hardcoded API key, bearer token, credentialed URL, or secret in `env`, `headers`, or `args` (redacted in output) |
| `MA002` | HIGH | Unpinned dynamic package runner (`npx`, `uvx`, `bunx`, `pnpx`) without an exact version |
| `MA003` | HIGH | Overly broad or sensitive host path (`/`, `C:\`, `~`, `~/.ssh`, `~/.aws`, `/etc`) |
| `MA004` | HIGH | Remote MCP server using cleartext `http://` on a non-loopback host |
| `MA005` | MEDIUM | Stdio command not found on `PATH` or missing local script file |
| `MA006` | MEDIUM | Shell wrapper invocation (`sh -c`, `bash -c`, `cmd /c`, `powershell -c`) |
| `MA007` | MEDIUM | Duplicate MCP server name with conflicting configurations across files |
| `MA008` | MEDIUM | Workspace-scoped config containing inline credentials at risk of being committed |
| `MA009` | LOW | Malformed config file or server missing both `command` and `url` |
| `MA010` | LOW | `${VAR}` reference in `env` or `headers` is unset in the current environment |
| `MA011` | HIGH | Risky Docker/Podman container flags (`--privileged`, `--network=host`, `--pid=host`, `docker.sock`, host root mounts) |

### Live Probe Rules (`probe` or `scan --probe`)

| Rule | Severity | Description |
| --- | --- | --- |
| `MA101` | HIGH | Suspicious prompt-injection / tool-poisoning pattern in tool descriptions or schemas |
| `MA102` | MEDIUM / HIGH | Per-server or total MCP tool-schema token footprint exceeds budget |
| `MA103` | MEDIUM | Single server exposes excessive tool count (default limit: 25) |
| `MA104` | MEDIUM | MCP `initialize` + `tools/list` handshake exceeds latency budget (default: 3000ms) |
| `MA105` | HIGH | Live server probe failed, timed out, or returned invalid JSON-RPC |
| `MA106` | HIGH / MEDIUM / LOW | Tool schema drift / potential rug-pull detected compared to `--baseline` snapshot |

---

## Policy Configuration (`.mcp-audit.toml`)

Generate a starter policy file with:

```bash
mcp-audit init
```

Or create `.mcp-audit.toml` in your repository root manually:

```toml
ignore_rules = ["MA010"]
ignore_servers = ["local-dev-only"]

max_server_tokens = 3000
max_total_tokens = 12000
max_tools_per_server = 25
max_latency_ms = 3000
context_window = 128000
```

---

## Pre-commit Hook

Add `mcp-audit` to `.pre-commit-config.yaml` to block leaked secrets or unsafe MCP configs before they are committed:

```yaml
repos:
  - repo: https://github.com/entsforge/mcp-audit
    rev: v0.1.0
    hooks:
      - id: mcp-audit
```

---

## GitHub Actions (SARIF Code Scanning)

```yaml
name: MCP Audit
on: [push, pull_request]

jobs:
  mcp-audit:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v5
      - name: Audit MCP configs
        run: uvx mcp-audit scan . --no-user --format sarif --output mcp-audit.sarif --fail-on high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: mcp-audit.sarif
```

---

## Development

```bash
git clone https://github.com/entsforge/mcp-audit.git
cd mcp-audit
uv sync --dev
uv run pytest
uv run ruff check src tests
```

## License

MIT — see [LICENSE](LICENSE).
