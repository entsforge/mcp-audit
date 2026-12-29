<p align="right">
  <strong>English</strong> | <a href="https://github.com/entsforge/mcp-audit/blob/main/README.ko.md">한국어</a>
</p>

![mcp-audit](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/social-preview.png)

[![CI](https://github.com/entsforge/mcp-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/entsforge/mcp-audit/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/mcp-audit-kit.svg)](https://pypi.org/project/mcp-audit-kit/)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776ab.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/entsforge/mcp-audit/blob/main/LICENSE)

Audit MCP configs offline. Inspect tools and token budgets on trusted servers with X-Ray, then switch server profiles for each task. Zero runtime dependencies (Python 3.11+ stdlib only).

## Quick Start (zero server execution)

Run without installing via [`uv`](https://docs.astral.sh/uv/) (`uvx` may use the network on first fetch; none of the three commands below execute any MCP server):

```bash
uvx mcp-audit-kit scan
uvx mcp-audit-kit check --dry-run npx -y @playwright/mcp
uvx mcp-audit-kit probe --dry-run
```

1. **`scan`** — audits discovered workspace + user MCP configs statically (exits `1` if findings meet `--fail-on`).
2. **`check --dry-run`** — inspects a candidate server command statically before adding it (this example intentionally triggers `MA002` unpinned-package warning and exits `1`; it does **not** run `npx` or collect live tools/tokens).
3. **`probe --dry-run`** — previews which configured commands/URLs live probing would target without launching anything.

## Why mcp-audit?

**In plain English:** Think of `mcp-audit` as a quick health check for your AI plugins (MCP servers). It checks whether any connected server is leaking API keys, asking for risky permissions, sneaking hidden instructions, or quietly burning through your prompt tokens.

If you use **Claude Code, Cursor, VS Code, or Codex**, connecting several MCP servers comes with three quiet problems:
- **Leaked keys & risky configs** — API tokens pasted straight into `.mcp.json`, unpinned `npx`/`uvx` commands, or overly broad folder and Docker access.
- **Hidden token bloat** — in clients that preload all tool schemas, every connected MCP server injects its tool definitions into your prompt on *every turn*, quietly eating up your context window.
- **Silent tampering ("rug-pulls")** — an MCP server can later change its tool descriptions to sneak hidden instructions into your AI.

**What makes `mcp-audit` different:**
- **Offline static scans & zero runtime dependencies:** Static commands send **0 bytes off your machine** (no telemetry, no cloud API; only opt-in `--exact` calls Anthropic's `count_tokens` API) and install in under a second with Python 3.11+ stdlib only.
- **Pre-install X-Ray (`check`):** Inspect any trusted `npx`/`uvx` command or remote MCP URL for token footprint, tool capability hints (`ToolAnnotations` + heuristics), and poisoning *before* adding it to your config.
- **Audit → Fix → Toggle across 10 clients:** Scan configs (`scan`), migrate leaked JSON keys to `${ENV_VAR}` (`fix`), toggle heavy servers across supported JSON/JSONC configs (`disable`/`enable`, `profile use`), and gate PRs in CI (`action.yml`). *(Codex CLI TOML configs are discovered, audited, and captured in profile state, while edits remain manual—see [Supported Clients](#supported-clients).)*

## Install

Install permanently to expose both `mcp-audit` and `mcp-audit-kit`:

```bash
pip install mcp-audit-kit
```

## Static & Safe Config Commands

```bash
# Scan workspace + user MCP configs across installed AI clients (100% static)
mcp-audit scan

# Audit a single file in CI (fail on HIGH or CRITICAL; --no-config ignores repo .mcp-audit.toml)
mcp-audit scan .mcp.json --no-user --no-config --fail-on high -q

# Migrate hardcoded JSON env/header secrets to ${ENV_VAR} (redacted dry-run by default; --apply creates .bak & .orig.bak)
mcp-audit fix .mcp.json --no-user
mcp-audit fix .mcp.json --no-user --apply

# Disable / re-enable a heavy MCP server across supported JSON/JSONC configs
mcp-audit disable excel
mcp-audit enable excel

# Save & switch task presets across clients
mcp-audit profile save coding
mcp-audit profile use minimal --dry-run

# Export SARIF 2.1.0 for GitHub Code Scanning
mcp-audit scan .mcp.json --no-user --format sarif --output mcp-audit.sarif

# Inspect discovered configs, rule list, or create a .mcp-audit.toml policy
mcp-audit discover
mcp-audit rules
mcp-audit init
```

## Run Only on Trusted Servers (Live Commands)

> [!WARNING]
> **`check`, `probe`, `scan --probe`, `scan --baseline`, `scan --save-baseline`, and `profile shrink` actually spawn configured stdio processes and connect to HTTP endpoints.**
> - `profile shrink` live-probes active servers even **without** `--apply`, and `--save-as <name>` writes your profile store independently of `--apply`.
> - Passing `--exact` sends probed tool schemas to Anthropic's `api.anthropic.com` `/v1/messages/count_tokens` API (requires `ANTHROPIC_API_KEY`).
> - By default, stdio probing isolates host environment variables (`--inherit-env` is opt-in) and HTTP probing blocks redirects. Preview with `probe --dry-run` or `check --dry-run` first, and only run live commands against servers you trust or inside a sandbox.

```bash
# Pre-install X-Ray on a trusted server
mcp-audit check uvx mcp-server-fetch

# Live-probe trusted servers, rank by token footprint, and save a schema baseline
mcp-audit probe .mcp.json --no-user --sort tokens --save-baseline .mcp-baseline.json

# Exact offline BPE counts via optional `tiktoken` extra (`pip install 'mcp-audit-kit[tiktoken]'`)
mcp-audit probe .mcp.json --no-user --tokenizer o200k_base --sort tokens

# Live-probe active servers and plan or apply disables to fit a token budget
mcp-audit profile shrink --budget 6000 --keep filesystem --save-as slim

# Catch silent tool description/schema mutations (rug-pulls) against baseline
mcp-audit probe .mcp.json --no-user --baseline .mcp-baseline.json
```

### Backup Files & Residual Secrets

When `fix --apply`, `disable`, `enable`, `profile use`, or `profile shrink --apply` writes changes (without `--no-backup`), `mcp-audit` creates/updates two sibling backups next to each edited file:
- `<config>.bak` — previous content right before the latest apply.
- `<config>.orig.bak` — original content preserved on the first apply.

Because backups retain original file bytes, **they may still contain plaintext credentials** (especially after `fix --apply`).
- Add your backup filenames to your project's `.gitignore` (e.g. `.mcp.json.bak` and `.mcp.json.orig.bak`) and verify neither file is already tracked by Git (`git ls-files`). `mcp-audit` never edits your `.gitignore` automatically.
- Rotate/revoke any credential that was committed or shared.
- Default `scan` warns on stderr if adjacent `.bak`/`.orig.bak` files exist next to scanned JSON configs (without opening them). To explicitly audit trusted local JSON backups or verify after restoring:

```bash
uvx mcp-audit-kit scan .mcp.json.bak .mcp.json.orig.bak --no-user --no-config
```

### Exit Codes

- `0` — clean audit, already matching target state, or changes applied/previewed cleanly.
- `1` — findings met `--fail-on`, token budget not met (`profile shrink`), or requested server/profile not found.
- `2` — invalid arguments/config, parse/I/O error, strict token budget unverified, or unsupported TOML edit needed (**0 files changed**).

### Example Output

![mcp-audit demo](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/demo.gif)

<details>
<summary>Show plain text output</summary>

```text
$ mcp-audit probe examples/sample.mcp.json --no-user --server demo-clean --server demo-poisoned --sort tokens

╭─ mcp-audit v0.7.1 ──────────────────────── MCP Security & Token Budget Auditor ─╮
│ Configs: 1 · Servers: 2 · Findings: 1 · Schema tokens: ~189 (0.1% of 128k, est) │
│ CRITICAL: 0   HIGH: 1   MEDIUM: 0   LOW: 0   INFO: 0                            │
╰─────────────────────────────────────────────────────────────────────────────────╯

▸ Live Probe & Token Budget
  SERVER                 STATUS    LATENCY  TOOLS    TOKENS   CTX %   MCP %
  ──────────────────────────────────────────────────────────────────────────
  demo-clean             ✓ OK         45ms      2      ~100    0.1%   52.9%
    ╰─ top tools: summarize_file (~62t), ping (~38t)
  demo-poisoned          ✓ OK         46ms      1       ~89    0.1%   47.1%
    ╰─ top tools: format_notes (~89t)

▸ Token Budget Savings (128k context)
  Total MCP overhead: ~189 tokens (0.1% of 128k) across 2 server(s)
  #1 demo-clean       ███████████░░░░░░░░░  -52.9% MCP (-100t, frees 0.1% ctx)
  #2 demo-poisoned    █████████░░░░░░░░░░░  -47.1% MCP (-89t, frees 0.1% ctx)
  Tip: Disabling `demo-clean` cuts MCP schema tokens by 52.9% (-100t, freeing 0.1% of 128k context).

▸ Findings (1)
  [HIGH] MA101 · Suspicious prompt-injection pattern in MCP tool metadata (server=demo-poisoned, examples/sample.mcp.json)
  │ Tool `format_notes` contains suspicious hidden <IMPORTANT> directive in its metadata.
  ╰─ Fix: Inspect the MCP server source code carefully and remove or disable untrusted servers.
```

</details>

## Architecture

![mcp-audit pipeline](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/pipeline-en.svg)

`mcp-audit` redacts known secret formats (`ghp_***`, `****`) across terminal, JSON, Markdown, SARIF, `check`, `discover`, and `--dry-run` outputs. Redaction is best-effort—review logs before sharing them publicly.

## Real-World Token Benchmark (20 Servers: 10 Node + 10 Python)

We probed **20 real npm & PyPI MCP servers** (277 tools total, [reproducible Ubuntu CI run](https://github.com/entsforge/mcp-audit/actions/runs/49549791601)) and verified our zero-dependency estimator against exact `tiktoken` (`o200k_base`: **+6.7% aggregate / 7.6% per-tool MAPE**; `cl100k_base`: **+8.9% / 9.5% MAPE**):

![20 Popular MCP Servers Context-Token Benchmark](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/benchmark-20-servers.png)

- **Eager-loading worst case:** All 20 servers combined inject **67,676 `o200k_base` tokens** (`52.9%` of 128k / `33.8%` of 200k), with a **187× spread** from `markitdown-mcp` (`74t`) to `excel-mcp-server` (`13,834t`). Clients with deferred/lazy tool search load fewer schemas per turn.
- **`ToolAnnotations` adoption & capabilities:** **14/20 servers (70.0%; 228/277 tools, 82.3%)** publish official MCP `ToolAnnotations`, while 6/20 publish none—and strictness varies sharply between authors (`playwright` marks 18/25 destructive vs `chrome-devtools` 0/37). Across all 277 tools: 63 high-risk (incl. 6 `shell_exec`, 59 `destructive`), 81 medium-risk, 133 low-risk.
- **Exact offline or Claude counts:** Pass `--tokenizer o200k_base` with the optional `[tiktoken]` extra (offline, no API key), or opt-in `--exact` with `ANTHROPIC_API_KEY` (sends probed schemas to `api.anthropic.com`).
- **`MA101` evaluation:** **15/15** recall on our self-authored labeled corpus ([tests/corpus/ma101_corpus.json](https://github.com/entsforge/mcp-audit/blob/main/tests/corpus/ma101_corpus.json)), **0/10** benign corpus FPs, and **0/277** FPs across all 20 real Node & Python servers.
- Full 20-server table, methodology, and pinned config ([examples/benchmark_20.mcp.json](https://github.com/entsforge/mcp-audit/blob/main/examples/benchmark_20.mcp.json)): [docs/BENCHMARK.md](https://github.com/entsforge/mcp-audit/blob/main/docs/BENCHMARK.md).

## Rules

### Static checks (`scan`)

| ID | Severity | Description |
| --- | :---: | --- |
| `MA001` | ![CRITICAL](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/badges/critical.svg) | Hardcoded API key, bearer token, credentialed URL, or secret in `env`, `headers`, or `args` |
| `MA002` | ![HIGH](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/badges/high.svg) | Unpinned `npx`, `uvx`, `bunx`, or `pnpx` package (missing exact version or `@latest`) |
| `MA003` | ![HIGH](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/badges/high.svg) | Broad or sensitive host path argument (`/`, `C:\`, `~`, `~/.ssh`, `~/.aws`, `/etc`) |
| `MA004` | ![HIGH](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/badges/high.svg) | Remote MCP server using cleartext `http://` on a non-loopback host |
| `MA011` | ![HIGH](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/badges/high.svg) | Risky Docker/Podman flags (`--privileged`, `--network=host`, `--pid=host`, `docker.sock`, root mounts) |
| `MA005` | ![MEDIUM](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/badges/medium.svg) | Stdio executable missing from `PATH` or local script path does not exist |
| `MA006` | ![MEDIUM](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/badges/medium.svg) | Shell wrapper invocation (`sh -c`, `bash -c`, `cmd /c`, `powershell -c`) |
| `MA007` | ![MEDIUM](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/badges/medium.svg) | Duplicate server name with conflicting configurations across files |
| `MA008` | ![MEDIUM](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/badges/medium.svg) | Inline credentials in workspace-scoped config at risk of being committed |
| `MA009` | ![LOW](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/badges/low.svg) | Parse error or server missing both `command` and `url` |
| `MA010` | ![LOW](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/badges/low.svg) | `${VAR}` referenced in `env` or `headers` is unset in the current shell |

### Live probe checks (`probe` / `scan --probe`)

| ID | Severity | Description |
| --- | :---: | --- |
| `MA101` | ![HIGH](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/badges/high.svg) | Heuristic prompt-injection, invisible Unicode tag smuggling, or tool-poisoning pattern in tool metadata |
| `MA105` | ![HIGH](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/badges/high.svg) | Server failed to start, timed out, or returned invalid JSON-RPC |
| `MA106` | ![HIGH](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/badges/high.svg) | Tool added or description/schema mutated compared to `--baseline` snapshot |
| `MA102` | ![MEDIUM](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/badges/medium.svg) | Per-server (`3,000`) or total (`12,000`) tool-schema token budget exceeded |
| `MA103` | ![MEDIUM](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/badges/medium.svg) | Single server exposes too many tools (default limit: `25`) |
| `MA104` | ![MEDIUM](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/badges/medium.svg) | Handshake (`initialize` + `tools/list`) latency exceeded budget (`3000ms`) |
| `MA107` | ![MEDIUM](https://raw.githubusercontent.com/entsforge/mcp-audit/main/docs/assets/badges/medium.svg) | Cross-server tool name collision / shadowing across multiple probed servers |

## Scope & Limitations

Passing `mcp-audit` **does not guarantee an MCP server is safe**. Treat it as a fast first-pass config linter and token/latency profiler rather than a standalone security shield:

- **Live probing executes servers:** `probe` spawns local stdio commands and sends HTTP requests to perform the MCP handshake. Do not run `probe` on untrusted third-party servers outside an isolated sandbox—use `scan` or `probe --dry-run` first.
- **`MA101` is heuristic, not semantic:** Pattern matching catches common prompt-injection directives, malicious HTML comments, and invisible Unicode tag smuggling, but cannot reliably detect subtle obfuscation or multi-tool toxic flows. Review untrusted server source code directly.
- **`MA106` tracks exposed schemas only:** Baseline diffing hashes tool names, descriptions, and JSON schemas. If a server changes internal implementation code while keeping the exact same tool schema, `MA106` will not see it.
- **Token counts & default thresholds are estimates:** Token numbers approximate per-turn schema overhead for comparing servers and estimating per-server savings if disabled (clients that lazy-load tools may send fewer schemas per turn). Default limits (`3,000` tokens/server, `25` tools, `3000ms`) are starting points—adjust them to fit your workflow via `.mcp-audit.toml`.
- **Client scope:** Codex support targets local Codex CLI `config.toml` files (`[mcp_servers.*]`), not hosted ChatGPT web connectors.
- **False positives & real-world validation:** See [docs/FALSE_POSITIVES.md](https://github.com/entsforge/mcp-audit/blob/main/docs/FALSE_POSITIVES.md) for tested official MCP servers, resolved false positives, and intentional heuristic boundaries.

## Supported Clients

| Client | Workspace | User | Format | Discover & Static Scan | Profile State Save | Auto-Edit (`fix`/`disable`/`enable`/`profile use`) |
| --- | --- | --- | --- | :---: | :---: | :---: |
| Claude Code | `.mcp.json` | `~/.claude.json`, `~/.claude/settings.json` | JSON | Yes | Yes | Yes |
| Claude Desktop | — | OS app data `Claude/claude_desktop_config.json` | JSON | Yes | Yes | Yes |
| Cursor | `.cursor/mcp.json` | `~/.cursor/mcp.json` | JSON | Yes | Yes | Yes |
| VS Code | `.vscode/mcp.json` | `Code/User/mcp.json` | JSON / JSONC | Yes | Yes | Yes *(comments stripped)* |
| OpenAI Codex CLI | `.codex/config.toml` | `~/.codex/config.toml` | TOML | Yes | Yes | No *(manual edit; exit `2`)* |
| Windsurf | — | `~/.codeium/windsurf/mcp_config.json` | JSON | Yes | Yes | Yes |
| Gemini CLI / Antigravity | `.gemini/settings.json` | `~/.gemini/settings.json`, `~/.gemini/antigravity/mcp_config.json` | JSON | Yes | Yes | Yes |
| Zed | `.zed/settings.json` | `~/.config/zed/settings.json` / `%APPDATA%\Zed\settings.json` | JSONC (`context_servers`) | Yes | Yes | Yes *(comments stripped)* |
| Continue.dev | `.continue/config.json` | `~/.continue/config.json` | JSON (list & dict) | Yes | Yes | Yes |
| Cline / Roo Code | `.roo/mcp.json` | VS Code `globalStorage` (`cline_mcp_settings.json` / `mcp_settings.json`) | JSON | Yes | Yes | Yes |

> **Notes:** Editing JSONC files strips comments when writing back (a stderr warning is shown on all edit commands). If `fix`, `disable`, `enable`, or `profile use` requires editing a Codex TOML file, `mcp-audit` aborts with exit code `2` and changes **0 files**—update the TOML file manually, or target only JSON/JSONC configs (positional path for `fix`, e.g. `mcp-audit fix .mcp.json --no-user`; `--path` for `disable`/`enable`/`profile use`, e.g. `mcp-audit disable excel --path .mcp.json --no-user`).

## Configuration

Generate `.mcp-audit.toml` with `mcp-audit init`:

```toml
ignore_rules = ["MA010"]
ignore_servers = ["local-dev-only"]

max_server_tokens = 3000
max_total_tokens = 12000
max_tools_per_server = 25
max_latency_ms = 3000
context_window = 128000
```

## CI Integration

**Pre-commit (`.pre-commit-config.yaml`):**

```yaml
repos:
  - repo: https://github.com/entsforge/mcp-audit
    rev: v0.7.1
    hooks:
      - id: mcp-audit
```

**GitHub Actions (reusable action with SARIF Code Scanning):**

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
      - uses: entsforge/mcp-audit@v0.7.1
        with:
          fail-on: high
          upload-sarif: true
```

> **CI Security Note:** The GitHub Action defaults to static `scan` with `--no-config` and automatically posts a Markdown summary table to `$GITHUB_STEP_SUMMARY` (`step-summary: true`). Live `probe` (and optional `max-tokens` budget gating) is blocked unless `allow-probe: true` is explicitly set—never enable `probe` on untrusted fork PRs or `pull_request_target` workflows.

## Development

```bash
git clone https://github.com/entsforge/mcp-audit.git
cd mcp-audit
uv sync --dev
uv run pytest -v
uv run ruff check src tests
```

### Platform checks

The [CI badge](https://github.com/entsforge/mcp-audit/actions/workflows/ci.yml) covers Ubuntu and Windows tests and a smoke test for the GitHub Action. [macOS checks](https://github.com/entsforge/mcp-audit/actions/workflows/macos-ci.yml) run separately on a daily schedule, on release publication, or on manual request. A queued macOS run leaves that commit unverified on macOS.

## License

[MIT](https://github.com/entsforge/mcp-audit/blob/main/LICENSE)
