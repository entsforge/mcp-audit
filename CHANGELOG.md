# Changelog

All notable changes to `mcp-audit` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-15

### Added
- **Rule `MA011`**: Detect risky Docker and Podman MCP server flags (`--privileged`, `--network=host`, `--pid=host`, `--ipc=host`, `--cap-add=ALL/SYS_ADMIN`, `/var/run/docker.sock` mounts, and host root bind mounts). Closes #2.
- **Additional client discovery**: Support **Zed** (`context_servers` including nested `command.path` objects), **Continue.dev** (list-based `mcpServers` and `experimental.modelContextProtocolServers`), and **Cline / Roo Code**. Closes #3.
- **Live probe sorting (`--sort`)**: Sort live probe tables by `tokens`, `latency`, `tools`, or `name`. Closes #4.
- **Tool-schema baseline & rug-pull detection (`MA106`)**: Save deterministic SHA-256 fingerprints of live MCP tool descriptions and input schemas (`--save-baseline`) and diff future runs against them (`--baseline`) to detect silent tool mutations or unexpected tool additions.
- Korean README (`README.ko.md`) with language switcher.

## [0.1.0] - 2026-12-15

### Added
- Multi-client MCP configuration discovery supporting Claude Code, Claude Desktop, Cursor, VS Code (JSONC), OpenAI Codex CLI (`config.toml`), Windsurf, Gemini CLI, and Antigravity.
- Static security and hygiene audit rules (`MA001`–`MA010`) with automatic secret redaction.
- Live JSON-RPC 2.0 MCP prober (`probe` and `scan --probe`) supporting stdio (NDJSON and `Content-Length` framing) and Streamable HTTP/SSE transports.
- Runtime rules (`MA101`–`MA105`) for tool-poisoning prompt-injection detection, per-server and total schema token-budget estimation, excessive tool counts, and startup latency.
- Terminal table, JSON, GitHub-flavored Markdown, and SARIF 2.1.0 output formatters.
- Policy configuration via `.mcp-audit.toml` and CI exit-code controls (`--fail-on`).
