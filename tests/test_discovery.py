"""Tests for MCP config discovery and parsing."""

from __future__ import annotations

import json
from pathlib import Path

from mcp_audit.discovery import discover_configs, parse_config_file, strip_jsonc


def test_strip_jsonc_handles_comments_and_trailing_commas() -> None:
    raw = """
    {
      // single-line comment with "https://example.com"
      "url": "https://example.com/path", /* inline block */
      "args": ["a", "b",],
    }
    """
    cleaned = strip_jsonc(raw)
    assert "single-line comment" not in cleaned
    assert "inline block" not in cleaned
    parsed = json.loads(cleaned)
    assert parsed["url"] == "https://example.com/path"
    assert parsed["args"] == ["a", "b"]


def test_parse_vscode_jsonc_servers(tmp_path: Path) -> None:
    cfg_path = tmp_path / ".vscode" / "mcp.json"
    cfg_path.parent.mkdir(parents=True)
    cfg_path.write_text(
        """{
          // VS Code MCP config
          "servers": {
            "docs": {
              "type": "http",
              "url": "https://docs.example.com/mcp",
            }
          }
        }""",
        encoding="utf-8",
    )
    cfg = parse_config_file(cfg_path, scope="workspace")
    assert cfg.parse_error is None
    assert cfg.client == "vscode"
    assert len(cfg.servers) == 1
    assert cfg.servers[0].name == "docs"
    assert cfg.servers[0].transport == "http"
    assert cfg.servers[0].url == "https://docs.example.com/mcp"


def test_parse_codex_toml(tmp_path: Path) -> None:
    cfg_path = tmp_path / ".codex" / "config.toml"
    cfg_path.parent.mkdir(parents=True)
    cfg_path.write_text(
        """
[mcp_servers.github]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github@0.6.2"]

[mcp_servers.github.env]
GITHUB_TOKEN = "${GITHUB_TOKEN}"
""",
        encoding="utf-8",
    )
    cfg = parse_config_file(cfg_path, scope="workspace")
    assert cfg.parse_error is None
    assert cfg.client == "codex"
    assert len(cfg.servers) == 1
    srv = cfg.servers[0]
    assert srv.name == "github"
    assert srv.transport == "stdio"
    assert srv.command == "npx"
    assert srv.env["GITHUB_TOKEN"] == "${GITHUB_TOKEN}"


def test_discover_workspace_directory(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text(
        '{"mcpServers": {"a": {"command": "python", "args": ["-V"]}}}',
        encoding="utf-8",
    )
    configs = discover_configs(paths=[tmp_path], include_user=False)
    assert len(configs) == 1
    assert configs[0].servers[0].name == "a"


def test_parse_error_is_captured(tmp_path: Path) -> None:
    bad = tmp_path / "broken.json"
    bad.write_text("{not valid json", encoding="utf-8")
    cfg = parse_config_file(bad)
    assert cfg.parse_error is not None
    assert cfg.servers == []


def test_parse_zed_context_servers_nested_command(tmp_path: Path) -> None:
    cfg_path = tmp_path / ".zed" / "settings.json"
    cfg_path.parent.mkdir(parents=True)
    cfg_path.write_text(
        """{
          "context_servers": {
            "postgres": {
              "command": {
                "path": "npx",
                "args": ["-y", "@modelcontextprotocol/server-postgres@0.6.2"],
                "env": {"DATABASE_URL": "${DATABASE_URL}"}
              }
            }
          }
        }""",
        encoding="utf-8",
    )
    cfg = parse_config_file(cfg_path, scope="workspace")
    assert cfg.parse_error is None
    assert cfg.client == "zed"
    assert len(cfg.servers) == 1
    srv = cfg.servers[0]
    assert srv.name == "postgres"
    assert srv.command == "npx"
    assert srv.args == ["-y", "@modelcontextprotocol/server-postgres@0.6.2"]
    assert srv.env["DATABASE_URL"] == "${DATABASE_URL}"


def test_parse_continue_list_and_roo_configs(tmp_path: Path) -> None:
    cont_path = tmp_path / ".continue" / "config.json"
    cont_path.parent.mkdir(parents=True)
    cont_path.write_text(
        """{
          "mcpServers": [
            {"name": "sqlite", "command": "uvx", "args": ["mcp-server-sqlite==0.1.0"]}
          ],
          "experimental": {
            "modelContextProtocolServers": [
              {"name": "docs", "url": "https://docs.example.com/mcp"}
            ]
          }
        }""",
        encoding="utf-8",
    )
    roo_path = tmp_path / ".roo" / "mcp.json"
    roo_path.parent.mkdir(parents=True)
    roo_path.write_text(
        '{"mcpServers": {"fetch": {"command": "uvx", "args": ["mcp-server-fetch==0.4.1"]}}}',
        encoding="utf-8",
    )

    configs = discover_configs(paths=[tmp_path], include_user=False)
    clients = {c.client for c in configs}
    assert {"continue", "roo-code"} <= clients
    cont_cfg = next(c for c in configs if c.client == "continue")
    assert {s.name for s in cont_cfg.servers} == {"sqlite", "docs"}
