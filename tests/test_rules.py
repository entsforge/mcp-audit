"""Tests for static audit rules (MA001-MA010) and policy loading."""

from __future__ import annotations

from pathlib import Path

from mcp_audit.discovery import parse_config_file
from mcp_audit.models import ConfigFile, ServerConfig, Severity
from mcp_audit.rules import AuditPolicy, redact_secret, run_static_audit


def _srv(**kwargs) -> ServerConfig:
    defaults = {
        "name": "test-srv",
        "source_file": Path("/tmp/.mcp.json"),
        "client": "claude-code",
        "scope": "workspace",
        "transport": "stdio",
        "command": "python",
        "args": [],
        "env": {},
        "headers": {},
    }
    defaults.update(kwargs)
    return ServerConfig(**defaults)


def test_ma001_detects_and_redacts_hardcoded_secret() -> None:
    secret = "sk-proj-1234567890abcdefghijklmnop"
    cfg = ConfigFile(
        path=Path("/tmp/.mcp.json"),
        client="claude-code",
        scope="workspace",
        servers=[_srv(env={"OPENAI_API_KEY": secret})],
    )
    findings = run_static_audit([cfg])
    ma001 = [f for f in findings if f.rule_id == "MA001"]
    assert len(ma001) == 1
    assert ma001[0].severity == Severity.CRITICAL
    # Never leak the full secret into findings
    assert secret not in ma001[0].message
    assert redact_secret(secret) in ma001[0].message


def test_ma001_allows_env_var_reference() -> None:
    cfg = ConfigFile(
        path=Path("/tmp/.mcp.json"),
        client="claude-code",
        scope="workspace",
        servers=[_srv(env={"OPENAI_API_KEY": "${OPENAI_API_KEY}"})],
    )
    findings = run_static_audit([cfg])
    assert not any(f.rule_id == "MA001" for f in findings)


def test_ma002_unpinned_vs_pinned_packages() -> None:
    unpinned = _srv(name="u", command="npx", args=["-y", "@modelcontextprotocol/server-git"])
    latest = _srv(name="l", command="npx", args=["-y", "my-mcp@latest"])
    pinned = _srv(name="p", command="npx", args=["-y", "@modelcontextprotocol/server-git@0.6.2"])
    uvx_pinned = _srv(name="uv", command="uvx", args=["mcp-server-fetch==0.4.1"])
    uvx_unpinned = _srv(name="uvu", command="uvx", args=["mcp-server-fetch"])

    cfg = ConfigFile(
        path=Path("/tmp/c.json"),
        client="generic",
        scope="explicit",
        servers=[unpinned, latest, pinned, uvx_pinned, uvx_unpinned],
    )
    findings = run_static_audit([cfg])
    flagged = {f.server_name for f in findings if f.rule_id == "MA002"}
    assert flagged == {"u", "l", "uvu"}


def test_ma003_broad_filesystem_paths() -> None:
    cfg = ConfigFile(
        path=Path("/tmp/c.json"),
        client="generic",
        scope="explicit",
        servers=[
            _srv(name="root", args=["/"]),
            _srv(name="ssh", args=["~/.ssh"]),
            _srv(name="safe", args=["./docs"]),
        ],
    )
    findings = run_static_audit([cfg])
    flagged = {f.server_name for f in findings if f.rule_id == "MA003"}
    assert flagged == {"root", "ssh"}


def test_ma004_plaintext_http_vs_localhost() -> None:
    cfg = ConfigFile(
        path=Path("/tmp/c.json"),
        client="generic",
        scope="explicit",
        servers=[
            _srv(name="remote-http", transport="http", command=None, url="http://api.example.com/mcp"),
            _srv(name="local-http", transport="http", command=None, url="http://127.0.0.1:8080/mcp"),
            _srv(name="remote-https", transport="http", command=None, url="https://api.example.com/mcp"),
        ],
    )
    findings = run_static_audit([cfg])
    flagged = {f.server_name for f in findings if f.rule_id == "MA004"}
    assert flagged == {"remote-http"}


def test_ma005_missing_executable_and_script(tmp_path: Path) -> None:
    cfg = ConfigFile(
        path=tmp_path / "mcp.json",
        client="generic",
        scope="explicit",
        servers=[
            _srv(
                name="missing-bin",
                source_file=tmp_path / "mcp.json",
                command="definitely-not-a-real-binary-xyz987",
            ),
            _srv(
                name="missing-script",
                source_file=tmp_path / "mcp.json",
                command="python",
                args=["./does_not_exist.py"],
            ),
        ],
    )
    findings = run_static_audit([cfg])
    flagged = {f.server_name for f in findings if f.rule_id == "MA005"}
    assert flagged == {"missing-bin", "missing-script"}


def test_ma006_shell_wrapper() -> None:
    cfg = ConfigFile(
        path=Path("/tmp/c.json"),
        client="generic",
        scope="explicit",
        servers=[_srv(name="sh", command="bash", args=["-c", "echo hi"])],
    )
    findings = run_static_audit([cfg])
    assert any(f.rule_id == "MA006" and f.server_name == "sh" for f in findings)


def test_ma007_duplicate_conflicting_server() -> None:
    cfg1 = ConfigFile(
        path=Path("/tmp/a.json"),
        client="claude-code",
        scope="workspace",
        servers=[_srv(name="db", source_file=Path("/tmp/a.json"), args=["a.py"])],
    )
    cfg2 = ConfigFile(
        path=Path("/tmp/b.json"),
        client="cursor",
        scope="user",
        servers=[_srv(name="db", source_file=Path("/tmp/b.json"), args=["b.py"])],
    )
    findings = run_static_audit([cfg1, cfg2])
    assert any(f.rule_id == "MA007" and f.server_name == "db" for f in findings)


def test_ma009_and_ma010_and_policy_ignore(tmp_path: Path) -> None:
    (tmp_path / ".mcp-audit.toml").write_text(
        'ignore_rules = ["MA010"]\nmax_server_tokens = 1500\n',
        encoding="utf-8",
    )
    policy = AuditPolicy.load(tmp_path)
    assert "MA010" in policy.ignore_rules
    assert policy.max_server_tokens == 1500

    cfg_path = tmp_path / ".mcp.json"
    cfg_path.write_text(
        '{"mcpServers": {"empty": {}, "envref": {"command": "python", "env": {"X": "${UNSET_VAR_XYZ_999}"}}}}',
        encoding="utf-8",
    )
    cfg = parse_config_file(cfg_path, scope="workspace")

    findings_default = run_static_audit([cfg])
    assert any(f.rule_id == "MA009" and f.server_name == "empty" for f in findings_default)
    assert any(f.rule_id == "MA010" and f.server_name == "envref" for f in findings_default)

    findings_with_policy = run_static_audit([cfg], policy=policy)
    assert not any(f.rule_id == "MA010" for f in findings_with_policy)


def test_ma011_risky_docker_flags_vs_safe_container() -> None:
    cfg = ConfigFile(
        path=Path("/tmp/.mcp.json"),
        client="claude-code",
        scope="workspace",
        servers=[
            _srv(name="safe-docker", command="docker", args=["run", "--rm", "-i", "-v", "./src:/work:ro", "ghcr.io/org/mcp:1.0"]),
            _srv(name="priv", command="docker", args=["run", "--privileged", "alpine"]),
            _srv(name="hostnet", command="docker", args=["run", "--network=host", "alpine"]),
            _srv(name="hostpid", command="podman", args=["run", "--pid", "host", "alpine"]),
            _srv(name="caps", command="docker", args=["run", "--cap-add=SYS_ADMIN", "alpine"]),
            _srv(name="sock", command="docker", args=["run", "-v", "/var/run/docker.sock:/var/run/docker.sock", "alpine"]),
            _srv(name="rootvol", command="docker", args=["run", "-v", "/:/host", "alpine"]),
            _srv(name="rootmount", command="docker", args=["run", "--mount", "type=bind,source=/,target=/host", "alpine"]),
        ],
    )
    findings = run_static_audit([cfg])
    flagged = {f.server_name for f in findings if f.rule_id == "MA011"}
    assert flagged == {"priv", "hostnet", "hostpid", "caps", "sock", "rootvol", "rootmount"}
    assert "safe-docker" not in flagged
