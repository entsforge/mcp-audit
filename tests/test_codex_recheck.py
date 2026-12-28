"""End-to-end cases from the second review of the 0.6.0 fixes."""

import io
import json
import os
import sys
from pathlib import Path

import pytest

from mcp_audit import cli
from mcp_audit.capabilities import classify_tool
from mcp_audit.formatters import _truncate_display, _visible_len
from mcp_audit.models import ProbeResult, ToolInfo


def write_json(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def profile(action, store, *args, paths=()):
    options = ["--no-user"] if paths else []
    for path in paths:
        options.extend(["--path", str(path)])
    return cli.main(["profile", action, "--file", str(store), *options, *args])


@pytest.fixture
def measured(monkeypatch):
    calls = []

    def measure(server, **kwargs):
        calls.append(server.name)
        return ProbeResult(
            server.name,
            server.source_file,
            "stdio",
            True,
            1,
            total_schema_tokens=int(server.command),
        )

    monkeypatch.setattr(cli, "probe_server", measure)
    return calls


@pytest.mark.parametrize("apply", [True, False])
def test_r2_shrink_scopes_duplicate_names_and_pins(tmp_path, measured, apply):
    first = write_json(
        tmp_path / "a.json",
        {
            "mcpServers": {"shared": {"command": "100"}, "shared (pinned)": {"command": "20"}},
            "servers": {"shared": {"command": "10"}},
        },
    )
    second = write_json(tmp_path / "b.json", {"mcpServers": {"shared": {"command": "15"}}})
    store = tmp_path / "profiles.json"
    flags = ["--apply"] if apply else []
    assert (
        profile(
            "shrink",
            store,
            "--budget",
            "45",
            "--save-as",
            "small",
            "--keep",
            "shared (pinned)",
            *flags,
            paths=[first, second],
        )
        == 0
    )
    entries = read_json(store)["profiles"]["small"]["entries"]
    assert [(e["path"], e["container"], e["server"]) for e in entries if e["disabled"]] == [
        (str(first.resolve()), "mcpServers", "shared")
    ]
    assert read_json(first)["mcpServers"]["shared"].get("disabled", False) is apply
    assert not read_json(first)["mcpServers"]["shared (pinned)"].get("disabled")
    assert not read_json(second)["mcpServers"]["shared"].get("disabled")


@pytest.mark.parametrize("fmt", ["table", "markdown", "json"])
def test_r3_all_check_metadata(monkeypatch, capsys, fmt):
    token = "ghp_" + "Z" * 24
    opaque = "echoCredential985"
    result = ProbeResult(
        "demo",
        Path("cfg"),
        "stdio",
        True,
        1,
        protocol_version=token,
        server_info={"name": "demo"},
        tools=[ToolInfo(token, ""), ToolInfo(opaque, "")],
    )
    monkeypatch.setattr(cli, "probe_server", lambda *a, **kw: result)
    cli.main(["check", "--format", fmt, "--env", f"API_TOKEN={opaque}", "demo"])
    text = capsys.readouterr().out
    assert token not in text and opaque not in text
    if fmt == "json":
        assert json.loads(text)["probe"]["protocol_version"] is None


def fail_replace(monkeypatch, destination):
    replace = os.replace

    def replace_except_target(src, dst):
        if Path(dst) == destination:
            raise PermissionError("injected failure")
        return replace(src, dst)

    monkeypatch.setattr(os, "replace", replace_except_target)


@pytest.mark.parametrize("bad_parent", [True, False])
def test_r4_store_and_settings_commit_together(tmp_path, measured, monkeypatch, bad_parent):
    cfg = write_json(tmp_path / "a.json", {"mcpServers": {"s": {"command": "100"}}})
    original = cfg.read_bytes()
    if bad_parent:
        store = write_json(tmp_path / "file", {}) / "profiles.json"
    else:
        store = tmp_path / "profiles.json"
        fail_replace(monkeypatch, store)
    assert profile("shrink", store, "--apply", "--save-as", "s", "--budget", "0", paths=[cfg]) == 2
    assert cfg.read_bytes() == original
    assert not store.exists()
    assert not list(tmp_path.glob("*.bak"))
    assert not list(tmp_path.glob("*.tmp"))


def test_r5_strict_parse_error(tmp_path):
    cfg = tmp_path / "bad.json"
    cfg.write_text("{", encoding="utf-8")
    assert (
        cli.main(
            [
                "probe",
                "--no-config",
                "--no-user",
                "--strict-token-budget",
                "--max-total-tokens",
                "0",
                "--fail-on",
                "none",
                "--",
                str(cfg),
            ]
        )
        == 2
    )


def test_r6_output_must_not_replace_input(tmp_path):
    path = write_json(tmp_path / ".mcp.json", {"mcpServers": {}})
    original = path.read_bytes()
    assert cli.main(["scan", "--no-user", "--output", str(path), "--", str(tmp_path)]) == 2
    assert path.read_bytes() == original


def test_r6_summary_must_not_replace_policy(tmp_path):
    policy = tmp_path / ".mcp-audit.toml"
    policy.write_bytes(b"max_total_tokens = 42\n")
    assert (
        cli.main(["scan", "--no-user", "--summary-output", str(policy), "--", str(tmp_path)]) == 2
    )
    assert policy.read_bytes() == b"max_total_tokens = 42\n"


def test_r7_unnamed_list_has_no_stable_identity(tmp_path):
    items = [{"command": "a"}, {"command": "b", "disabled": True}]
    cfg = write_json(tmp_path / "list.json", {"mcpServers": items})
    store = tmp_path / "profiles.json"
    assert profile("save", store, "saved", paths=[cfg]) == 0
    write_json(cfg, {"mcpServers": items[::-1]})
    assert profile("use", store, "saved", paths=[cfg]) == 2
    assert read_json(cfg)["mcpServers"] == items[::-1]


def test_r3_valid_protocol_can_echo_a_secret(monkeypatch, capsys):
    token = "2026-12-28"
    result = ProbeResult(
        "demo", Path("cfg"), "stdio", True, 1, protocol_version=token, server_info={"name": "demo"}
    )
    monkeypatch.setattr(cli, "probe_server", lambda *a, **kw: result)
    cli.main(["check", "--format", "markdown", "--env", f"API_TOKEN={token}", "demo"])
    assert token not in capsys.readouterr().out


def test_r7_list_order_and_removed_target(tmp_path):
    one = {"name": "one", "command": "1"}
    two = {"name": "two", "command": "2", "disabled": True}
    cfg = write_json(tmp_path / "list.json", {"mcpServers": [one, two]})
    store = tmp_path / "profiles.json"
    assert profile("save", store, "saved", paths=[cfg]) == 0
    write_json(cfg, {"mcpServers": [dict(two, disabled=False), dict(one, disabled=True)]})
    assert profile("use", store, "saved", paths=[cfg]) == 0
    assert read_json(cfg)["mcpServers"] == [two, one]
    for invalid in ([one], [one, two, two]):
        write_json(cfg, {"mcpServers": invalid})
        assert profile("use", store, "saved", paths=[cfg]) == 2
        assert read_json(cfg)["mcpServers"] == invalid


def test_r8_restore_all_backups(tmp_path, monkeypatch):
    files = [
        write_json(tmp_path / f"{n}.json", {"mcpServers": {n: {"command": "x"}}})
        for n in ("a", "b")
    ]
    store = write_json(tmp_path / "profiles.json", {"profiles": {"off": {"disabled": ["a", "b"]}}})
    for cfg in files:
        cfg.with_suffix(".json.bak").write_bytes(b"last good")
    before = {p: p.read_bytes() for p in tmp_path.iterdir()}
    fail_replace(monkeypatch, files[1].with_suffix(".json.bak"))
    assert profile("use", store, "off", paths=files) == 2
    assert before == {p: p.read_bytes() for p in tmp_path.iterdir()}


def test_r9_single_filtered_summary(tmp_path, measured, capsys):
    cfg = write_json(
        tmp_path / "cfg.json", {"servers": {"a": {"command": "10"}, "b": {"command": "20"}}}
    )
    summary = tmp_path / "summary.md"
    assert (
        cli.main(
            [
                "probe",
                "--server",
                "a",
                "--no-user",
                "--no-config",
                "--fail-on",
                "none",
                "--format",
                "json",
                "--summary-output",
                str(summary),
                "--",
                str(cfg),
            ]
        )
        == 0
    )
    assert measured == ["a"]
    assert json.loads(capsys.readouterr().out)["summary"]["servers"] == 1
    assert "**Servers:** 1" in summary.read_text(encoding="utf-8")


def test_r10_history_is_not_execution():
    assert classify_tool(ToolInfo("read_history", "Inspect shell command history.")).risk == "low"
    assert classify_tool(ToolInfo("perform", "Run a shell command.")).risk == "high"


@pytest.mark.parametrize("version", [[], {}, 1.0, None])
def test_r11_exact_schema_type(tmp_path, version):
    store = write_json(tmp_path / "profiles.json", {"schema_version": version, "profiles": {}})
    assert profile("list", store) == 2


def test_r12_legacy_names_and_collisions(tmp_path):
    store = write_json(tmp_path / "store.json", {"profiles": {" old ": {}}})
    assert profile("delete", store, "old") == 0
    write_json(store, {"profiles": {" old ": {}, "old": {}}})
    before = store.read_bytes()
    assert profile("delete", store, "old") == 2
    assert store.read_bytes() == before


def test_r13_ascii_profile_messages(tmp_path, monkeypatch):
    store = tmp_path / "한글.json"
    cfg = write_json(tmp_path / "a.json", {"mcpServers": {"s": {"command": "x"}}})
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(io.BytesIO(), encoding="ascii"))
    assert profile("save", store, "s", paths=[cfg]) == 0
    assert profile("delete", store, "s") == 0


def test_r13_emoji_clusters():
    assert _visible_len("가👩🏽‍💻🇰🇷❤️e\u0301") == 9
    assert _truncate_display("👩‍💻abcdef", 5) == "👩‍💻..."


def test_r2_keep_project_key(tmp_path, measured):
    cfg = write_json(
        tmp_path / "a.json", {"projects": {"proj": {"mcpServers": {"one": {"command": "100"}}}}}
    )
    before = cfg.read_bytes()
    assert (
        profile(
            "shrink",
            tmp_path / "store.json",
            "--budget",
            "0",
            "--keep",
            "one",
            "--apply",
            paths=[cfg],
        )
        == 1
    )
    assert cfg.read_bytes() == before


def test_r3_snippet_redaction_preserves_json(capsys):
    assert (
        cli.main(["check", "--dry-run", "--format", "json", "--env", 'API_TOKEN=": "', "demo"]) == 0
    )
    assert json.loads(capsys.readouterr().out)["safe_config_snippet"]["mcpServers"]


@pytest.mark.parametrize("strict", [False, True])
def test_r6_r9_probe_failure_outputs(tmp_path, monkeypatch, strict):
    secret = "opaqueCredential481"
    cfg = write_json(
        tmp_path / "a.json", {"mcpServers": {"one": {"command": "x", "env": {"API_TOKEN": secret}}}}
    )
    out = write_json(tmp_path / "report.json", {})
    summary = tmp_path / "summary.md"

    def fail(server, **kwargs):
        return ProbeResult(server.name, server.source_file, "stdio", False, 1, error=secret)

    monkeypatch.setattr(cli, "probe_server", fail)
    flags = ["--strict-token-budget"] if strict else []
    result = cli.main(
        [
            "probe",
            "--no-user",
            "--no-config",
            "--fail-on",
            "none",
            "--format",
            "json",
            "--output",
            str(out),
            "--summary-output",
            str(summary),
            *flags,
            "--",
            str(cfg),
        ]
    )
    if strict:
        assert result == 2
        assert read_json(out) == {} and not summary.exists()
    else:
        assert result == 0
        assert secret not in out.read_text(encoding="utf-8")
        assert secret not in summary.read_text(encoding="utf-8")


def test_r7_unmatched_profile_does_not_disable_others(tmp_path):
    cfg = write_json(tmp_path / "a.json", {"servers": {"one": {"command": "x"}}})
    store = tmp_path / "store.json"
    assert profile("save", store, "active", paths=[cfg]) == 0
    other = write_json(tmp_path / "other.json", {"servers": {"two": {"command": "y"}}})
    before = other.read_bytes()
    assert profile("use", store, "active", "--strict", paths=[other]) == 2
    assert other.read_bytes() == before


def test_r13_ascii_json_is_parseable(tmp_path, monkeypatch):
    store = write_json(tmp_path / "store.json", {"profiles": {"old": {"description": "👩‍💻"}}})
    buffer = io.BytesIO()
    monkeypatch.setattr(
        sys, "stdout", io.TextIOWrapper(buffer, encoding="ascii", write_through=True)
    )
    assert profile("list", store, "--format", "json") == 0
    assert json.loads(buffer.getvalue())["profiles"]["old"]["description"] == "👩‍💻"
