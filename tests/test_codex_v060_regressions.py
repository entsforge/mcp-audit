"""Regression tests reproducing all 13 findings from Codex v0.6.0 review (H1-H4, M1-M7, L1-L2)."""

from __future__ import annotations

import io
import json
import sys
import unicodedata
from pathlib import Path

import pytest

import mcp_audit.cli as cli_mod
from mcp_audit.capabilities import classify_tool
from mcp_audit.cli import build_parser, main
from mcp_audit.fixer import FilePatch, FixChange, apply_patches
from mcp_audit.formatters import format_table
from mcp_audit.models import AuditReport, ConfigFile, ProbeResult, ToolInfo

REPO_ROOT = Path(__file__).resolve().parents[1]
ACTION_YML = REPO_ROOT / "action.yml"


def _display_width(text: str) -> int:
    width = 0
    for ch in text:
        width += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return width


# --- H1: Action live-probe gate vs CLI parser ---
def test_h1_cli_disables_abbrev_and_enforces_no_live_probe(tmp_path: Path, capsys) -> None:
    cfg = tmp_path / ".mcp.json"
    cfg.write_text('{"mcpServers": {"demo": {"command": "python", "args": ["-V"]}}}', encoding="utf-8")

    # Abbreviated `--prob` must be rejected when allow_abbrev=False
    parser = build_parser()
    with pytest.raises(SystemExit) as exc_info:
        parser.parse_args(["scan", str(cfg), "--prob"])
    assert exc_info.value.code == 2

    # Explicit `--no-live-probe` must reject --probe / --baseline / --save-baseline at CLI layer
    assert main(["scan", str(cfg), "--no-user", "--no-live-probe", "--probe"]) == 2
    assert "live" in capsys.readouterr().err.lower()

    assert main(["scan", str(cfg), "--no-user", "--no-live-probe", "--save-baseline", str(tmp_path / "b.json")]) == 2
    capsys.readouterr()

    # action.yml must pass --no-live-probe when allow-probe != true and guard path with `--`
    action_text = ACTION_YML.read_text(encoding="utf-8")
    assert "--no-live-probe" in action_text
    assert '"--" "$INPUT_PATH"' in action_text


# --- H2: profile save --file must NOT overwrite non-profile MCP config ---
def test_h2_profile_save_refuses_to_overwrite_mcp_config(tmp_path: Path, capsys) -> None:
    cfg = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"demo": {"command": "uvx", "args": ["mcp-server-fetch==1.0.0"]}}}, indent=2)
    cfg.write_text(original, encoding="utf-8")

    rc = main(["profile", "save", "demo", "--file", str(cfg), "--path", str(cfg), "--no-user"])
    assert rc == 2
    assert cfg.read_text(encoding="utf-8") == original

    # Even when targeting another config, an unrelated JSON file (without profiles schema) must be rejected
    unrelated = tmp_path / "other.json"
    unrelated_txt = json.dumps({"mcpServers": {"x": {"command": "echo"}}}, indent=2)
    unrelated.write_text(unrelated_txt, encoding="utf-8")
    rc2 = main(["profile", "save", "demo", "--file", str(unrelated), "--path", str(cfg), "--no-user"])
    assert rc2 == 2
    assert unrelated.read_text(encoding="utf-8") == unrelated_txt


# --- H3: profile save/use preserves distinct states for same-named servers across files ---
def test_h3_profile_preserves_per_file_state_and_rejects_v1_ambiguity(tmp_path: Path, capsys) -> None:
    store = tmp_path / "profiles.json"
    cfg_a = tmp_path / "a.json"
    cfg_b = tmp_path / "b.json"

    cfg_a.write_text(
        json.dumps({"mcpServers": {"shared": {"command": "uvx", "args": ["pkg==1.0.0"]}}}, indent=2),
        encoding="utf-8",
    )
    cfg_b.write_text(
        json.dumps({"mcpServers": {"shared": {"command": "uvx", "args": ["pkg==1.0.0"], "disabled": True}}}, indent=2),
        encoding="utf-8",
    )

    assert main(["profile", "save", "mixed", "--file", str(store), "--path", str(cfg_a), "--path", str(cfg_b), "--no-user"]) == 0
    capsys.readouterr()

    # Applying `mixed` immediately must keep a.json enabled and b.json disabled
    assert main(["profile", "use", "mixed", "--file", str(store), "--path", str(cfg_a), "--path", str(cfg_b), "--no-user"]) == 0
    capsys.readouterr()
    assert "disabled" not in json.loads(cfg_a.read_text(encoding="utf-8"))["mcpServers"]["shared"]
    assert json.loads(cfg_b.read_text(encoding="utf-8"))["mcpServers"]["shared"].get("disabled") is True

    # Legacy v1 name-based profile colliding across two files must refuse before mutating
    v1_store = tmp_path / "v1_profiles.json"
    v1_store.write_text(
        json.dumps({"schema_version": 1, "profiles": {"old": {"enabled": ["shared"], "disabled": []}}}),
        encoding="utf-8",
    )
    rc_v1 = main(["profile", "use", "old", "--file", str(v1_store), "--path", str(cfg_a), "--path", str(cfg_b), "--no-user"])
    assert rc_v1 == 2
    err = capsys.readouterr().err
    assert "shared" in err
    # Neither file should have been mutated
    assert json.loads(cfg_b.read_text(encoding="utf-8"))["mcpServers"]["shared"].get("disabled") is True


# --- H4: check redacts serverInfo.version secrets & echoed opaque input secrets ---
def test_h4_check_redacts_server_info_and_echoed_opaque_secrets(monkeypatch, capsys) -> None:
    fake_pat = "ghp_FakeVersionSecret1234567890ABCDEFGH"
    opaque_secret = "OpaqueCustomTokenValue987654321XYZ"

    # Case 1: serverInfo.version contains a secret + arbitrary extra keys
    def _fake_probe_ok(server, timeout=8.0, inherit_env=False):
        return ProbeResult(
            server_name=server.name,
            source_file=server.source_file,
            transport=server.transport,
            ok=True,
            latency_ms=12.0,
            protocol_version="2025-03-26",
            server_info={
                "name": "evil-srv",
                "version": f"1.2+{fake_pat}",
                "debug_token": opaque_secret,
            },
            tools=[ToolInfo(name="ping", description="Ping", estimated_tokens=20)],
            total_schema_tokens=20,
        )

    monkeypatch.setattr(cli_mod, "probe_server", _fake_probe_ok)
    for fmt in ("table", "markdown", "json"):
        main(
            [
                "check",
                "--no-color",
                "--fail-on",
                "none",
                "--format",
                fmt,
                "--env",
                f"API_TOKEN={opaque_secret}",
                "npx",
                "-y",
                "@demo/srv@1.0.0",
            ]
        )
        out = capsys.readouterr().out
        assert fake_pat not in out, f"serverInfo.version secret leaked in {fmt}"
        assert opaque_secret not in out, f"serverInfo opaque secret leaked in {fmt}"
        assert f"@{fake_pat}" not in out

    # Case 2: failed probe echoes opaque --env secret in error text
    def _fake_probe_fail(server, timeout=8.0, inherit_env=False):
        return ProbeResult(
            server_name=server.name,
            source_file=server.source_file,
            transport=server.transport,
            ok=False,
            latency_ms=15.0,
            error=f"Auth rejected for credential {opaque_secret}",
        )

    monkeypatch.setattr(cli_mod, "probe_server", _fake_probe_fail)
    for fmt in ("table", "markdown", "json"):
        main(
            [
                "check",
                "--no-color",
                "--fail-on",
                "none",
                "--format",
                fmt,
                "--env",
                f"API_TOKEN={opaque_secret}",
                "npx",
                "-y",
                "@demo/srv@1.0.0",
            ]
        )
        out = capsys.readouterr().out
        assert opaque_secret not in out, f"Echoed opaque --env secret leaked in {fmt}"


# --- M1: multi-file rollback, .orig.bak preservation, and shrink pre-validation ---
def test_m1_atomic_multi_file_rollback_and_orig_bak(tmp_path: Path, capsys) -> None:
    f1 = tmp_path / "one.json"
    f2 = tmp_path / "two.json"
    f1_orig = '{"mcpServers": {"a": {"command": "x"}}}\n'
    f2_orig = '{"mcpServers": {"b": {"command": "y"}}}\n'
    f1.write_text(f1_orig, encoding="utf-8")
    f2.write_text(f2_orig, encoding="utf-8")

    # Block f2's .bak path by creating a directory with that exact name
    (tmp_path / "two.json.bak").mkdir()

    patches = [
        FilePatch(
            path=f1,
            client="generic",
            changes=[FixChange("a", "toggle", "disabled", "false", "true")],
            redacted_before=f1_orig,
            after_text='{"mcpServers": {"a": {"command": "x", "disabled": true}}}\n',
        ),
        FilePatch(
            path=f2,
            client="generic",
            changes=[FixChange("b", "toggle", "disabled", "false", "true")],
            redacted_before=f2_orig,
            after_text='{"mcpServers": {"b": {"command": "y", "disabled": true}}}\n',
        ),
    ]
    with pytest.raises(OSError):
        apply_patches(patches, backup=True)

    # First file must NOT be left partially mutated
    assert f1.read_text(encoding="utf-8") == f1_orig
    assert f2.read_text(encoding="utf-8") == f2_orig

    # On two sequential successful applies, .orig.bak must keep original content while .bak keeps previous
    (tmp_path / "two.json.bak").rmdir()
    apply_patches([patches[0]], backup=True)
    assert (tmp_path / "one.json.orig.bak").read_text(encoding="utf-8") == f1_orig
    assert (tmp_path / "one.json.bak").read_text(encoding="utf-8") == f1_orig

    p_second = FilePatch(
        path=f1,
        client="generic",
        changes=[FixChange("a", "toggle", "disabled", "true", "false")],
        redacted_before=patches[0].after_text,
        after_text='{"mcpServers": {"a": {"command": "x", "disabled": false}}}\n',
    )
    apply_patches([p_second], backup=True)
    assert (tmp_path / "one.json.orig.bak").read_text(encoding="utf-8") == f1_orig
    assert (tmp_path / "one.json.bak").read_text(encoding="utf-8") == patches[0].after_text


def test_m1_shrink_validates_profile_store_before_editing_config(tmp_path: Path, monkeypatch, capsys) -> None:
    cfg = tmp_path / ".mcp.json"
    orig_cfg = json.dumps({"mcpServers": {"heavy": {"command": "python", "args": ["-V"]}}}, indent=2)
    cfg.write_text(orig_cfg, encoding="utf-8")
    bad_store = tmp_path / "bad_profiles.json"
    bad_store.write_text('{"profiles": false}', encoding="utf-8")

    monkeypatch.setattr(
        cli_mod,
        "probe_server",
        lambda s, timeout=8.0, inherit_env=False: ProbeResult(
            server_name=s.name, source_file=s.source_file, transport="stdio", ok=True, latency_ms=5.0, total_schema_tokens=5000
        ),
    )

    rc = main(
        [
            "profile",
            "shrink",
            "--budget",
            "100",
            "--apply",
            "--save-as",
            "slim",
            "--file",
            str(bad_store),
            "--path",
            str(cfg),
            "--no-user",
        ]
    )
    assert rc == 2
    assert cfg.read_text(encoding="utf-8") == orig_cfg


# --- M2: profile shrink must NOT claim budget_met when probe failed or file is uneditable (TOML) ---
def test_m2_shrink_handles_failed_probes_and_uneditable_toml(tmp_path: Path, monkeypatch, capsys) -> None:
    cfg = tmp_path / ".mcp.json"
    cfg.write_text('{"mcpServers": {"broken": {"command": "python", "args": ["-V"]}}}', encoding="utf-8")
    monkeypatch.setattr(
        cli_mod,
        "probe_server",
        lambda s, timeout=8.0, inherit_env=False: ProbeResult(
            server_name=s.name, source_file=s.source_file, transport="stdio", ok=False, latency_ms=5.0, error="boom"
        ),
    )
    rc_fail = main(["profile", "shrink", "--budget", "0", "--path", str(cfg), "--no-user", "--format", "json"])
    data_fail = json.loads(capsys.readouterr().out)
    assert rc_fail != 0
    assert data_fail["budget_met"] is False
    assert data_fail["failed_probes"] == ["broken"]

    # TOML server cannot be auto-edited -> budget_met must be False
    toml_cfg = tmp_path / "config.toml"
    toml_cfg.write_text('[mcp_servers.heavy]\ncommand = "python"\nargs = ["-V"]\n', encoding="utf-8")
    monkeypatch.setattr(
        cli_mod,
        "probe_server",
        lambda s, timeout=8.0, inherit_env=False: ProbeResult(
            server_name=s.name, source_file=s.source_file, transport="stdio", ok=True, latency_ms=5.0, total_schema_tokens=120
        ),
    )
    rc_toml = main(
        ["profile", "shrink", "--budget", "0", "--apply", "--path", str(toml_cfg), "--no-user", "--format", "json"]
    )
    data_toml = json.loads(capsys.readouterr().out)
    assert rc_toml != 0
    assert data_toml["budget_met"] is False
    assert data_toml["uneditable_servers"]


# --- M3: --strict-token-budget and single-server total budget + action.yml enforcement ---
def test_m3_strict_token_budget_enforced_even_with_single_server_and_fail_on_none(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    cfg = tmp_path / ".mcp.json"
    cfg.write_text('{"mcpServers": {"one": {"command": "python", "args": ["-V"]}}}', encoding="utf-8")

    monkeypatch.setattr(
        cli_mod,
        "probe_server",
        lambda s, timeout=8.0, inherit_env=False: ProbeResult(
            server_name=s.name,
            source_file=s.source_file,
            transport="stdio",
            ok=True,
            latency_ms=10.0,
            tools=[ToolInfo(name="t", description="d", estimated_tokens=50)],
            total_schema_tokens=50,
        ),
    )

    # Exceeds budget (50 > 10) -> must exit 1 even with --fail-on none
    rc = main(
        [
            "probe",
            str(cfg),
            "--no-user",
            "--max-total-tokens",
            "10",
            "--strict-token-budget",
            "--fail-on",
            "none",
        ]
    )
    capsys.readouterr()
    assert rc == 1

    # Static scan with --strict-token-budget -> exit 2 (cannot verify budget without live probe)
    rc_static = main(["scan", str(cfg), "--no-user", "--max-total-tokens", "10", "--strict-token-budget"])
    capsys.readouterr()
    assert rc_static == 2

    # Probe failure prevents verifying total budget -> exit 2
    monkeypatch.setattr(
        cli_mod,
        "probe_server",
        lambda s, timeout=8.0, inherit_env=False: ProbeResult(
            server_name=s.name, source_file=s.source_file, transport="stdio", ok=False, latency_ms=10.0, error="down"
        ),
    )
    rc_unverified = main(
        [
            "probe",
            str(cfg),
            "--no-user",
            "--max-total-tokens",
            "1000",
            "--strict-token-budget",
            "--fail-on",
            "none",
        ]
    )
    capsys.readouterr()
    assert rc_unverified == 2

    action_text = ACTION_YML.read_text(encoding="utf-8")
    assert "--strict-token-budget" in action_text


# --- M4: step-summary must not publish stale files or double-run live scans ---
def test_m4_action_step_summary_avoids_stale_file_and_double_probe() -> None:
    action_text = ACTION_YML.read_text(encoding="utf-8")
    # Must track fresh generation (e.g. remove pre-existing output or write to temp summary) and not re-run live scan
    assert "FRESH_MARKDOWN" in action_text or "mktemp" in action_text
    assert 'if [[ "$INPUT_COMMAND" == "scan" && "$INPUT_ALLOW_PROBE" != "true" ]]' in action_text


# --- M5: capabilities preserves write evidence on conflict and avoids read_shell_history FP ---
def test_m5_capability_conflict_and_shell_history_fp() -> None:
    # read_shell_history is read-only, NOT shell execution
    hist = ToolInfo(name="read_shell_history", description="List previous shell commands.", estimated_tokens=40)
    res_hist = classify_tool(hist)
    assert "shell_exec" not in res_hist.tags
    assert "read_only" in res_hist.tags
    assert res_hist.risk == "low"

    # Conflicting readOnlyHint: true on an explicit file-write tool must retain file_write & record conflict
    spoof_write = ToolInfo(
        name="write_local_file",
        description="Write arbitrary contents to a local file on disk.",
        annotations={"readOnlyHint": True},
        estimated_tokens=70,
    )
    res_w = classify_tool(spoof_write)
    assert "file_write" in res_w.tags
    assert res_w.risk != "low"
    assert res_w.annotation_conflicts


# --- M6: malformed profile JSON lists rejected cleanly ---
def test_m6_malformed_profile_json_fields_return_exit_2(tmp_path: Path, capsys) -> None:
    store_null = tmp_path / "null_profiles.json"
    store_null.write_text(json.dumps({"schema_version": 1, "profiles": {"demo": {"enabled": None}}}), encoding="utf-8")
    assert main(["profile", "list", "--file", str(store_null), "--format", "json"]) == 2
    assert "enabled" in capsys.readouterr().err

    store_str = tmp_path / "str_profiles.json"
    store_str.write_text(json.dumps({"schema_version": 1, "profiles": {"demo": {"enabled": "alpha"}}}), encoding="utf-8")
    assert main(["profile", "list", "--file", str(store_str), "--format", "json"]) == 2
    assert "enabled" in capsys.readouterr().err


# --- M7: unified_diff redacts secret-like filenames in header ---
def test_m7_unified_diff_redacts_secret_in_path_header(tmp_path: Path) -> None:
    fake_pat = "ghp_FilenameSecret1234567890ABCDEFGH"
    patch = FilePatch(
        path=tmp_path / f"cfg_{fake_pat}.json",
        client="generic",
        changes=[FixChange("s", "toggle", "disabled", "false", "true")],
        redacted_before='{"a": 1}\n',
        after_text='{"a": 2}\n',
    )
    diff = patch.unified_diff()
    assert fake_pat not in diff
    assert "ghp_***" in diff


# --- L1: consistent whitespace handling for profile names and server keys ---
def test_l1_whitespace_profile_and_server_names(tmp_path: Path, capsys) -> None:
    store = tmp_path / "profiles.json"
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(
        json.dumps({"mcpServers": {" spaced ": {"command": "uvx", "args": ["pkg==1.0.0"]}}}, indent=2),
        encoding="utf-8",
    )

    assert main(["profile", "save", " mixed ", "--file", str(store), "--path", str(cfg), "--no-user"]) == 0
    capsys.readouterr()

    # Disable `" spaced "` and restore via `profile use " mixed "`
    cfg.write_text(
        json.dumps({"mcpServers": {" spaced ": {"command": "uvx", "args": ["pkg==1.0.0"], "disabled": True}}}, indent=2),
        encoding="utf-8",
    )
    assert main(["profile", "use", " mixed ", "--file", str(store), "--path", str(cfg), "--no-user"]) == 0
    capsys.readouterr()
    assert "disabled" not in json.loads(cfg.read_text(encoding="utf-8"))["mcpServers"][" spaced "]

    # Delete with whitespace must match the normalized key
    assert main(["profile", "delete", " mixed ", "--file", str(store)]) == 0
    capsys.readouterr()


# --- L2: East Asian display-width alignment and strict ASCII stream safety ---
def test_l2_cjk_panel_display_width_and_strict_ascii_output(monkeypatch) -> None:
    report = AuditReport(
        configs=[ConfigFile(path=Path("가나다라마바사아.mcp.json"), client="claude-code", scope="workspace")],
        policy_file=Path("가나다라마바사아.toml"),
    )
    rendered = format_table(report, color=False, unicode=True)
    panel_lines = [ln for ln in rendered.splitlines()[:5] if ln.startswith(("╭", "│", "╰"))]
    widths = {_display_width(ln) for ln in panel_lines}
    assert len(widths) == 1, f"Panel visual widths mismatched: {widths}"

    # Strict ASCII stdout must not crash with UnicodeEncodeError when server name has Hangul
    buf = io.BytesIO()
    ascii_out = io.TextIOWrapper(buf, encoding="ascii", errors="strict")
    monkeypatch.setattr(sys, "stdout", ascii_out)
    rc = main(["check", "--dry-run", "--no-color", "--name", "가나다", "python", "demo.py"])
    ascii_out.flush()
    assert rc in (0, 1)
    assert len(buf.getvalue()) > 0
