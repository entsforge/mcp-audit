"""Contract & regression tests for v0.7.1 (Contracts A, B, C, and D)."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp_audit.cli import main

REPO_ROOT = Path(__file__).resolve().parents[1]
MOCK_SERVER = REPO_ROOT / "examples" / "mock_mcp_server.py"
FAKE_GH = "ghp_V071ContractSecret1234567890abcdef"


def _write_json(path: Path, payload: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def _make_toml_config(path: Path, *, disabled: bool = False, secret: str | None = None, server: str = "excel") -> Path:
    lines = [
        f"[mcp_servers.{server}]",
        'command = "uvx"',
        'args = ["excel-mcp-server==0.1.7"]',
    ]
    if disabled:
        lines.append("enabled = false")
    if secret is not None:
        lines.extend(["", f"[mcp_servers.{server}.env]", f'GITHUB_TOKEN = "{secret}"'])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Contract A: Backup reporting, rollback hygiene, & scan adjacent backup warn
# ---------------------------------------------------------------------------


def test_a_all_five_write_commands_report_both_backups_and_warn(tmp_path: Path, capsys) -> None:
    # 1. fix --apply (first write creates both .bak and .orig.bak; second edit updates .bak and preserves .orig.bak)
    cfg = _write_json(
        tmp_path / ".mcp.json",
        {
            "mcpServers": {
                "excel": {
                    "command": "uvx",
                    "args": ["excel-mcp-server==0.1.7"],
                    "env": {"GITHUB_TOKEN": FAKE_GH},
                }
            }
        },
    )
    orig_bytes = cfg.read_bytes()

    rc = main(["fix", str(cfg), "--no-user", "--apply"])
    captured = capsys.readouterr()
    assert rc == 0
    assert FAKE_GH not in captured.out
    assert FAKE_GH not in captured.err
    assert "plaintext" in captured.err.lower() or "credential" in captured.err.lower()
    assert ".mcp.json.bak" in captured.out
    assert ".mcp.json.orig.bak" in captured.out
    assert "created" in captured.out.lower()
    assert (tmp_path / ".mcp.json.orig.bak").read_bytes() == orig_bytes

    # 2. disable (second write on same config -> .bak updated, .orig.bak preserved with original bytes)
    rc2 = main(["disable", "excel", "--path", str(cfg), "--no-user"])
    cap2 = capsys.readouterr()
    assert rc2 == 0
    assert "updated" in cap2.out.lower()
    assert "preserved" in cap2.out.lower()
    assert ".mcp.json.bak" in cap2.out
    assert ".mcp.json.orig.bak" in cap2.out
    assert (tmp_path / ".mcp.json.orig.bak").read_bytes() == orig_bytes

    # 3. enable
    rc3 = main(["enable", "excel", "--path", str(cfg), "--no-user"])
    cap3 = capsys.readouterr()
    assert rc3 == 0
    assert ".mcp.json.bak" in cap3.out
    assert ".mcp.json.orig.bak" in cap3.out
    assert "preserved" in cap3.out.lower()

    # 4. profile use
    store = tmp_path / "profiles.json"
    assert main(["profile", "save", "active", "--file", str(store), "--path", str(cfg), "--no-user"]) == 0
    capsys.readouterr()
    assert main(["disable", "excel", "--path", str(cfg), "--no-user", "--no-backup"]) == 0
    cap_nobak = capsys.readouterr()
    assert "no new backup" in (cap_nobak.out + cap_nobak.err).lower()
    # --no-backup must NOT delete existing backup files
    assert (tmp_path / ".mcp.json.orig.bak").exists()

    rc4 = main(["profile", "use", "active", "--file", str(store), "--path", str(cfg), "--no-user"])
    cap4 = capsys.readouterr()
    assert rc4 == 0
    assert ".mcp.json.bak" in cap4.out
    assert ".mcp.json.orig.bak" in cap4.out
    assert "preserved" in cap4.out.lower()

    # 5. profile shrink --apply
    shrink_cfg = _write_json(
        tmp_path / "shrink.mcp.json",
        {
            "mcpServers": {
                "clean": {"command": sys.executable, "args": [str(MOCK_SERVER), "clean"]},
            }
        },
    )
    rc5 = main(["profile", "shrink", "--budget", "0", "--apply", "--path", str(shrink_cfg), "--no-user"])
    cap5 = capsys.readouterr()
    assert rc5 == 0
    assert "shrink.mcp.json.bak" in cap5.out
    assert "shrink.mcp.json.orig.bak" in cap5.out
    assert "created" in cap5.out.lower()


def test_a_rollback_on_second_backup_failure_never_claims_success(tmp_path: Path, monkeypatch, capsys) -> None:
    cfg = _write_json(
        tmp_path / ".mcp.json",
        {"mcpServers": {"excel": {"command": "uvx", "args": ["excel-mcp-server==0.1.7"]}}},
    )
    before = cfg.read_bytes()
    real_replace = os.replace
    calls = 0

    def fail_on_third(src, dst):
        nonlocal calls
        calls += 1
        if calls == 3:
            raise OSError("simulated second backup write failure")
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", fail_on_third)
    rc = main(["disable", "excel", "--path", str(cfg), "--no-user"])
    cap = capsys.readouterr()
    assert rc == 2
    assert cfg.read_bytes() == before
    assert not (tmp_path / ".mcp.json.bak").exists()
    assert not (tmp_path / ".mcp.json.orig.bak").exists()
    assert "Disabled [excel]" not in cap.out
    assert "created" not in cap.out.lower()


def test_a_scan_warns_adjacent_backups_without_reading_them_and_preserves_json(tmp_path: Path, capsys) -> None:
    secret_dir = tmp_path / f"dir_{FAKE_GH}"
    cfg = _write_json(
        secret_dir / ".mcp.json",
        {"mcpServers": {"clean": {"command": sys.executable, "args": [str(MOCK_SERVER), "clean"]}}},
    )
    bak = secret_dir / ".mcp.json.bak"
    orig = secret_dir / ".mcp.json.orig.bak"
    bak_payload = json.dumps(
        {
            "mcpServers": {
                "leaked": {
                    "command": "uvx",
                    "args": ["pkg==1.0.0"],
                    "env": {"GITHUB_TOKEN": FAKE_GH},
                }
            }
        }
    )
    bak.write_text(bak_payload, encoding="utf-8")
    orig.write_text(bak_payload, encoding="utf-8")

    # Track any reads of the adjacent backup files during default scan
    read_paths: list[Path] = []
    real_read_text = Path.read_text
    real_read_bytes = Path.read_bytes

    def spy_read_text(self: Path, *a, **kw):
        read_paths.append(self.resolve())
        return real_read_text(self, *a, **kw)

    def spy_read_bytes(self: Path, *a, **kw):
        read_paths.append(self.resolve())
        return real_read_bytes(self, *a, **kw)

    with patch.object(Path, "read_text", spy_read_text), patch.object(Path, "read_bytes", spy_read_bytes):
        rc = main(["scan", str(cfg), "--no-user", "--no-config", "--format", "json", "--fail-on", "high"])

    cap = capsys.readouterr()
    assert rc == 0
    # Backup files must NOT have been opened/read during default scan
    assert bak.resolve() not in read_paths
    assert orig.resolve() not in read_paths
    # Single valid JSON document on stdout, with no MA008 or extra finding from backups
    data = json.loads(cap.out)
    assert data["findings"] == []
    # Warnings appear on stderr with both adjacent backup names and redacted path
    assert ".mcp.json.bak" in cap.err
    assert ".mcp.json.orig.bak" in cap.err
    assert FAKE_GH not in cap.err
    assert FAKE_GH not in cap.out

    # Explicit scan of the backup files DOES detect MA001 (exit 1) and redacts the secret
    rc_explicit = main(["scan", str(bak), str(orig), "--no-user", "--no-config", "--fail-on", "high"])
    cap_exp = capsys.readouterr()
    assert rc_explicit == 1
    assert "MA001" in cap_exp.out
    assert FAKE_GH not in cap_exp.out
    assert FAKE_GH not in cap_exp.err


# ---------------------------------------------------------------------------
# Contract B: TOML unsupported edits -> exit 2, 0 writes, clean atomic abort
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mixed", [False, True])
@pytest.mark.parametrize("preview", [False, True])
def test_b_toml_needed_edits_exit_2_and_write_zero_files(tmp_path: Path, mixed: bool, preview: bool, capsys) -> None:
    json_cfg = _write_json(
        tmp_path / ".mcp.json",
        {
            "mcpServers": {
                "excel": {
                    "command": "uvx",
                    "args": ["excel-mcp-server==0.1.7"],
                    "env": {"GITHUB_TOKEN": FAKE_GH},
                }
            }
        },
    )
    toml_cfg = _make_toml_config(tmp_path / "config.toml", disabled=False, secret=FAKE_GH, server="excel")
    json_before = json_cfg.read_bytes()
    toml_before = toml_cfg.read_bytes()

    targets_fix = [str(toml_cfg)] + ([str(json_cfg)] if mixed else [])
    fix_argv = ["fix", *targets_fix, "--no-user"] + ([] if preview else ["--apply"])
    assert main(fix_argv) == 2
    cap = capsys.readouterr()
    assert "Unsupported TOML edit. No configuration files were changed." in cap.err
    assert "No hardcoded env/header secrets" not in cap.out
    assert json_cfg.read_bytes() == json_before
    assert toml_cfg.read_bytes() == toml_before
    assert not (tmp_path / ".mcp.json.bak").exists()

    path_flags = ["--path", str(toml_cfg)] + (["--path", str(json_cfg)] if mixed else [])
    dis_argv = ["disable", "excel", *path_flags, "--no-user"] + (["--dry-run"] if preview else [])
    assert main(dis_argv) == 2
    cap_d = capsys.readouterr()
    assert "Unsupported TOML edit. No configuration files were changed." in cap_d.err
    assert "No matching server changes needed" not in cap_d.out
    assert json_cfg.read_bytes() == json_before
    assert not (tmp_path / ".mcp.json.bak").exists()

    # enable on disabled TOML
    toml_dis = _make_toml_config(tmp_path / "disabled.toml", disabled=True, server="excel")
    json_dis = _write_json(
        tmp_path / "disabled.json",
        {"mcpServers": {"excel": {"command": "uvx", "args": ["excel-mcp-server==0.1.7"], "disabled": True}}},
    )
    jdis_before = json_dis.read_bytes()
    en_flags = ["--path", str(toml_dis)] + (["--path", str(json_dis)] if mixed else [])
    en_argv = ["enable", "excel", *en_flags, "--no-user"] + (["--dry-run"] if preview else [])
    assert main(en_argv) == 2
    cap_e = capsys.readouterr()
    assert "Unsupported TOML edit. No configuration files were changed." in cap_e.err
    assert "No matching server changes needed" not in cap_e.out
    assert json_dis.read_bytes() == jdis_before

    # profile use on TOML needing state change (v2 scoped entries)
    store = tmp_path / "profiles.json"
    entries = [
        {"path": str(toml_cfg.resolve()), "container": "mcp_servers", "server": "excel", "disabled": True},
    ]
    if mixed:
        entries.append(
            {"path": str(json_cfg.resolve()), "container": "mcpServers", "server": "excel", "disabled": True}
        )
    _write_json(
        store,
        {
            "schema_version": 2,
            "profiles": {"off": {"enabled": [], "disabled": ["excel"], "entries": entries}},
        },
    )
    use_argv = ["profile", "use", "off", "--file", str(store), *path_flags, "--no-user"] + (
        ["--dry-run"] if preview else []
    )
    assert main(use_argv) == 2
    cap_u = capsys.readouterr()
    assert "Unsupported TOML edit. No configuration files were changed." in cap_u.err
    assert "Configs already match profile" not in cap_u.out
    assert json_cfg.read_bytes() == json_before
    assert not (tmp_path / ".mcp.json.bak").exists()


def test_b_unrelated_or_already_matching_toml_does_not_block_json_edits(tmp_path: Path, capsys) -> None:
    # TOML has env var reference (no secret fix needed) and already disabled `excel`
    toml_cfg = _make_toml_config(tmp_path / "config.toml", disabled=True, secret="${GITHUB_TOKEN}", server="excel")
    json_cfg = _write_json(
        tmp_path / ".mcp.json",
        {
            "mcpServers": {
                "excel": {
                    "command": "uvx",
                    "args": ["excel-mcp-server==0.1.7"],
                    "env": {"GITHUB_TOKEN": FAKE_GH},
                }
            }
        },
    )
    toml_before = toml_cfg.read_bytes()

    # fix succeeds on JSON because TOML has only ${GITHUB_TOKEN}
    assert main(["fix", str(toml_cfg), str(json_cfg), "--no-user", "--apply", "--no-backup"]) == 0
    capsys.readouterr()
    assert toml_cfg.read_bytes() == toml_before
    assert json.loads(json_cfg.read_text(encoding="utf-8"))["mcpServers"]["excel"]["env"]["GITHUB_TOKEN"] == "${GITHUB_TOKEN}"

    # disable excel succeeds on JSON because TOML's excel is ALREADY disabled
    assert main(["disable", "excel", "--path", str(toml_cfg), "--path", str(json_cfg), "--no-user", "--no-backup"]) == 0
    capsys.readouterr()
    assert json.loads(json_cfg.read_text(encoding="utf-8"))["mcpServers"]["excel"]["disabled"] is True


def test_b_profile_use_strict_blocks_enabled_toml_and_parse_error_exits_2(tmp_path: Path, capsys) -> None:
    toml_cfg = _make_toml_config(tmp_path / "config.toml", disabled=False, server="extra")
    json_cfg = _write_json(
        tmp_path / ".mcp.json",
        {"mcpServers": {"keep": {"command": "uvx", "args": ["pkg==1.0.0"]}}},
    )
    store = tmp_path / "profiles.json"
    _write_json(
        store,
        {
            "schema_version": 2,
            "profiles": {
                "only-keep": {
                    "enabled": ["keep"],
                    "disabled": [],
                    "entries": [
                        {"path": str(json_cfg.resolve()), "container": "mcpServers", "server": "keep", "disabled": False}
                    ],
                }
            },
        },
    )
    # --strict wants to disable `extra` in TOML -> exit 2, 0 writes
    assert (
        main(
            [
                "profile",
                "use",
                "only-keep",
                "--strict",
                "--file",
                str(store),
                "--path",
                str(json_cfg),
                "--path",
                str(toml_cfg),
                "--no-user",
            ]
        )
        == 2
    )
    capsys.readouterr()

    # Broken JSON alongside valid JSON -> exit 2, 0 writes
    bad = tmp_path / "bad.mcp.json"
    bad.write_text("{broken json", encoding="utf-8")
    before = json_cfg.read_bytes()
    assert main(["disable", "keep", "--path", str(bad), "--path", str(json_cfg), "--no-user"]) == 2
    capsys.readouterr()
    assert json_cfg.read_bytes() == before


# ---------------------------------------------------------------------------
# Contract C: profile shrink reporting, --save-as early-return fix, 0 targets
# ---------------------------------------------------------------------------


def test_c_shrink_four_flag_combos_within_and_over_budget(tmp_path: Path, capsys) -> None:
    def make_cfg(name: str) -> Path:
        return _write_json(
            tmp_path / name,
            {"mcpServers": {"clean": {"command": sys.executable, "args": [str(MOCK_SERVER), "clean"]}}},
        )

    # 1. Plan only (no --apply, no --save-as) -> no blanket "Dry run", explicit "Plan only"
    cfg1 = make_cfg("c1.mcp.json")
    before1 = cfg1.read_bytes()
    rc1 = main(["profile", "shrink", "--budget", "0", "--path", str(cfg1), "--no-user"])
    cap1 = capsys.readouterr()
    assert rc1 == 0
    assert "Plan only. No config or profile written." in cap1.out
    assert "Dry run" not in cap1.out
    assert "live" in cap1.err.lower()
    assert cfg1.read_bytes() == before1

    # 2. --save-as ONLY, ALREADY within budget (budget=6000) -> MUST still save AND print saved path!
    cfg2 = make_cfg("c2.mcp.json")
    store2 = tmp_path / "p2.json"
    before2 = cfg2.read_bytes()
    rc2 = main(
        [
            "profile",
            "shrink",
            "--budget",
            "6000",
            "--save-as",
            "slim",
            "--file",
            str(store2),
            "--path",
            str(cfg2),
            "--no-user",
        ]
    )
    cap2 = capsys.readouterr()
    assert rc2 == 0
    assert cfg2.read_bytes() == before2
    assert store2.exists()
    assert "Configs unchanged." in cap2.out
    assert "slim" in cap2.out
    assert str(store2) in cap2.out
    assert "Dry run" not in cap2.out

    # 3. --save-as ONLY, over budget (budget=0), JSON format -> saved_profile_path present, applied=False
    cfg3 = make_cfg("c3.mcp.json")
    store3 = tmp_path / "p3.json"
    rc3 = main(
        [
            "profile",
            "shrink",
            "--budget",
            "0",
            "--save-as",
            "tiny",
            "--file",
            str(store3),
            "--path",
            str(cfg3),
            "--no-user",
            "--format",
            "json",
        ]
    )
    cap3 = capsys.readouterr()
    assert rc3 == 0
    data3 = json.loads(cap3.out)
    assert data3["applied"] is False
    assert data3["updated_files"] == []
    assert data3["saved_profile"] == "tiny"
    assert data3["saved_profile_path"] == str(store3)
    assert store3.exists()

    # 4. Zero enabled targets: plan-only -> exit 0, --apply/--save-as -> exit 1 + valid JSON
    cfg_zero = _write_json(
        tmp_path / "zero.mcp.json",
        {"mcpServers": {"off": {"command": "uvx", "args": ["pkg==1.0.0"], "disabled": True}}},
    )
    store_zero = tmp_path / "p_zero.json"
    assert main(["profile", "shrink", "--budget", "6000", "--path", str(cfg_zero), "--no-user"]) == 0
    cap_z0 = capsys.readouterr()
    assert "Plan only. No config or profile written." in cap_z0.out

    rc_z1 = main(
        [
            "profile",
            "shrink",
            "--budget",
            "6000",
            "--save-as",
            "empty",
            "--file",
            str(store_zero),
            "--path",
            str(cfg_zero),
            "--no-user",
            "--format",
            "json",
        ]
    )
    cap_z1 = capsys.readouterr()
    assert rc_z1 == 1
    assert not store_zero.exists()
    dz1 = json.loads(cap_z1.out)
    assert dz1["saved_profile"] is None
    assert dz1["saved_profile_path"] is None
    assert dz1["updated_files"] == []


# ---------------------------------------------------------------------------
# Contract D: README.md / README.ko.md exact copy, 3-line zero-exec quickstart
# ---------------------------------------------------------------------------


def _extract_first_bash_block(markdown_text: str) -> list[str]:
    m = re.search(r"```bash\r?\n(.*?)\r?\n```", markdown_text, flags=re.DOTALL)
    assert m is not None, "Expected a ```bash code block in README"
    return [ln.strip() for ln in m.group(1).splitlines() if ln.strip() and not ln.strip().startswith("#")]


def test_d_readmes_match_agreed_quickstart_and_zero_exec_contract(tmp_path: Path, monkeypatch, capsys) -> None:
    en = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    ko = (REPO_ROOT / "README.ko.md").read_text(encoding="utf-8")

    # Agreed hero copy
    assert (
        "Audit MCP configs offline. Inspect tools and token budgets on trusted servers with X-Ray, "
        "then switch server profiles for each task."
    ) in en
    assert (
        "MCP 설정을 오프라인으로 검사하고, 신뢰하는 서버의 도구와 토큰 예산을 확인하세요. "
        "X-Ray로 도구의 권한 단서를 살펴보고 작업별 프로필로 서버 구성을 전환할 수 있습니다."
    ) in ko

    # Exact first 3-line zero-execution quick start in both READMEs
    expected_three = [
        "uvx mcp-audit-kit scan",
        "uvx mcp-audit-kit check --dry-run npx -y @playwright/mcp",
        "uvx mcp-audit-kit probe --dry-run",
    ]
    assert _extract_first_bash_block(en) == expected_three
    assert _extract_first_bash_block(ko) == expected_three

    # False Codex disable/enable hero claims removed
    assert "Claude/Cursor/VS Code/Codex/Zed (`disable`/`enable`)" not in en
    assert "Claude·Cursor·VS Code·Codex·Zed의 무거운 서버 끄기/켜기(`disable`/`enable`)" not in ko

    # Explicit backup scan example & profile shrink live warning present in both
    backup_scan_cmd = "uvx mcp-audit-kit scan .mcp.json.bak .mcp.json.orig.bak --no-user --no-config"
    assert backup_scan_cmd in en
    assert backup_scan_cmd in ko
    assert "profile shrink" in en
    assert "profile shrink" in ko

    # Running the 3 quick-start commands must trigger 0 probes and 0 config writes (exit codes 0, 1, 0)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path / "AppData" / "Roaming"))
    monkeypatch.chdir(tmp_path)
    cfg = _write_json(
        tmp_path / ".mcp.json",
        {"mcpServers": {"clean": {"command": sys.executable, "args": [str(MOCK_SERVER), "clean"]}}},
    )
    before = cfg.read_bytes()

    def forbid_probe(*args, **kwargs):
        raise AssertionError("Quick-start command must NOT invoke live probe_server!")

    monkeypatch.setattr("mcp_audit.cli.probe_server", forbid_probe)
    assert main(["scan"]) == 0
    capsys.readouterr()
    assert main(["check", "--dry-run", "npx", "-y", "@playwright/mcp"]) == 1
    capsys.readouterr()
    assert main(["probe", "--dry-run"]) == 0
    capsys.readouterr()
    assert cfg.read_bytes() == before
    assert list(tmp_path.iterdir()) == [cfg]


def test_b_v1_toml_profile_and_partial_missing_server_abort_without_writes(tmp_path: Path, capsys) -> None:
    json_cfg = _write_json(
        tmp_path / ".mcp.json",
        {
            "mcpServers": {
                "excel": {
                    "command": "uvx",
                    "args": ["excel-mcp-server==0.1.7"],
                    "env": {"GITHUB_TOKEN": FAKE_GH},
                }
            }
        },
    )
    toml_cfg = _make_toml_config(tmp_path / "config.toml", disabled=False, server="codex-only")
    json_before = json_cfg.read_bytes()

    # Legacy v1 profile targeting an enabled TOML server -> exit 2, 0 writes
    store = _write_json(
        tmp_path / "v1.json",
        {"schema_version": 1, "profiles": {"v1off": {"enabled": [], "disabled": ["codex-only"]}}},
    )
    assert main(["profile", "use", "v1off", "--file", str(store), "--path", str(toml_cfg), "--path", str(json_cfg), "--no-user"]) == 2
    cap_v1 = capsys.readouterr()
    assert "Unsupported TOML edit. No configuration files were changed." in cap_v1.err
    assert json_cfg.read_bytes() == json_before

    # Partial missing server on `disable excel missing-srv` -> exit 1, 0 writes
    assert main(["disable", "excel", "missing-srv", "--path", str(json_cfg), "--no-user"]) == 1
    capsys.readouterr()
    assert json_cfg.read_bytes() == json_before
    assert not (tmp_path / ".mcp.json.bak").exists()

    # Missing server on `fix --server missing-srv --apply` -> exit 1, 0 writes
    assert main(["fix", str(json_cfg), "--server", "missing-srv", "--no-user", "--apply"]) == 1
    capsys.readouterr()
    assert json_cfg.read_bytes() == json_before
    assert not (tmp_path / ".mcp.json.bak").exists()


def test_c_shrink_store_replace_failure_rolls_back_config_and_backups_and_toml_stays_uneditable(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    cfg = _write_json(
        tmp_path / ".mcp.json",
        {"mcpServers": {"clean": {"command": sys.executable, "args": [str(MOCK_SERVER), "clean"]}}},
    )
    store = tmp_path / "profiles.json"
    before = cfg.read_bytes()

    real_replace = os.replace

    def fail_store_replace(src, dst):
        if Path(dst).resolve() == store.resolve():
            raise OSError("simulated profile store replacement failure")
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", fail_store_replace)
    rc = main(
        [
            "profile",
            "shrink",
            "--budget",
            "0",
            "--apply",
            "--save-as",
            "slim",
            "--file",
            str(store),
            "--path",
            str(cfg),
            "--no-user",
            "--format",
            "json",
        ]
    )
    cap = capsys.readouterr()
    assert rc == 2
    assert cap.out.strip() == ""  # Must not emit success JSON on error 2
    assert cfg.read_bytes() == before
    assert not (tmp_path / ".mcp.json.bak").exists()
    assert not (tmp_path / ".mcp.json.orig.bak").exists()
    assert not store.exists()

    # Uneditable TOML server stays in calculation and yields budget_met=False (exit 1)
    monkeypatch.setattr(os, "replace", real_replace)
    toml_cfg = tmp_path / "config.toml"
    toml_cfg.write_text(
        "[mcp_servers.toml_clean]\n"
        f'command = {json.dumps(sys.executable)}\n'
        f'args = [{json.dumps(str(MOCK_SERVER))}, "clean"]\n',
        encoding="utf-8",
    )
    rc_toml = main(["profile", "shrink", "--budget", "0", "--path", str(toml_cfg), "--no-user", "--format", "json"])
    cap_toml = capsys.readouterr()
    assert rc_toml == 1
    data_toml = json.loads(cap_toml.out)
    assert data_toml["budget_met"] is False
    assert data_toml["uneditable_servers"] == ["toml_clean"]
    assert data_toml["to_disable"] == []


def test_d_profile_shrink_help_documents_live_probe_and_save_as_behavior(monkeypatch, capsys) -> None:
    for cols in ("80", "120"):
        monkeypatch.setenv("COLUMNS", cols)
        with pytest.raises(SystemExit) as exc:
            main(["profile", "shrink", "--help"])
        assert exc.value.code == 0
        help_text = " ".join(capsys.readouterr().out.lower().split())
        assert "live" in help_text
        assert "--apply" in help_text
        assert "--save-as" in help_text
        assert "independently of --apply" in help_text
        assert "dry-run preview only" not in help_text
        assert "exit 1" in help_text


# ---------------------------------------------------------------------------
# Codex Review Regressions: C1, H1-H6, M1-M7
# ---------------------------------------------------------------------------


def test_c1_workflow_yaml_files_have_no_unquoted_colon_in_step_names() -> None:
    yaml_files = [REPO_ROOT / "action.yml", *sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml"))]
    assert len(yaml_files) >= 4
    for path in yaml_files:
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            m = re.match(r"^\s*-?\s*name:\s+(.+)$", line)
            if not m:
                continue
            val = m.group(1).strip()
            if not (val.startswith('"') or val.startswith("'")):
                assert ": " not in val, f"Unquoted ': ' in YAML name at {path.name}:{lineno}: {line}"
        try:
            import yaml  # type: ignore[import-not-found]
        except ImportError:
            pass
        else:
            parsed = yaml.safe_load(text)
            assert isinstance(parsed, dict), f"Failed to parse {path.name} as YAML mapping"


def test_h1_v1_profile_missing_server_exits_1_and_never_disables_other_servers(tmp_path: Path, capsys) -> None:
    cfg = _write_json(
        tmp_path / "b.json",
        {"mcpServers": {"excel": {"command": "python", "args": ["srv.py"]}}},
    )
    store = _write_json(
        tmp_path / "v1.json",
        {
            "schema_version": 1,
            "profiles": {
                "only": {"enabled": ["gone"]},
                "mixed": {"disabled": ["excel", "gone"]},
            },
        },
    )
    before = cfg.read_bytes()

    for argv in (
        ["profile", "use", "only", "--strict", "--file", str(store), "--path", str(cfg), "--no-user"],
        ["profile", "use", "only", "--strict", "--dry-run", "--file", str(store), "--path", str(cfg), "--no-user"],
        ["profile", "use", "only", "--file", str(store), "--path", str(cfg), "--no-user"],
        ["profile", "use", "mixed", "--file", str(store), "--path", str(cfg), "--no-user"],
        ["profile", "use", "mixed", "--dry-run", "--file", str(store), "--path", str(cfg), "--no-user"],
    ):
        assert main(argv) == 1, f"Expected exit 1 for {argv}"
        cap = capsys.readouterr()
        assert "Configs already match" not in cap.out
        assert cfg.read_bytes() == before
        assert not (tmp_path / "b.json.bak").exists()
        assert not (tmp_path / "b.json.orig.bak").exists()


def test_h2_parenthesized_independent_server_not_matched_by_base_name(tmp_path: Path, capsys) -> None:
    cfg = _write_json(
        tmp_path / "c.json",
        {
            "mcpServers": {
                "excel": {"command": "python", "args": ["a.py"]},
                "excel (archive)": {"command": "python", "args": ["b.py"]},
            }
        },
    )
    assert main(["disable", "excel", "--path", str(cfg), "--no-user", "--no-backup"]) == 0
    out = capsys.readouterr().out
    assert "excel (archive)" not in out
    data = json.loads(cfg.read_text(encoding="utf-8"))
    assert data["mcpServers"]["excel"]["disabled"] is True
    assert "disabled" not in data["mcpServers"]["excel (archive)"]

    # JSON `excel` + unrelated TOML `excel (archive)` must succeed (exit 0)
    j2 = _write_json(tmp_path / "j2.json", {"mcpServers": {"excel": {"command": "python"}}})
    t2 = tmp_path / "t2.toml"
    t2.write_text('[mcp_servers."excel (archive)"]\ncommand = "python"\n', encoding="utf-8")
    t2_before = t2.read_bytes()
    assert main(["disable", "excel", "--path", str(j2), "--path", str(t2), "--no-user", "--no-backup"]) == 0
    capsys.readouterr()
    assert json.loads(j2.read_text(encoding="utf-8"))["mcpServers"]["excel"]["disabled"] is True
    assert t2.read_bytes() == t2_before


def test_h3_codex_http_headers_and_json_httpheaders_and_zed_command_env(tmp_path: Path, capsys) -> None:
    raw_tok = "ghp_" + "W" * 32
    toml_cfg = tmp_path / "config.toml"
    toml_cfg.write_text(
        "[mcp_servers.excel]\n"
        'url = "https://example.invalid/mcp"\n'
        f'http_headers = {{ Authorization = "Bearer {raw_tok}" }}\n',
        encoding="utf-8",
    )

    # 1. scan detects MA001 in Codex http_headers
    assert main(["scan", str(toml_cfg), "--no-user", "--no-config", "--format", "json", "--fail-on", "high"]) == 1
    scan_data = json.loads(capsys.readouterr().out)
    assert any(f["rule_id"] == "MA001" for f in scan_data["findings"])

    # 2. fix on TOML alone and mixed JSON+TOML exits 2 with 0 writes
    json_cfg = _write_json(
        tmp_path / "a.json",
        {
            "mcpServers": {
                "gh": {
                    "command": "uvx",
                    "args": ["pkg==1.0.0"],
                    "env": {"GITHUB_TOKEN": raw_tok},
                }
            }
        },
    )
    json_before = json_cfg.read_bytes()
    assert main(["fix", str(toml_cfg), "--apply", "--no-user"]) == 2
    capsys.readouterr()
    assert main(["fix", str(json_cfg), str(toml_cfg), "--apply", "--no-user"]) == 2
    capsys.readouterr()
    assert json_cfg.read_bytes() == json_before
    assert not (tmp_path / "a.json.bak").exists()

    # 3. JSON httpHeaders.Authorization + Zed context_servers.<name>.command.env migrated in place
    nested_cfg = _write_json(
        tmp_path / "nested.json",
        {
            "mcpServers": {
                "remote": {
                    "url": "https://api.example.invalid/mcp",
                    "httpHeaders": {"Authorization": f"Bearer {raw_tok}"},
                }
            },
            "context_servers": {
                "zed-gh": {
                    "command": {
                        "path": "uvx",
                        "args": ["mcp-server-github==1.0.0"],
                        "env": {"GITHUB_TOKEN": raw_tok},
                    }
                }
            },
        },
    )
    assert main(["fix", str(nested_cfg), "--apply", "--no-user", "--no-backup"]) == 0
    cap_fix = capsys.readouterr()
    assert raw_tok not in cap_fix.out
    assert raw_tok not in cap_fix.err
    updated = json.loads(nested_cfg.read_text(encoding="utf-8"))
    assert updated["mcpServers"]["remote"]["httpHeaders"]["Authorization"] == "Bearer ${REMOTE_TOKEN}"
    assert updated["context_servers"]["zed-gh"]["command"]["env"]["GITHUB_TOKEN"] == "${GITHUB_TOKEN}"


def test_h4_redacts_secrets_and_escapes_newlines_across_all_outputs(tmp_path: Path, capsys) -> None:
    raw_tok = "ghp_" + "W" * 32
    secret_cfg = _write_json(
        tmp_path / f"cfg_{raw_tok}.json",
        {
            "mcpServers": {
                f"{raw_tok}\nTESTLINE": {
                    "command": sys.executable,
                    "args": [str(MOCK_SERVER), "clean"],
                    "env": {"GITHUB_TOKEN": raw_tok},
                }
            }
        },
    )

    # 1. probe --dry-run (table & json)
    for fmt in ("table", "json"):
        assert main(["probe", str(secret_cfg), "--no-user", "--no-config", "--dry-run", "--format", fmt]) == 0
        cap = capsys.readouterr()
        assert raw_tok not in cap.out
        assert raw_tok not in cap.err
        if fmt == "json":
            json.loads(cap.out)
        else:
            assert "\nTESTLINE" not in cap.out

    # 2. profile shrink --budget 0 (table & json)
    for fmt in ("table", "json"):
        assert main(["profile", "shrink", "--budget", "0", "--path", str(secret_cfg), "--no-user", "--format", fmt]) == 0
        cap = capsys.readouterr()
        assert raw_tok not in cap.out
        assert raw_tok not in cap.err
        if fmt == "json":
            json.loads(cap.out)
        else:
            assert "\nTESTLINE" not in cap.out

    # 3. fix --apply env reminder path.name must not leak raw_tok
    assert main(["fix", str(secret_cfg), "--apply", "--no-user", "--no-backup"]) == 0
    cap_fix = capsys.readouterr()
    assert raw_tok not in cap_fix.out
    assert raw_tok not in cap_fix.err
    assert "\nTESTLINE" not in cap_fix.out

    # 4. disable server name with secret + newline must not leak raw_tok or inject line
    assert main(["disable", f"{raw_tok}\nTESTLINE", "--path", str(secret_cfg), "--no-user", "--no-backup"]) == 0
    cap_dis = capsys.readouterr()
    assert raw_tok not in cap_dis.out
    assert raw_tok not in cap_dis.err
    assert "\nTESTLINE" not in cap_dis.out


def test_h5_audit_outputs_cannot_overwrite_adjacent_backups(tmp_path: Path, capsys) -> None:
    cfg = _write_json(
        tmp_path / "a.json",
        {
            "mcpServers": {
                "clean": {
                    "command": sys.executable,
                    "args": [str(MOCK_SERVER), "clean"],
                    "env": {"GITHUB_TOKEN": FAKE_GH},
                }
            }
        },
    )
    assert main(["fix", str(cfg), "--apply", "--no-user"]) == 0
    capsys.readouterr()
    bak = tmp_path / "a.json.bak"
    orig = tmp_path / "a.json.orig.bak"
    bak_bytes = bak.read_bytes()
    orig_bytes = orig.read_bytes()

    assert main(["scan", str(cfg), "--summary-output", str(orig), "--no-user", "--no-config", "--fail-on", "none"]) == 2
    capsys.readouterr()
    assert orig.read_bytes() == orig_bytes

    assert main(["scan", str(cfg), "--output", str(bak), "--no-user", "--no-config", "--fail-on", "none"]) == 2
    capsys.readouterr()
    assert bak.read_bytes() == bak_bytes

    assert main(["probe", str(cfg), "--save-baseline", str(orig), "--no-user", "--no-config", "--fail-on", "none"]) == 2
    capsys.readouterr()
    assert orig.read_bytes() == orig_bytes


def test_h6_corrupted_non_dict_server_entry_aborts_with_exit_2(tmp_path: Path, capsys) -> None:
    cfg = _write_json(
        tmp_path / "e.json",
        {"mcpServers": {"excel": {"command": "python"}, "bad": None}},
    )
    before = cfg.read_bytes()

    for argv in (
        ["disable", "excel", "bad", "--path", str(cfg), "--no-user"],
        ["disable", "excel", "bad", "--dry-run", "--path", str(cfg), "--no-user"],
        ["fix", str(cfg), "--apply", "--no-user"],
    ):
        assert main(argv) == 2, f"Expected exit 2 for {argv}"
        capsys.readouterr()
        assert cfg.read_bytes() == before
        assert not (tmp_path / "e.json.bak").exists()
        assert not (tmp_path / "e.json.orig.bak").exists()


def test_m1_empty_or_whitespace_save_as_rejected_before_probing(tmp_path: Path, monkeypatch, capsys) -> None:
    cfg = _write_json(
        tmp_path / "real.json",
        {"mcpServers": {"clean": {"command": sys.executable, "args": [str(MOCK_SERVER), "clean"]}}},
    )
    store = tmp_path / "empty.json"
    before = cfg.read_bytes()

    def forbid_probe(*args, **kwargs):
        raise AssertionError("Empty --save-as must fail before probing!")

    monkeypatch.setattr("mcp_audit.cli.probe_server", forbid_probe)
    for bad_name in ("", "   "):
        rc = main(
            [
                "profile",
                "shrink",
                "--budget",
                "0",
                "--apply",
                f"--save-as={bad_name}",
                "--file",
                str(store),
                "--path",
                str(cfg),
                "--no-user",
                "--format",
                "json",
            ]
        )
        cap = capsys.readouterr()
        assert rc == 2
        assert cap.out.strip() == ""
        assert cfg.read_bytes() == before
        assert not store.exists()
        assert not (tmp_path / "real.json.bak").exists()


def test_m2_json_output_valid_under_ascii_backslashreplace_subprocess(tmp_path: Path) -> None:
    import subprocess

    cfg = _write_json(
        tmp_path / "uni.json",
        {"mcpServers": {"한글👩‍💻": {"command": sys.executable, "args": [str(MOCK_SERVER), "clean"]}}},
    )
    for io_enc in ("utf-8:strict", "ascii:strict", "ascii:backslashreplace"):
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = io_enc
        env["PYTHONPATH"] = str(REPO_ROOT / "src")
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "mcp_audit",
                "profile",
                "shrink",
                "--budget",
                "0",
                "--path",
                str(cfg),
                "--no-user",
                "--format",
                "json",
            ],
            capture_output=True,
            env=env,
            timeout=30,
        )
        assert proc.returncode == 0, f"{io_enc} failed: {proc.stderr.decode('utf-8', errors='replace')}"
        parsed = json.loads(proc.stdout.decode("utf-8"))
        assert parsed["to_disable"][0]["server"] == "한글👩‍💻"


def test_m3_m4_no_op_preserves_bytes_and_jsonc_emits_comment_warning_on_write(tmp_path: Path, capsys) -> None:
    # M3: Zed server without explicit `enabled` is ALREADY enabled -> `enable` must be a no-op
    zed_cfg = tmp_path / "zed.json"
    zed_text = '// keep comment\n{\n  "context_servers": {\n    "zed": {"command": "python"}\n  }\n}\n'
    zed_cfg.write_text(zed_text, encoding="utf-8")
    assert main(["enable", "zed", "--path", str(zed_cfg), "--no-user"]) == 0
    capsys.readouterr()
    assert zed_cfg.read_text(encoding="utf-8") == zed_text
    assert not (tmp_path / "zed.json.bak").exists()

    # M3: Standard server with `"enabled": false` is ALREADY disabled -> `disable` must be a no-op
    std_dis = tmp_path / "std_dis.json"
    std_text = '// keep\n{"mcpServers": {"s": {"command": "python", "enabled": false}}}\n'
    std_dis.write_text(std_text, encoding="utf-8")
    assert main(["disable", "s", "--path", str(std_dis), "--no-user"]) == 0
    capsys.readouterr()
    assert std_dis.read_text(encoding="utf-8") == std_text
    assert not (tmp_path / "std_dis.json.bak").exists()

    # M4: Actual JSONC edit via `disable` emits comment-loss warning on stderr
    jsonc_cfg = tmp_path / "commented.json"
    jsonc_cfg.write_text(
        '// keep\n{"mcpServers": {"demo": {"command": "python", "args": ["srv.py"]}}}\n',
        encoding="utf-8",
    )
    assert main(["disable", "demo", "--path", str(jsonc_cfg), "--no-user", "--no-backup"]) == 0
    cap_m4 = capsys.readouterr()
    assert "comment" in cap_m4.err.lower()


def test_m5_toml_hint_gives_valid_cli_invocation_for_fix_and_toggle(tmp_path: Path, capsys) -> None:
    toml_cfg = _make_toml_config(tmp_path / "config.toml", disabled=False, secret=FAKE_GH, server="excel")
    assert main(["fix", str(toml_cfg), "--no-user"]) == 2
    err_fix = capsys.readouterr().err
    assert "--path" not in err_fix

    assert main(["disable", "excel", "--path", str(toml_cfg), "--no-user"]) == 2
    err_dis = capsys.readouterr().err
    assert "--path" in err_dis


