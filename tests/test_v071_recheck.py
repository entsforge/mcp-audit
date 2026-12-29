"""Release checks for scoped edits, credential handling and backup isolation."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp_audit.cli import main
from mcp_audit.discovery import parse_config_file
from mcp_audit.probe import probe_server

PAT = "ghp_" + "W" * 32
MOCK = Path(__file__).resolve().parents[1] / "examples" / "mock_mcp_server.py"
FIELDS = ("headers", "httpHeaders", "http_headers")
REF = "Bearer ${AUDIT_TEST_TOKEN}"
SECRET = f"Bearer {PAT}"


def write(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def snapshot(folder):
    return {p.name: p.read_bytes() for p in folder.iterdir()}


def projects(*paths):
    return {p: {"mcpServers": {"excel": {"command": "python"}}} for p in paths}


def test_r1_strict_only_disables_the_other_project(tmp_path, capsys):
    cfg = write(tmp_path / "strict.json", {"projects": projects("/demo/archive", "/demo/live")})
    store = write(
        tmp_path / "v1.json",
        {
            "schema_version": 1,
            "profiles": {"only": {"enabled": ["excel (archive)"]}},
        },
    )
    args = [
        "profile",
        "use",
        "only",
        "--strict",
        "--file",
        str(store),
        "--path",
        str(cfg),
        "--no-user",
    ]
    before = snapshot(tmp_path)
    assert main([*args, "--dry-run"]) == 0
    preview = capsys.readouterr().out
    assert snapshot(tmp_path) == before
    assert main(args) == 0
    expected = projects("/demo/archive", "/demo/live")
    expected["/demo/live"]["mcpServers"]["excel"]["disabled"] = True
    assert json.loads(cfg.read_bytes()) == {"projects": expected}
    assert preview.count('"disabled": true') == 1


@pytest.mark.parametrize(("name", "status"), [("gone", 1), ("excel", 2)])
def test_r1_strict_rejects_missing_or_ambiguous_before_writing(tmp_path, name, status):
    cfg = write(tmp_path / "strict.json", {"projects": projects("/demo/archive", "/demo/live")})
    store = write(tmp_path / "v1.json", {"profiles": {"only": {"enabled": [name]}}})
    before = snapshot(tmp_path)
    assert (
        main(
            [
                "profile",
                "use",
                "only",
                "--strict",
                "--file",
                str(store),
                "--path",
                str(cfg),
                "--no-user",
            ]
        )
        == status
    )
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("literal", [*FIELDS, None])
@pytest.mark.parametrize("toml", [False, True])
def test_r2_header_fields_scan_and_fix(tmp_path, capsys, reverse, literal, toml):
    fields = {
        k: {"Authorization": SECRET if k == literal else REF}
        for k in (reversed(FIELDS) if reverse else FIELDS)
    }
    url = "https://example.invalid/mcp"
    if toml:
        cfg = tmp_path / "a.toml"
        cfg.write_text(
            f'[mcp_servers.demo]\nurl = "{url}"\n'
            + "".join(
                f'[mcp_servers.demo.{k}]\nAuthorization = "{v["Authorization"]}"\n'
                for k, v in fields.items()
            ),
            encoding="utf-8",
        )
    else:
        cfg = write(tmp_path / "a.json", {"mcpServers": {"demo": {"url": url, **fields}}})

    scan = main(["scan", str(cfg), "--no-user", "--no-config", "--format", "json"])
    output = capsys.readouterr()
    assert PAT not in output.out + output.err
    ids = {f["rule_id"] for f in json.loads(output.out)["findings"]}
    companion = write(
        tmp_path / "other.json",
        {
            "mcpServers": {"other": {"command": "python", "env": {"GITHUB_TOKEN": PAT}}},
        },
    )
    before = snapshot(tmp_path)
    fix = main(["fix", str(cfg), str(companion), "--apply", "--no-user"])
    output = capsys.readouterr()
    assert PAT not in output.out + output.err
    if toml and literal:
        assert (fix, snapshot(tmp_path)) == (2, before)
    else:
        assert fix == 0
        assert PAT not in companion.read_text(encoding="utf-8")
        if not toml:
            updated = json.loads(cfg.read_bytes())["mcpServers"]["demo"]
            for field in FIELDS:
                expected = "Bearer ${DEMO_TOKEN}" if field == literal else REF
                assert updated[field]["Authorization"] == expected
        if not literal:
            assert cfg.read_bytes() == before[cfg.name]
    assert (scan, "MA001" in ids) == (int(bool(literal)), bool(literal))


def test_r2_http_probe_keeps_effective_headers_and_interpolation(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_TEST_TOKEN", "local-test")
    cfg = write(
        tmp_path / "a.json",
        {
            "mcpServers": {
                "demo": {
                    "url": "https://example.invalid/mcp",
                    "http_headers": {"Authorization": REF},
                    "httpHeaders": {"Authorization": "Bearer intermediate", "X-Second": "two"},
                    "headers": {"Authorization": SECRET, "X-First": "one"},
                }
            }
        },
    )
    server = parse_config_file(cfg).servers[0]
    with patch("mcp_audit.probe.urllib.request.build_opener") as build:
        send = build.return_value.open
        response = send.return_value.__enter__.return_value
        response.headers = {}
        response.read.return_value = b'{"result":{"tools":[]}}'
        assert probe_server(server).ok
        assert send.call_count == 3
        for call in send.call_args_list:
            sent = {k.lower(): v for k, v in call.args[0].header_items()}
            assert sent["authorization"] == "Bearer local-test"
            assert (sent["x-first"], sent["x-second"]) == ("one", "two")


def test_r3_profile_displays_are_safe_but_original_keys_round_trip(tmp_path, capsys):
    name = PAT + "\nTESTLINE\x1b[31m"
    desc = "notes " + PAT + "\r\nNEXT\x1b[0m"
    cfg = write(tmp_path / f"cfg_{PAT}.json", {"mcpServers": {name: {"command": "python"}}})
    store = tmp_path / f"p_{PAT}.json"
    opts = ["--file", str(store), "--path", str(cfg), "--no-user"]
    outputs = []
    assert main(["profile", "save", PAT, "-d", desc, *opts]) == 0
    outputs.append(capsys.readouterr())
    raw = json.loads(store.read_bytes())["profiles"][PAT]
    assert raw["description"] == desc and raw["entries"][0]["server"] == name
    assert Path(raw["entries"][0]["path"]) == cfg.resolve()
    for fmt in ("table", "json"):
        assert main(["profile", "list", "--file", str(store), "--format", fmt]) == 0
        outputs.append(capsys.readouterr())
    listed = json.loads(outputs[-1].out)["profiles"]
    assert len(listed) == 1
    write(cfg, {"mcpServers": {name: {"command": "python", "disabled": True}}})
    assert main(["profile", "use", PAT, *opts]) == 0
    outputs.append(capsys.readouterr())
    assert json.loads(cfg.read_bytes())["mcpServers"] == {name: {"command": "python"}}
    assert main(["profile", "delete", PAT, "--file", str(store)]) == 0
    outputs.append(capsys.readouterr())
    for out, err in outputs:
        assert PAT not in out + err
        assert not any(c in out + err for c in ("\x1b", "\r", "\nNEXT", "\nTESTLINE"))
    assert PAT not in json.dumps(listed)


@pytest.mark.parametrize("fmt", ["json", "table"])
def test_r3_shrink_save_and_restore(tmp_path, capsys, fmt):
    name = PAT + "\nTESTLINE"
    cfg = write(
        tmp_path / "a.json",
        {
            "mcpServers": {
                name: {"command": sys.executable, "args": ["-B", str(MOCK), "clean"]},
            }
        },
    )
    store = tmp_path / f"p_{PAT}.json"
    opts = ["--file", str(store), "--path", str(cfg), "--no-user"]
    assert (
        main(["profile", "shrink", "--budget", "0", "--format", fmt, "--save-as", PAT, *opts]) == 0
    )
    out, err = capsys.readouterr()
    assert PAT not in out + err and "\nTESTLINE" not in out + err
    if fmt == "json":
        assert json.loads(out)["saved_profile"]
    assert json.loads(store.read_bytes())["profiles"][PAT]["entries"][0]["server"] == name
    assert main(["profile", "use", PAT, *opts]) == 0
    assert json.loads(cfg.read_bytes())["mcpServers"][name]["disabled"] is True
    out, err = capsys.readouterr()
    assert PAT not in out + err and "\nTESTLINE" not in out + err


@pytest.mark.parametrize("name", ["excel", "excel (archive)"])
def test_r4_exact_wins_globally_and_toggles_all_exact_clients(tmp_path, name):
    first = write(
        tmp_path / "a.json",
        {"projects": projects("/demo/archive")}
        if "(" in name
        else {"mcpServers": {" excel ": {"command": "python"}}},
    )
    before = first.read_bytes()
    others = [
        write(tmp_path / f"{i}.json", {"mcpServers": {name: {"command": "python"}}})
        for i in range(2)
    ]
    opts = ["--no-user", *[x for p in (first, *others) for x in ("--path", str(p))]]
    for action in ("disable", "enable"):
        assert main([action, name, *opts]) == 0
        assert first.read_bytes() == before
        assert not list(tmp_path.glob("a.json.*bak"))
        for cfg in others:
            server = json.loads(cfg.read_bytes())["mcpServers"][name]
            assert server.get("disabled", False) == (action == "disable")


@pytest.mark.parametrize("alias", [True, False])
def test_r4_fallback_requires_one_target(tmp_path, alias):
    name = "excel (archive)" if alias else "excel"
    first = write(
        tmp_path / "a.json",
        {"projects": projects("/one/archive")}
        if alias
        else {"mcpServers": {" excel": {"command": "python"}}},
    )
    other = write(
        tmp_path / "b.json",
        {"projects": projects("/two/archive")}
        if alias
        else {"mcpServers": {"excel ": {"command": "python"}}},
    )
    before = snapshot(tmp_path)
    args = ["disable", name, "--no-user", "--path", str(first)]
    for flags in ([], ["--dry-run"]):
        assert main([*args, "--path", str(other), *flags]) == 2
        assert snapshot(tmp_path) == before
    assert main(args) == 0
    changed = json.loads(first.read_bytes())
    entry = (
        changed["projects"]["/one/archive"]["mcpServers"]["excel"]
        if alias
        else changed["mcpServers"][" excel"]
    )
    assert entry["disabled"] is True
    assert other.read_bytes() == before[other.name]


@pytest.mark.parametrize("action", ["save", "shrink"])
@pytest.mark.parametrize("suffix", [".bak", ".orig.bak"])
@pytest.mark.parametrize("state", ["absent", "existing", "hardlink"])
def test_r5_profile_cannot_claim_backup_before_probe(tmp_path, action, suffix, state):
    cfg = write(tmp_path / "a.json", {"mcpServers": {"demo": {"command": "python"}}})
    backup = tmp_path / (cfg.name + suffix)
    if state != "absent":
        # Valid store bytes ensure JSON schema checks cannot mask a path-check failure.
        write(backup, {"profiles": {"old": {"enabled": ["demo"]}}})
    store = backup
    if state == "hardlink":
        store = tmp_path / "alias.json"
        store.hardlink_to(backup)
    args = ["save", "new"] if action == "save" else ["shrink", "--budget", "0", "--save-as", "new"]
    before = snapshot(tmp_path)
    with patch(
        "mcp_audit.cli.probe_server", side_effect=AssertionError("probe before validation")
    ) as probe:
        assert main(["profile", *args, "--file", str(store), "--path", str(cfg), "--no-user"]) == 2
        probe.assert_not_called()
    assert snapshot(tmp_path) == before
    if state == "hardlink":
        assert backup.samefile(store)


def test_r3_masked_profile_names_do_not_collapse(tmp_path, capsys):
    names = [PAT, "ghp_" + "X" * 32]
    store = write(
        tmp_path / "db.json",
        {"profiles": {name: {"description": str(i)} for i, name in enumerate(names)}},
    )
    assert main(["profile", "list", "--file", str(store), "--format", "json"]) == 0
    out, err = capsys.readouterr()
    assert all(name not in out + err for name in names)
    shown = json.loads(out)["profiles"]
    assert sorted(p["description"] for p in shown.values()) == ["0", "1"]


def test_r3_invalid_shrink_name_cannot_inject_stderr(tmp_path, capsys):
    bad = PAT + "\nFORGED\x1b[31m"
    assert (
        main(
            [
                "profile",
                "shrink",
                "--no-user",
                "--budget",
                "0",
                "--save-as",
                bad,
                "--file",
                str(tmp_path / "db.json"),
            ]
        )
        == 2
    )
    out, err = capsys.readouterr()
    assert not out and err and PAT not in err
    assert "\nFORGED" not in err and "\x1b" not in err


@pytest.mark.parametrize("action", ["save", "shrink"])
def test_r5_hardlinked_config_rejected_before_reading_store(tmp_path, action):
    cfg = write(tmp_path / "a.json", {"mcpServers": {"demo": {"command": "python"}}})
    alias = tmp_path / "alias.json"
    alias.hardlink_to(cfg)
    args = ["save", "new"] if action == "save" else ["shrink", "--budget", "0", "--save-as", "new"]
    with patch("mcp_audit.cli.load_profiles", side_effect=AssertionError("opened config as store")):
        assert main(["profile", *args, "--file", str(alias), "--path", str(cfg), "--no-user"]) == 2
    assert alias.samefile(cfg)


def test_r4_bulk_toggle_does_not_skip_malformed_list_target(tmp_path):
    cfg = write(
        tmp_path / "one.json", {"mcpServers": [{"name": "good", "command": "python"}, None]}
    )
    other = write(tmp_path / "two.json", {"mcpServers": {"server-2": {"command": "python"}}})
    args = ["disable", "server-2", "--no-user", "--path", str(cfg), "--path", str(other)]
    before = snapshot(tmp_path)
    assert main([*args, "--dry-run"]) == 2
    assert main(args) == 2
    assert snapshot(tmp_path) == before


def test_r4_list_toggle_preserves_positions(tmp_path):
    cfg = write(tmp_path / "a.json", {"mcpServers": [{"command": "python"}, {"name": "named"}]})
    assert main(["disable", "server-1", "--no-user", "--path", str(cfg)]) == 0
    assert json.loads(cfg.read_bytes())["mcpServers"] == [
        {"command": "python", "disabled": True},
        {"name": "named"},
    ]
