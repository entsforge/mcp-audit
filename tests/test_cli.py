"""Tests for output formatters and CLI subcommands."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from mcp_audit.cli import build_parser, main
from mcp_audit.formatters import format_json, format_markdown, format_sarif, format_table
from mcp_audit.models import AuditReport, ConfigFile, Finding, Severity

MOCK_SERVER = Path(__file__).resolve().parent.parent / "examples" / "mock_mcp_server.py"


def _sample_report() -> AuditReport:
    return AuditReport(
        configs=[ConfigFile(path=Path("sample.mcp.json"), client="claude-code", scope="workspace")],
        findings=[
            Finding(
                rule_id="MA001",
                severity=Severity.CRITICAL,
                title="Hardcoded secret",
                message="OpenAI API key found in env `OPENAI_API_KEY` (sk-p...0000).",
                remediation="Use ${OPENAI_API_KEY} instead.",
                source_file=Path("sample.mcp.json"),
                server_name="demo",
            )
        ],
    )


def test_formatters_produce_valid_outputs() -> None:
    report = _sample_report()

    table = format_table(report, color=False)
    assert "MA001" in table
    assert "CRITICAL" in table

    parsed_json = json.loads(format_json(report))
    assert parsed_json["summary"]["findings"] == 1
    assert parsed_json["findings"][0]["rule_id"] == "MA001"

    md = format_markdown(report)
    assert "## mcp-audit Report" in md
    assert "`MA001`" in md

    sarif = json.loads(format_sarif(report))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "mcp-audit"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "MA001"
    assert sarif["runs"][0]["results"][0]["level"] == "error"


def test_cli_rules_and_discover(tmp_path: Path, capsys) -> None:
    assert main(["rules", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "MA001" in out
    assert "MA105" in out

    cfg = tmp_path / ".mcp.json"
    cfg.write_text('{"mcpServers": {"s": {"command": "python"}}}', encoding="utf-8")
    assert main(["discover", str(cfg), "--no-user", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "s (stdio)" in out


def test_cli_scan_and_probe_with_sarif_output(tmp_path: Path) -> None:
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "poisoned": {
                        "command": sys.executable,
                        "args": [str(MOCK_SERVER), "poisoned"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    sarif_out = tmp_path / "report.sarif"
    code = main(
        [
            "probe",
            str(cfg),
            "--no-user",
            "--format",
            "sarif",
            "--output",
            str(sarif_out),
            "--fail-on",
            "high",
        ]
    )
    assert code == 1
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert "MA101" in rule_ids


def test_cli_fail_on_none_returns_zero(tmp_path: Path, capsys) -> None:
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(
        '{"mcpServers": {"bad": {"url": "http://remote.example.com/mcp"}}}',
        encoding="utf-8",
    )
    code = main(["scan", str(cfg), "--no-user", "--format", "json", "--fail-on", "none"])
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert any(f["rule_id"] == "MA004" for f in data["findings"])


def test_cli_init_creates_policy_file(tmp_path: Path) -> None:
    target = tmp_path / ".mcp-audit.toml"
    assert main(["init", "--path", str(target)]) == 0
    assert target.is_file()
    assert "max_server_tokens = 3000" in target.read_text(encoding="utf-8")
    # Refuses overwrite without --force
    assert main(["init", "--path", str(target)]) == 1
    assert main(["init", "--path", str(target), "--force"]) == 0


def test_cli_probe_sort_and_baseline_workflow(tmp_path: Path, capsys) -> None:
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "alpha-clean": {
                        "command": sys.executable,
                        "args": [str(MOCK_SERVER), "clean"],
                    },
                    "zeta-bloated": {
                        "command": sys.executable,
                        "args": [str(MOCK_SERVER), "bloated"],
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    baseline_file = tmp_path / "baseline.json"

    # Sort by tokens descending & save baseline
    code = main(
        [
            "probe",
            str(cfg),
            "--no-user",
            "--sort",
            "tokens",
            "--save-baseline",
            str(baseline_file),
            "--format",
            "json",
            "--fail-on",
            "none",
        ]
    )
    assert code == 0
    assert baseline_file.is_file()
    data = json.loads(capsys.readouterr().out)
    assert data["probes"][0]["server_name"] == "zeta-bloated"
    assert data["probes"][1]["server_name"] == "alpha-clean"

    # Verify clean baseline check produces 0 MA106 findings
    code2 = main(
        [
            "probe",
            str(cfg),
            "--no-user",
            "--baseline",
            str(baseline_file),
            "--format",
            "json",
            "--fail-on",
            "none",
        ]
    )
    assert code2 == 0
    data2 = json.loads(capsys.readouterr().out)
    assert not any(f["rule_id"] == "MA106" for f in data2["findings"])

    # Mutate alpha-clean -> poisoned (simulating rug-pull!) and verify MA106 triggers exit code 1
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "alpha-clean": {
                        "command": sys.executable,
                        "args": [str(MOCK_SERVER), "poisoned"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    code3 = main(
        [
            "probe",
            str(cfg),
            "--no-user",
            "--baseline",
            str(baseline_file),
            "--format",
            "json",
            "--fail-on",
            "high",
        ]
    )
    assert code3 == 1
    data3 = json.loads(capsys.readouterr().out)
    assert any(f["rule_id"] == "MA106" for f in data3["findings"])


def test_cli_quiet_prints_summary_only(tmp_path: Path, capsys) -> None:
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(
        '{"mcpServers": {"bad": {"url": "http://remote.example.com/mcp"}}}',
        encoding="utf-8",
    )

    assert main(["scan", str(cfg), "--no-user", "--fail-on", "high"]) == 1
    assert "MA004" in capsys.readouterr().out

    assert main(["scan", str(cfg), "--no-user", "--quiet", "--fail-on", "high"]) == 1
    out = capsys.readouterr().out
    assert "Configs: 1" in out
    assert "Servers: 1" in out
    assert "CRITICAL:" in out
    assert "MA004" not in out


def test_quiet_flag_is_available_on_scan_and_probe() -> None:
    parser = build_parser()
    assert parser.parse_args(["scan", "--quiet"]).quiet is True
    assert parser.parse_args(["probe", "-q"]).quiet is True
