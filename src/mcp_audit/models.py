"""Core data models for mcp-audit."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from mcp_audit.redaction import redact_args, redact_url


class Severity(StrEnum):
    """Severity level of an audit finding."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        order = {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return order[self]

    @property
    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"


@dataclass(frozen=True)
class RuleSpec:
    """Metadata describing an audit rule."""

    rule_id: str
    title: str
    default_severity: Severity
    category: str
    description: str
    remediation: str


@dataclass
class ServerConfig:
    """Normalized representation of a single MCP server entry."""

    name: str
    source_file: Path
    client: str
    scope: str  # "workspace" | "user" | "explicit"
    transport: str  # "stdio" | "http" | "unknown"
    command: str | None = None
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    disabled: bool = False
    cwd: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    container_id: str = ""
    raw_key: str = ""

    @property
    def target_summary(self) -> str:
        if self.transport == "stdio" and self.command:
            parts = [self.command, *redact_args(self.args)]
            text = " ".join(parts)
            return text if len(text) <= 100 else text[:97] + "..."
        if self.url:
            return redact_url(self.url)
        return "<unconfigured>"


@dataclass
class ConfigFile:
    """Parsed MCP configuration file."""

    path: Path
    client: str
    scope: str  # "workspace" | "user" | "explicit"
    servers: list[ServerConfig] = field(default_factory=list)
    parse_error: str | None = None


@dataclass
class Finding:
    """A single security, reliability, or token-budget issue."""

    rule_id: str
    severity: Severity
    title: str
    message: str
    remediation: str
    source_file: Path | None = None
    server_name: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "message": self.message,
            "remediation": self.remediation,
            "source_file": str(self.source_file) if self.source_file else None,
            "server_name": self.server_name,
            "detail": self.detail,
        }


@dataclass
class ToolInfo:
    """Metadata and token estimate for one MCP tool exposed by a server."""

    name: str
    description: str
    input_schema: dict[str, Any] = field(default_factory=dict)
    output_schema: dict[str, Any] = field(default_factory=dict)
    annotations: dict[str, Any] = field(default_factory=dict)
    estimated_tokens: int = 0


@dataclass
class ProbeResult:
    """Result of live-probing a single MCP server."""

    server_name: str
    source_file: Path
    transport: str
    ok: bool
    latency_ms: float
    protocol_version: str | None = None
    server_info: dict[str, Any] = field(default_factory=dict)
    server_instructions: str = ""
    tools: list[ToolInfo] = field(default_factory=list)
    resources_count: int = 0
    prompts_count: int = 0
    total_schema_tokens: int = 0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "server_name": self.server_name,
            "source_file": str(self.source_file),
            "transport": self.transport,
            "ok": self.ok,
            "latency_ms": round(self.latency_ms, 1),
            "protocol_version": self.protocol_version,
            "server_info": self.server_info,
            "tool_count": len(self.tools),
            "resources_count": self.resources_count,
            "prompts_count": self.prompts_count,
            "total_schema_tokens": self.total_schema_tokens,
            "tools": [
                {
                    "name": t.name,
                    "estimated_tokens": t.estimated_tokens,
                }
                for t in self.tools
            ],
            "error": self.error,
        }


@dataclass
class AuditReport:
    """Complete output of an mcp-audit run."""

    configs: list[ConfigFile] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    probes: list[ProbeResult] = field(default_factory=list)
    policy_file: Path | None = None
    suppressed_count: int = 0
    ignored_rules: list[str] = field(default_factory=list)
    ignored_servers: list[str] = field(default_factory=list)
    token_counting_mode: str = "estimated"  # "estimated" | "anthropic-exact"

    @property
    def servers(self) -> list[ServerConfig]:
        items: list[ServerConfig] = []
        for cfg in self.configs:
            items.extend(cfg.servers)
        return items

    @property
    def total_schema_tokens(self) -> int:
        return sum(p.total_schema_tokens for p in self.probes if p.ok)

    def count_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def has_failure(self, fail_on: Severity | None) -> bool:
        if fail_on is None:
            return False
        return any(f.severity.rank >= fail_on.rank for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": {
                "config_files": len(self.configs),
                "servers": len(self.servers),
                "findings": len(self.findings),
                "suppressed_findings": self.suppressed_count,
                "policy_file": str(self.policy_file) if self.policy_file else None,
                "ignored_rules": sorted(self.ignored_rules),
                "ignored_servers": sorted(self.ignored_servers),
                "severity_counts": self.count_by_severity(),
                "probed_servers": len(self.probes),
                "total_schema_tokens": self.total_schema_tokens,
                "token_counting_mode": self.token_counting_mode,
            },
            "configs": [
                {
                    "path": str(c.path),
                    "client": c.client,
                    "scope": c.scope,
                    "server_count": len(c.servers),
                    "parse_error": c.parse_error,
                }
                for c in self.configs
            ],
            "findings": [f.to_dict() for f in self.findings],
            "probes": [p.to_dict() for p in self.probes],
        }
