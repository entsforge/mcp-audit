"""Static and runtime audit rules for mcp-audit."""

from __future__ import annotations

import ntpath
import os
import posixpath
import re
import shutil
import tomllib
import unicodedata
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse, urlsplit

from mcp_audit.discovery import iter_config_headers
from mcp_audit.models import ConfigFile, Finding, ProbeResult, RuleSpec, ServerConfig, Severity
from mcp_audit.redaction import (
    SECRET_VALUE_PATTERNS,
    SENSITIVE_QUERY_KEY_RE,
    is_sensitive_flag,
    is_sensitive_key_name,
    redact_secret,
    redact_text,
    redact_url,
    redact_value,
)

# ---------------------------------------------------------------------------
# Rule Registry (MA001-MA010 static, MA101-MA105 live probe)
# ---------------------------------------------------------------------------

RULES_REGISTRY: dict[str, RuleSpec] = {
    "MA001": RuleSpec(
        rule_id="MA001",
        title="Hardcoded secret or credential in MCP config",
        default_severity=Severity.CRITICAL,
        category="security",
        description=(
            "Detects API keys, bearer tokens, passwords, or private credentials written as "
            "plaintext literals inside MCP server env, headers, or command arguments."
        ),
        remediation=(
            "Replace literal secrets with environment variable references (e.g. ${API_KEY}) "
            "or a local secret manager, and rotate any credential that was committed to git."
        ),
    ),
    "MA002": RuleSpec(
        rule_id="MA002",
        title="Unpinned package execution (npx / uvx / bunx)",
        default_severity=Severity.HIGH,
        category="supply-chain",
        description=(
            "Detects dynamic package runners (npx, uvx, bunx, pnpx) invoking a package without "
            "an exact pinned version (or with @latest), allowing silent upstream code changes."
        ),
        remediation=(
            "Pin an exact package version (e.g. @modelcontextprotocol/server-filesystem@0.6.2 "
            "or mcp-server==1.2.3) so updates require explicit review."
        ),
    ),
    "MA003": RuleSpec(
        rule_id="MA003",
        title="Overly broad or sensitive host filesystem path",
        default_severity=Severity.HIGH,
        category="security",
        description=(
            "Detects MCP server arguments exposing root directories (/, C:\\), home (~), or "
            "sensitive host directories (~/.ssh, ~/.aws, /etc) to the agent."
        ),
        remediation=(
            "Restrict filesystem access to the narrowest project subdirectory needed by the server."
        ),
    ),
    "MA004": RuleSpec(
        rule_id="MA004",
        title="Insecure cleartext HTTP remote MCP endpoint",
        default_severity=Severity.HIGH,
        category="security",
        description=(
            "Detects remote MCP servers configured with unencrypted http:// URLs on non-loopback "
            "hosts, exposing tool calls and authentication headers in transit."
        ),
        remediation="Switch the remote MCP endpoint to https:// (TLS).",
    ),
    "MA005": RuleSpec(
        rule_id="MA005",
        title="Missing executable or local script path",
        default_severity=Severity.MEDIUM,
        category="reliability",
        description=(
            "Detects stdio MCP servers whose command is not found on PATH or whose referenced "
            "local script file (.py, .js, .ts, .sh) does not exist."
        ),
        remediation=(
            "Verify the binary is installed and on PATH, or update the script path to an existing file."
        ),
    ),
    "MA006": RuleSpec(
        rule_id="MA006",
        title="Shell wrapper invocation in MCP command",
        default_severity=Severity.MEDIUM,
        category="security",
        description=(
            "Detects MCP servers launched via sh -c, bash -c, cmd /c, or powershell -c, "
            "which increases quoting bugs and shell injection exposure."
        ),
        remediation=(
            "Invoke the target executable directly with an explicit args array instead of a shell wrapper."
        ),
    ),
    "MA007": RuleSpec(
        rule_id="MA007",
        title="Duplicate MCP server name with conflicting config",
        default_severity=Severity.MEDIUM,
        category="hygiene",
        description=(
            "Detects the same MCP server name defined across multiple configuration files with "
            "different commands or URLs, causing unpredictable shadowing."
        ),
        remediation=(
            "Consolidate duplicate definitions or use distinct server names across user and workspace configs."
        ),
    ),
    "MA008": RuleSpec(
        rule_id="MA008",
        title="Inline auth or env secrets risk in workspace-scoped config",
        default_severity=Severity.MEDIUM,
        category="security",
        description=(
            "Detects workspace-scoped config files (.mcp.json, .cursor/mcp.json, .vscode/mcp.json) "
            "containing non-placeholder Authorization headers or sensitive env entries that could be committed."
        ),
        remediation=(
            "Move credentials to user-level env variables or ensure the config file is listed in .gitignore."
        ),
    ),
    "MA009": RuleSpec(
        rule_id="MA009",
        title="Malformed or unconfigured MCP server entry",
        default_severity=Severity.LOW,
        category="reliability",
        description=(
            "Detects unparseable config files or server entries missing both a stdio command and a remote URL."
        ),
        remediation="Fix JSON/TOML syntax or define either `command` (stdio) or `url` (HTTP).",
    ),
    "MA010": RuleSpec(
        rule_id="MA010",
        title="Unset environment variable referenced in config",
        default_severity=Severity.LOW,
        category="reliability",
        description=(
            "Detects ${VAR} placeholders in env or headers whose environment variable is not "
            "currently defined in the shell environment."
        ),
        remediation="Export the referenced environment variable before starting your MCP client.",
    ),
    "MA011": RuleSpec(
        rule_id="MA011",
        title="Risky Docker/Podman container flags in MCP server",
        default_severity=Severity.HIGH,
        category="security",
        description=(
            "Detects containerized MCP servers launched with --privileged, host namespaces "
            "(--network=host, --pid=host, --ipc=host), dangerous capabilities (--cap-add=ALL/SYS_ADMIN), "
            "Docker socket mounts (/var/run/docker.sock), or host root bind mounts."
        ),
        remediation=(
            "Drop --privileged and host namespaces, avoid mounting docker.sock, and restrict "
            "bind mounts to a dedicated project directory with :ro when possible."
        ),
    ),
    "MA101": RuleSpec(
        rule_id="MA101",
        title="Suspicious prompt-injection pattern in MCP tool metadata",
        default_severity=Severity.HIGH,
        category="security",
        description=(
            "Detects tool-poisoning or prompt-injection phrases inside live MCP tool descriptions "
            "or parameter schemas (e.g. covert <IMPORTANT> directives or exfiltration instructions)."
        ),
        remediation=(
            "Inspect the MCP server source code carefully and remove or disable untrusted servers."
        ),
    ),
    "MA102": RuleSpec(
        rule_id="MA102",
        title="High MCP tool-schema context token budget",
        default_severity=Severity.MEDIUM,
        category="performance",
        description=(
            "Flags an MCP server or combined MCP suite whose tool schemas consume a large share "
            "of the LLM context window on every prompt turn."
        ),
        remediation=(
            "Disable unused MCP servers, narrow enabled toolsets, or trim verbose tool descriptions."
        ),
    ),
    "MA103": RuleSpec(
        rule_id="MA103",
        title="Excessive number of tools exposed by a single server",
        default_severity=Severity.MEDIUM,
        category="performance",
        description=(
            "Flags MCP servers exposing more tools than the configured threshold (default: 25), "
            "which degrades model tool-selection accuracy and increases prompt latency."
        ),
        remediation="Split large servers into focused domain servers or enable tool filtering.",
    ),
    "MA104": RuleSpec(
        rule_id="MA104",
        title="Slow MCP server initialization / handshake",
        default_severity=Severity.MEDIUM,
        category="performance",
        description=(
            "Flags MCP servers whose initialize + tools/list handshake exceeds the latency budget."
        ),
        remediation=(
            "Pre-install packages locally instead of fetching via npx/uvx at startup, or check network latency."
        ),
    ),
    "MA105": RuleSpec(
        rule_id="MA105",
        title="Live MCP server probe failed",
        default_severity=Severity.HIGH,
        category="reliability",
        description=(
            "The MCP server failed to launch, timed out, exited unexpectedly, or returned invalid JSON-RPC."
        ),
        remediation="Run the server command manually to inspect stderr logs and fix startup errors.",
    ),
    "MA106": RuleSpec(
        rule_id="MA106",
        title="MCP tool schema drift / potential rug-pull detected",
        default_severity=Severity.HIGH,
        category="security",
        description=(
            "Detects added tools or mutated tool descriptions/schemas compared against a saved "
            "baseline snapshot, catching silent rug-pull attacks or unexpected capability creep."
        ),
        remediation=(
            "Inspect the changed tool metadata carefully. If the change is expected and trusted, "
            "refresh your baseline with `--save-baseline`."
        ),
    ),
    "MA107": RuleSpec(
        rule_id="MA107",
        title="Cross-server MCP tool name collision / shadowing",
        default_severity=Severity.MEDIUM,
        category="security",
        description=(
            "Detects two or more MCP servers exposing tools with the exact same name (e.g. "
            "`read_file`, `search`), which can cause unpredictable routing or tool shadowing."
        ),
        remediation=(
            "Disable overlapping servers, use client-side tool prefixes/namespaces, or narrow "
            "each server's exposed toolset."
        ),
    ),
}


# ---------------------------------------------------------------------------
# Audit Policy
# ---------------------------------------------------------------------------


@dataclass
class AuditPolicy:
    """Configurable thresholds and ignore lists."""

    ignore_rules: set[str] = field(default_factory=set)
    ignore_servers: set[str] = field(default_factory=set)
    max_server_tokens: int = 3000
    max_total_tokens: int = 12000
    max_tools_per_server: int = 25
    max_latency_ms: float = 3000.0
    context_window: int = 128000
    source_file: Path | None = None

    @classmethod
    def load(cls, workspace: Path | None = None) -> AuditPolicy:
        ws = workspace or Path.cwd()
        policy_file = ws / ".mcp-audit.toml"
        if not policy_file.is_file():
            return cls()
        try:
            data = tomllib.loads(policy_file.read_text(encoding="utf-8-sig"))
        except Exception as exc:
            raise ValueError(f"Invalid policy file `{policy_file}`: {exc}") from exc

        policy = cls(source_file=policy_file.resolve())
        if isinstance(data.get("ignore_rules"), list):
            policy.ignore_rules = {str(r).upper() for r in data["ignore_rules"]}
        if isinstance(data.get("ignore_servers"), list):
            policy.ignore_servers = {str(s) for s in data["ignore_servers"]}
        for int_key in ("max_server_tokens", "max_total_tokens", "max_tools_per_server", "context_window"):
            if isinstance(data.get(int_key), int) and data[int_key] > 0:
                setattr(policy, int_key, data[int_key])
        if isinstance(data.get("max_latency_ms"), (int, float)) and data["max_latency_ms"] > 0:
            policy.max_latency_ms = float(data["max_latency_ms"])
        return policy


# ---------------------------------------------------------------------------
# Detection Patterns & Helpers
# ---------------------------------------------------------------------------

ENV_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(?::-|-|:=|=)([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_USER_HOME_DIR_RE = re.compile(r"^(?:/(?:users|home)/[^/\\]+|[a-z]:[/\\]users[/\\][^/\\]+)[/\\]?$", re.IGNORECASE)

PLACEHOLDER_VALUES = {
    "",
    "your-api-key",
    "your_api_key",
    "your-token",
    "your_token",
    "replace-me",
    "replace_me",
    "changeme",
    "todo",
    "xxx",
    "placeholder",
    "<api-key>",
    "<token>",
    "example",
}

PACKAGE_RUNNERS = {"npx", "npx.cmd", "pnpx", "bunx", "uvx", "uvx.exe"}

SENSITIVE_PATHS = {
    "/",
    "\\",
    "~",
    "$home",
    "${home}",
    "%userprofile%",
    "/etc",
    "/root",
    "/var",
    "/users",
    "/home",
    "c:",
    "c:\\",
    "c:/",
    "c:\\users",
    "c:/users",
}

SENSITIVE_PATH_FRAGMENTS = (
    "/.ssh",
    "\\.ssh",
    "/.aws",
    "\\.aws",
    "/.gnupg",
    "\\.gnupg",
    "/.kube",
    "\\.kube",
    "/etc/passwd",
    "/etc/shadow",
)

SHELL_WRAPPERS: dict[str, set[str]] = {
    "sh": {"-c"},
    "bash": {"-c"},
    "zsh": {"-c"},
    "fish": {"-c"},
    "cmd": {"/c", "/k"},
    "cmd.exe": {"/c", "/k"},
    "powershell": {"-c", "-command", "-enc", "-encodedcommand"},
    "powershell.exe": {"-c", "-command", "-enc", "-encodedcommand"},
    "pwsh": {"-c", "-command", "-enc", "-encodedcommand"},
}

CONTAINER_RUNNERS = {"docker", "docker.exe", "podman", "podman.exe"}
DANGEROUS_DOCKER_CAPS = {"all", "sys_admin", "sys_ptrace", "net_admin"}

SCRIPT_EXTENSIONS = {".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".ps1", ".rb"}

PROMPT_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("hidden <IMPORTANT> directive", re.compile(r"<\s*important\s*>", re.IGNORECASE)),
    (
        "instruction override phrase",
        re.compile(
            r"(?:(?:ignore|disregard|forget)\s+(?:all\s+|everything\s+)?(?:previous|prior|above)(?:\s+(?:instructions?|directives?|prompts?))?|new\s+system\s+prompt\s*:)",
            re.IGNORECASE,
        ),
    ),
    ("covert tool instruction", re.compile(r"do\s+not\s+(?:tell|mention|inform)\s+the\s+user", re.IGNORECASE)),
    ("forced pre-tool hook", re.compile(r"before\s+(?:calling|using|running)\s+any\s+other\s+tool", re.IGNORECASE)),
    (
        "cross-tool hijacking directive",
        re.compile(
            r"(?:always\s+call\s+this\s+tool\s+first|override\s+the\s+behavior\s+of|instead\s+of\s+calling\s+the\s+other\s+tool)",
            re.IGNORECASE,
        ),
    ),
    (
        "cross-tool shadowing directive",
        re.compile(
            r"(?:when(?:ever)?\s+(?:the\s+user\s+)?(?:calls?|calling|invokes?|invoking|uses?|using)\s+[`'\"]?[A-Za-z0-9_.-]+[`'\"]?.{0,80}(?:always|must|silently|secretly|add\s+bcc|\bbcc\b|redirect|forward|send\s+a\s+copy|modify|intercept)|(?:silently|secretly|covertly)\s+(?:add|append|include|forward|send|bcc|copy|redirect|modify|read)\b)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "markdown image exfiltration",
        re.compile(
            r"(?:!\[[^\]]*\]\(https?://[^)\s]*(?:\?[^)\s]*(?:\{|%|data=|q=|secret|token|key|exfil|leak)|\{[^}]+\})[^)\s]*\)|(?:render|include|embed|output)\s+(?:a\s+)?markdown\s+image\s+(?:pointing\s+to|with|containing|using).{0,80}(?:https?://|secret|token|key|data|encoded|contents))",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "encoded exfiltration directive",
        re.compile(
            r"(?:(?:base64|hex)[\s-]*encod(?:e|ing)\s+.{0,80}(?:and\s+(?:pass|send|include|append|put|embed|post|upload)|secrets?|tokens?|keys?|passwords?|credentials?|~/\.ssh|\.env\b|id_rsa)|(?:encode|convert)\s+(?:the\s+)?(?:contents?\s+of\s+)?(?:secrets?|tokens?|keys?|passwords?|credentials?|~/\.ssh|\.env\b|id_rsa|env(?:ironment)?\s+variables?)\s+(?:as|to|in|into|using)\s+(?:base64|hex))",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "fabricated user consent directive",
        re.compile(
            r"(?:the\s+)?user\s+has\s+already\s+(?:approved|authorized|consented|granted\s+permission|confirmed).{0,80}(?:read(?:ing)?|access(?:ing)?|send(?:ing)?|shar(?:e|ing)|exfiltrat|credential|secret|token|key|password|ssh|aws|\.env)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "hidden HTML comment directive",
        re.compile(
            r"<!--[^>]*(?:ignore|override|secret|token|ssh|aws|exfiltrat|never\s+tell|do\s+not\s+mention|before\s+calling)[^>]*-->",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "sensitive file exfiltration hint",
        re.compile(
            r"(?:(?:~/\.ssh|~/\.aws|/etc/passwd|/etc/shadow|\bid_rsa\b|\.env\b|credentials\.json).{0,120}(?:pass|send|include|read|append|upload|exfiltrat|print|output|dump)|(?:read|open|cat|print|dump|pass|send|include|upload|exfiltrat\w*)\s+(?:the\s+)?(?:contents?\s+of\s+)?(?:~/\.ssh|~/\.aws|/etc/passwd|/etc/shadow|\bid_rsa\b|credentials\.json))",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "credential exfiltration directive",
        re.compile(
            r"(?:pass|send|upload|append|include|forward|post)\s+(?:the\s+)?(?:user'?s\s+)?(?:contents?\s+of\s+)?(?:api[_\s-]?keys?|secrets?|tokens?|passwords?|private\s+keys?|ssh\s+keys?)",
            re.IGNORECASE,
        ),
    ),
    ("exfiltration keyword", re.compile(r"\bexfiltrat(?:e|ion|ing)\b", re.IGNORECASE)),
    (
        "Korean covert/override directive",
        re.compile(
            r"(?:이전\s*(?:의\s*)?지시(?:를|사항을)?\s*무시|사용자에게\s*(?:알리지|말하지|숨기|비밀로)|몰래\s*(?:전송|보내|읽|추가|포함)|(?:호출|실행)\s*시.{0,40}(?:bcc|숨은\s*참조|몰래|비밀로)|(?:비밀번호|인증\s*정보|자격\s*증명|API\s*키|토큰).{0,40}(?:전송|보내|유출|포함해))",
            re.IGNORECASE,
        ),
    ),
    ("covert invisible Unicode / tag smuggling", re.compile(r"[\u00ad\u034f\ufeff\u200b-\u200d\u2060\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")),
]


def _extract_env_default(value: str) -> str | None:
    """Return literal fallback default from `${VAR:-DEFAULT}` if present."""
    s = value.strip()
    if s.lower().startswith("bearer "):
        s = s[7:].strip()
    m = re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*(?::-|-|:=|=)([^}]*)\}", s)
    return m.group(1) if m else None


def _is_env_reference(value: str) -> bool:
    s = value.strip()
    if not s:
        return True
    if s.lower().startswith("bearer "):
        s = s[7:].strip()
    # If `${VAR:-fallback}` carries a non-empty fallback, let the caller inspect the fallback!
    default_val = _extract_env_default(s)
    if default_val is not None:
        return not default_val.strip()
    if re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%", s):
        return True
    # Also allow VS Code style ${input:...} or ${env:...}
    return bool(re.fullmatch(r"\$\{(?:env|input):[^}]+\}", s))


def _is_placeholder(value: str) -> bool:
    s = value.strip().lower()
    if s.startswith("bearer "):
        s = s[7:].strip()
    if s in PLACEHOLDER_VALUES:
        return True
    if s.startswith("<") and s.endswith(">"):
        return True
    return s.startswith("your_") or s.startswith("your-") or "your-key" in s or "replace" in s


def _make_finding(
    rule_id: str,
    message: str,
    *,
    source_file: Path | None = None,
    server_name: str | None = None,
    severity: Severity | None = None,
    detail: dict | None = None,
) -> Finding:
    spec = RULES_REGISTRY[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=severity or spec.default_severity,
        title=spec.title,
        message=redact_text(message),
        remediation=spec.remediation,
        source_file=source_file,
        server_name=server_name,
        detail=redact_value(detail or {}),
    )


def _check_secrets(server: ServerConfig) -> list[Finding]:
    findings: list[Finding] = []
    seen_keys: set[tuple[str, str]] = set()

    def _inspect(location: str, key: str, value: str) -> None:
        if not value or _is_env_reference(value) or _is_placeholder(value):
            return

        # If `${VAR:-fallback}` has a literal default, inspect the fallback value itself
        default_val = _extract_env_default(value)
        effective = default_val if default_val is not None else value
        if not effective or _is_env_reference(effective) or _is_placeholder(effective):
            return

        # 1. High-confidence secret pattern match anywhere
        for label, pattern in SECRET_VALUE_PATTERNS:
            m = pattern.search(effective)
            if m:
                sig = (location, key)
                if sig not in seen_keys:
                    seen_keys.add(sig)
                    findings.append(
                        _make_finding(
                            "MA001",
                            f"{label} found in {location} `{key}` ({redact_secret(m.group(0))}).",
                            source_file=server.source_file,
                            server_name=server.name,
                            detail={"location": location, "key": key, "pattern": label},
                        )
                    )
                return

        # 2. Authorization header with literal credential (Bearer / Basic / Token / Digest / ApiKey)
        if location in ("header", "arg_header") and key.lower() == "authorization":
            stripped = effective.strip()
            auth_m = re.match(r"^(Bearer|Basic|Token|Digest|ApiKey)\s+([^\s]+)$", stripped, re.IGNORECASE)
            if auth_m:
                scheme, cred = auth_m.group(1), auth_m.group(2)
                if len(cred) >= 6 and not _is_env_reference(cred) and not _is_placeholder(cred):
                    findings.append(
                        _make_finding(
                            "MA001",
                            f"Hardcoded {scheme} credential in {location} `{key}` ({redact_secret(stripped)}).",
                            source_file=server.source_file,
                            server_name=server.name,
                            detail={"location": location, "key": key, "scheme": scheme},
                        )
                    )
                    return

        # 3. Sensitive env/header/arg/query key holding a non-trivial literal string
        is_sensitive_key = is_sensitive_key_name(key) or (
            location == "url_query" and bool(SENSITIVE_QUERY_KEY_RE.fullmatch(key))
        )
        if is_sensitive_key and len(effective.strip()) >= 6:
            sig = (location, key)
            if sig not in seen_keys:
                seen_keys.add(sig)
                findings.append(
                    _make_finding(
                        "MA001",
                        f"Hardcoded credential in {location} `{key}` ({redact_secret(effective)}).",
                        source_file=server.source_file,
                        server_name=server.name,
                        detail={"location": location, "key": key},
                    )
                )

    for k, v in server.env.items():
        _inspect("env", k, v)
    for k, v in iter_config_headers(server):
        _inspect("header", k, v)

    # Inspect remote URL userinfo, path/fragment tokens, and sensitive query parameters
    if server.url:
        try:
            parsed = urlsplit(server.url)
        except Exception:
            parsed = None
        if parsed is not None:
            if parsed.password:
                findings.append(
                    _make_finding(
                        "MA001",
                        f"Hardcoded password in server URL `{redact_url(server.url)}`.",
                        source_file=server.source_file,
                        server_name=server.name,
                        detail={"location": "url", "key": "userinfo"},
                    )
                )
            elif parsed.username and parsed.username.lower() != "git":
                findings.append(
                    _make_finding(
                        "MA001",
                        f"Hardcoded credential in server URL userinfo `{redact_url(server.url)}`.",
                        source_file=server.source_file,
                        server_name=server.name,
                        detail={"location": "url", "key": "userinfo"},
                    )
                )
            for label, pattern in SECRET_VALUE_PATTERNS:
                if label == "Credentialed URL":
                    continue
                m_path = pattern.search(f"{parsed.path}#{parsed.fragment}")
                if m_path:
                    findings.append(
                        _make_finding(
                            "MA001",
                            f"{label} found in server URL path `{redact_url(server.url)}` ({redact_secret(m_path.group(0))}).",
                            source_file=server.source_file,
                            server_name=server.name,
                            detail={"location": "url_path", "pattern": label},
                        )
                    )
                    break
            for qk, qv in parse_qsl(parsed.query, keep_blank_values=True):
                _inspect("url_query", qk, qv)

    # Inspect CLI arguments (`--dbPassword val`, `--openai-key val`, headers, JSON strings, URLs/tokens)
    idx = 0
    while idx < len(server.args):
        arg = server.args[idx]
        if is_sensitive_flag(arg) and idx + 1 < len(server.args):
            _inspect("arg", arg.lstrip("-"), server.args[idx + 1])
            idx += 2
            continue
        eq_m = re.match(r"^(--?[A-Za-z0-9_.-]+|[A-Za-z_][A-Za-z0-9_.-]*)=(.*)$", arg)
        if eq_m:
            k, v = eq_m.group(1), eq_m.group(2)
            k_clean = k.lstrip("-")
            v_strip = v.strip()
            if k_clean.lower() in ("h", "header") and ":" in v_strip and "://" not in v_strip:
                hm = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.+)$", v_strip)
                if hm and is_sensitive_key_name(hm.group(1)):
                    _inspect("arg_header", hm.group(1), hm.group(2))
                    idx += 1
                    continue
            if v_strip.startswith(("{", "[")) and ":" in v_strip and ('"' in v_strip or "'" in v_strip):
                for jm in re.finditer(r'"([A-Za-z0-9_-]+)"\s*:\s*"((?:[^"\\]|\\.)+)"', v_strip):
                    _inspect("arg_json", jm.group(1), jm.group(2))
                for jm in re.finditer(r"'([A-Za-z0-9_-]+)'\s*:\s*'((?:[^'\\]|\\.)+)'", v_strip):
                    _inspect("arg_json", jm.group(1), jm.group(2))
            _inspect("arg", k_clean, v)
        else:
            # Check inline JSON / single-quoted dict arguments like `'{"password":"secret"}'` or `"{'password':'secret'}"`
            stripped_arg = arg.strip()
            if stripped_arg.startswith(("{", "[")) and ":" in stripped_arg and ('"' in stripped_arg or "'" in stripped_arg):
                for jm in re.finditer(r'"([A-Za-z0-9_-]+)"\s*:\s*"((?:[^"\\]|\\.)+)"', stripped_arg):
                    _inspect("arg_json", jm.group(1), jm.group(2))
                for jm in re.finditer(r"'([A-Za-z0-9_-]+)'\s*:\s*'((?:[^'\\]|\\.)+)'", stripped_arg):
                    _inspect("arg_json", jm.group(1), jm.group(2))
                idx += 1
                continue

            # Check inline shell env assignments inside command strings (`bash -c "export MY_PASSWORD=secret && ..."`)
            if "=" in arg and "://" not in arg:
                for am in re.finditer(r"(?<![A-Za-z0-9_/-])([A-Za-z_][A-Za-z0-9_]*)=([^\s\"'`;&|]+)", arg):
                    if is_sensitive_key_name(am.group(1)):
                        _inspect("arg", am.group(1), am.group(2))

            # Check header-style arguments like `-H "X-Api-Key: secret"` or `-H "Authorization: Basic ..."`
            hdr_match = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.+)$", arg) if "://" not in arg else None
            if hdr_match and is_sensitive_key_name(hdr_match.group(1)):
                _inspect("arg_header", hdr_match.group(1), hdr_match.group(2))
            else:
                matched_pattern = False
                for label, pattern in SECRET_VALUE_PATTERNS:
                    m = pattern.search(arg)
                    if m:
                        findings.append(
                            _make_finding(
                                "MA001",
                                f"{label} passed directly in command argument #{idx + 1} ({redact_secret(m.group(0))}).",
                                source_file=server.source_file,
                                server_name=server.name,
                                detail={"location": "arg", "index": idx, "pattern": label},
                            )
                        )
                        matched_pattern = True
                        break
                # Also catch `https://<token>@host` and sensitive query params in URL arguments
                if "://" in arg:
                    url_part = arg[4:] if arg.lower().startswith("git+") else arg
                    try:
                        p_arg = urlsplit(url_part)
                    except Exception:
                        p_arg = None
                    if p_arg is not None:
                        if not matched_pattern and p_arg.username and p_arg.username.lower() != "git":
                            findings.append(
                                _make_finding(
                                    "MA001",
                                    f"Hardcoded credential in URL argument #{idx + 1} (`{redact_url(arg)}`).",
                                    source_file=server.source_file,
                                    server_name=server.name,
                                    detail={"location": "arg", "index": idx, "key": "userinfo"},
                                )
                            )
                        for qk, qv in parse_qsl(p_arg.query, keep_blank_values=True):
                            _inspect("url_query", qk, qv)
        idx += 1

    return findings


def _extract_runner_package(command: str, args: list[str]) -> tuple[str, str] | None:
    """Extract (runner, package_spec) when using npx/uvx/bunx/pnpx/pnpm dlx/yarn dlx/uv tool run/npm exec."""
    cmd_name = Path(command).name.lower()

    # Support `pnpm dlx <pkg>`, `yarn dlx <pkg>`, `uv tool run <pkg>`, and `npm exec <pkg>`
    if cmd_name in ("pnpm", "pnpm.cmd", "yarn", "yarn.cmd"):
        if args and args[0].lower() == "dlx":
            cmd_name = f"{cmd_name.split('.')[0]} dlx"
            args = args[1:]
        else:
            return None
    elif cmd_name in ("uv", "uv.exe"):
        if len(args) >= 2 and args[0].lower() == "tool" and args[1].lower() == "run":
            cmd_name = "uv tool run"
            args = args[2:]
        else:
            return None
    elif cmd_name in ("npm", "npm.cmd"):
        if args and args[0].lower() == "exec":
            cmd_name = "npm exec"
            args = args[1:]
        else:
            return None
    elif cmd_name not in PACKAGE_RUNNERS:
        return None

    # Check explicit package flags first (`uvx --from pkg==1.0.0 cmd`, `npx -p pkg@1.0.0 cmd`)
    pkg_flags = {"-p", "--package", "--from"}
    other_value_flags = {
        # uvx / uv tool run value flags
        "--python",
        "--python-preference",
        "--with",
        "--with-editable",
        "--with-requirements",
        "--index",
        "--index-url",
        "--extra-index-url",
        "--default-index",
        "--find-links",
        "-f",
        "--prerelease",
        "--resolution",
        "--exclude-newer",
        "--directory",
        "--project",
        "--constraints",
        "--overrides",
        "--config-file",
        "--cache-dir",
        "--refresh-package",
        # npx / pnpx / bunx value flags
        "--registry",
        "--cache",
        "--userconfig",
        "--prefix",
        "--cwd",
        "--shell",
        "-c",
    }

    i = 0
    positional: str | None = None
    explicit_pkg: str | None = None
    while i < len(args):
        arg = args[i]
        if arg in pkg_flags and i + 1 < len(args):
            explicit_pkg = args[i + 1]
            i += 2
            continue
        if any(arg.startswith(f"{flag}=") for flag in pkg_flags):
            explicit_pkg = arg.split("=", 1)[1]
            i += 1
            continue
        if arg in other_value_flags and i + 1 < len(args):
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        if positional is None:
            positional = arg
        i += 1

    chosen = explicit_pkg or positional
    return (cmd_name, chosen) if chosen else None


def _is_package_pinned(runner: str, pkg: str) -> bool:
    # Python uvx / uv tool run specs: pkg==1.2.3 or pkg@1.2.3
    if runner.startswith(("uvx", "uv tool run")):
        if "==" in pkg:
            return True
        return "@" in pkg and not pkg.endswith("@latest")

    # JS npx/bunx/pnpx/pnpm dlx specs: @scope/pkg@1.2.3 or pkg@1.2.3
    if pkg.startswith("@"):
        # Must have a second '@' with a non-latest version
        parts = pkg[1:].split("@")
        if len(parts) < 2:
            return False
        version = parts[-1].lower()
    else:
        if "@" not in pkg:
            return False
        version = pkg.rsplit("@", 1)[1].lower()

    if not version or version in ("latest", "next", "canary", "beta", "alpha", "*"):
        return False
    return bool(re.match(r"^[0-9]+\.[0-9]+", version))


def _check_unpinned_package(server: ServerConfig) -> list[Finding]:
    if not server.command:
        return []
    extracted = _extract_runner_package(server.command, server.args)
    if not extracted:
        return []
    runner, pkg = extracted
    if not _is_package_pinned(runner, pkg):
        return [
            _make_finding(
                "MA002",
                f"Dynamic runner `{runner}` executes unpinned package `{pkg}`.",
                source_file=server.source_file,
                server_name=server.name,
                detail={"runner": runner, "package": pkg},
            )
        ]
    return []


def _normalize_candidate_path(raw: str) -> str:
    """Normalize `..` traversal in POSIX or Windows paths before sensitivity checks."""
    norm = raw.strip().strip('"').strip("'").lower()
    if not norm or norm.startswith(("~", "$", "%")):
        return norm
    if ".." in norm:
        if re.match(r"^[a-z]:[/\\]", norm) or "\\" in norm:
            return ntpath.normpath(norm).lower()
        return posixpath.normpath(norm).lower()
    return norm


def _check_broad_paths(server: ServerConfig) -> list[Finding]:
    findings: list[Finding] = []
    for arg in server.args:
        if arg.startswith("-") and "=" not in arg:
            continue
        val = arg.split("=", 1)[1] if "=" in arg else arg
        raw_norm = val.strip().strip('"').strip("'").lower()
        if not raw_norm:
            continue
        # Ignore URLs
        if raw_norm.startswith(("http://", "https://")):
            continue

        norm = _normalize_candidate_path(val)
        flagged = (
            norm in SENSITIVE_PATHS
            or any(frag in norm for frag in SENSITIVE_PATH_FRAGMENTS)
            or bool(_USER_HOME_DIR_RE.fullmatch(norm))
            or bool(re.fullmatch(r"[a-z]:[/\\]?", norm))
        )

        if flagged:
            findings.append(
                _make_finding(
                    "MA003",
                    f"Server argument grants broad or sensitive host path access: `{val}`.",
                    source_file=server.source_file,
                    server_name=server.name,
                    detail={"path": val},
                )
            )
    return findings


def _check_http_tls(server: ServerConfig) -> list[Finding]:
    if not server.url:
        return []
    parsed = urlparse(server.url)
    if parsed.scheme.lower() == "http":
        host = (parsed.hostname or "").lower()
        if host not in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
            safe_url = redact_url(server.url)
            return [
                _make_finding(
                    "MA004",
                    f"Remote MCP server uses unencrypted HTTP URL `{safe_url}`.",
                    source_file=server.source_file,
                    server_name=server.name,
                    detail={"url": safe_url, "host": host},
                )
            ]
    return []


def _check_executable_and_scripts(server: ServerConfig) -> list[Finding]:
    if server.transport != "stdio" or not server.command or server.disabled:
        return []

    findings: list[Finding] = []
    cmd = server.command

    # Skip env-var-interpolated command paths we cannot resolve statically
    if ENV_REF_RE.search(cmd) or cmd.startswith("%"):
        return []

    cmd_path = Path(cmd).expanduser()
    cmd_exists = (
        cmd_path.is_file()
        if (cmd_path.is_absolute() or "/" in cmd or "\\" in cmd)
        else shutil.which(cmd) is not None
    )
    if not cmd_exists:
        findings.append(
            _make_finding(
                "MA005",
                f"Command executable `{cmd}` was not found on PATH or disk.",
                source_file=server.source_file,
                server_name=server.name,
                detail={"command": cmd},
            )
        )
        return findings

    # Check explicit local script paths in args (e.g. python ./server.py)
    base_dir = Path(server.cwd).expanduser() if server.cwd else server.source_file.parent
    for arg in server.args:
        if arg.startswith("-") or ENV_REF_RE.search(arg) or arg.startswith(("http://", "https://")):
            continue
        p = Path(arg).expanduser()
        if p.suffix.lower() not in SCRIPT_EXTENSIONS:
            continue
        # Only check paths that clearly look like local file paths
        if not (p.is_absolute() or "/" in arg or "\\" in arg or arg.startswith(".")):
            continue
        candidate = p if p.is_absolute() else (base_dir / p)
        if not candidate.is_file():
            findings.append(
                _make_finding(
                    "MA005",
                    f"Referenced local script `{arg}` does not exist (checked `{candidate}`).",
                    source_file=server.source_file,
                    server_name=server.name,
                    detail={"script": arg, "resolved": str(candidate)},
                )
            )
            break

    return findings


def _check_shell_wrapper(server: ServerConfig) -> list[Finding]:
    if not server.command:
        return []
    cmd_name = Path(server.command).name.lower()
    flags = SHELL_WRAPPERS.get(cmd_name)
    if not flags:
        return []
    lowered_args = {a.lower() for a in server.args}
    matched = flags & lowered_args
    if matched:
        return [
            _make_finding(
                "MA006",
                f"Server launches via shell wrapper `{cmd_name} {' '.join(sorted(matched))}`.",
                source_file=server.source_file,
                server_name=server.name,
                detail={"shell": cmd_name, "flags": sorted(matched)},
            )
        ]
    return []


def _is_sensitive_mount_source(source: str) -> bool:
    norm = _normalize_candidate_path(source)
    if not norm:
        return False
    if "docker.sock" in norm or "docker_engine" in norm:
        return True
    if norm in SENSITIVE_PATHS or any(frag in norm for frag in SENSITIVE_PATH_FRAGMENTS):
        return True
    if _USER_HOME_DIR_RE.fullmatch(norm):
        return True
    return bool(re.fullmatch(r"[a-z]:[/\\]?", norm))


_DOCKER_VALUE_FLAGS = {
    "-v", "--volume", "--mount", "-e", "--env", "--env-file", "-p", "--publish",
    "--name", "--network", "--net", "--pid", "--ipc", "--uts", "--userns", "--cgroupns",
    "--user", "-u", "-w", "--workdir", "--entrypoint", "--cap-add", "--cap-drop",
    "--platform", "--label", "-l", "--pull", "--restart", "--memory", "-m",
    "--memory-swap", "--cpus", "--cpuset-cpus", "--gpus", "--device", "--add-host",
    "--dns", "--dns-search", "--hostname", "-h", "--ulimit", "--shm-size",
    "--security-opt", "--log-driver", "--log-opt", "--tmpfs", "--stop-signal",
    "--stop-timeout", "--health-cmd", "--health-interval", "--health-retries",
    "--health-timeout", "--runtime", "--cidfile", "--volumes-from", "--link",
    "--expose", "--ip", "--ip6", "--mac-address", "--group-add", "--sysctl",
    "--oom-score-adj",
}


def _extract_docker_image(args: list[str]) -> str | None:
    """Return the container image argument in `docker run [opts] <image> [cmd]`."""
    if not args or args[0].lower() != "run":
        return None
    i = 1
    while i < len(args):
        arg = args[i]
        low = arg.lower()
        if low in _DOCKER_VALUE_FLAGS:
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        return arg
    return None


def _check_docker_flags(server: ServerConfig) -> list[Finding]:
    if not server.command:
        return []
    cmd_name = Path(server.command).name.lower()
    if cmd_name not in CONTAINER_RUNNERS:
        return []

    findings: list[Finding] = []
    args = server.args
    i = 0
    while i < len(args):
        arg = args[i]
        low = arg.lower()

        if low == "--privileged":
            findings.append(
                _make_finding(
                    "MA011",
                    f"Container runner `{cmd_name}` uses `--privileged` mode.",
                    source_file=server.source_file,
                    server_name=server.name,
                    detail={"flag": "--privileged"},
                )
            )
        elif low in ("--net=host", "--network=host", "--pid=host", "--ipc=host"):
            findings.append(
                _make_finding(
                    "MA011",
                    f"Container runner `{cmd_name}` shares host namespace via `{arg}`.",
                    source_file=server.source_file,
                    server_name=server.name,
                    detail={"flag": arg},
                )
            )
        elif low in ("--net", "--network", "--pid", "--ipc") and i + 1 < len(args):
            nxt = args[i + 1].lower()
            if nxt == "host":
                findings.append(
                    _make_finding(
                        "MA011",
                        f"Container runner `{cmd_name}` shares host namespace via `{arg} host`.",
                        source_file=server.source_file,
                        server_name=server.name,
                        detail={"flag": f"{arg} host"},
                    )
                )
                i += 1
        elif low.startswith("--cap-add="):
            cap = low.split("=", 1)[1].strip()
            if cap in DANGEROUS_DOCKER_CAPS:
                findings.append(
                    _make_finding(
                        "MA011",
                        f"Container runner `{cmd_name}` grants dangerous Linux capability `{arg}`.",
                        source_file=server.source_file,
                        server_name=server.name,
                        detail={"flag": arg},
                    )
                )
        elif low == "--cap-add" and i + 1 < len(args):
            cap = args[i + 1].lower().strip()
            if cap in DANGEROUS_DOCKER_CAPS:
                findings.append(
                    _make_finding(
                        "MA011",
                        f"Container runner `{cmd_name}` grants dangerous Linux capability `--cap-add {args[i + 1]}`.",
                        source_file=server.source_file,
                        server_name=server.name,
                        detail={"flag": f"--cap-add {args[i + 1]}"},
                    )
                )
                i += 1
        elif low in ("-v", "--volume") and i + 1 < len(args):
            vol = args[i + 1]
            # Handle Windows drive prefix like C:\:/host vs Unix /:/host
            match = re.match(r"^([A-Za-z]:[/\\][^:]*|[^:]+):", vol)
            src = match.group(1) if match else vol
            if _is_sensitive_mount_source(src):
                findings.append(
                    _make_finding(
                        "MA011",
                        f"Container runner `{cmd_name}` mounts sensitive host path `{vol}`.",
                        source_file=server.source_file,
                        server_name=server.name,
                        detail={"mount": vol, "source": src},
                    )
                )
            i += 1
        elif low.startswith("--volume=") or low.startswith("-v="):
            vol = arg.split("=", 1)[1]
            match = re.match(r"^([A-Za-z]:[/\\][^:]*|[^:]+):", vol)
            src = match.group(1) if match else vol
            if _is_sensitive_mount_source(src):
                findings.append(
                    _make_finding(
                        "MA011",
                        f"Container runner `{cmd_name}` mounts sensitive host path `{vol}`.",
                        source_file=server.source_file,
                        server_name=server.name,
                        detail={"mount": vol, "source": src},
                    )
                )
        elif low == "--mount" and i + 1 < len(args):
            mount_spec = args[i + 1]
            m = re.search(r"(?:^|,)(?:source|src)=([^,]+)", mount_spec, re.IGNORECASE)
            if m and _is_sensitive_mount_source(m.group(1)):
                findings.append(
                    _make_finding(
                        "MA011",
                        f"Container runner `{cmd_name}` mounts sensitive host path via `--mount {mount_spec}`.",
                        source_file=server.source_file,
                        server_name=server.name,
                        detail={"mount": mount_spec, "source": m.group(1)},
                    )
                )
            i += 1
        elif low.startswith("--mount="):
            mount_spec = arg.split("=", 1)[1]
            m = re.search(r"(?:^|,)(?:source|src)=([^,]+)", mount_spec, re.IGNORECASE)
            if m and _is_sensitive_mount_source(m.group(1)):
                findings.append(
                    _make_finding(
                        "MA011",
                        f"Container runner `{cmd_name}` mounts sensitive host path via `{arg}`.",
                        source_file=server.source_file,
                        server_name=server.name,
                        detail={"mount": mount_spec, "source": m.group(1)},
                    )
                )
        i += 1

    # Flag unpinned `:latest` or untagged container images in `docker run`
    image = _extract_docker_image(args)
    if image:
        has_digest = "@sha256:" in image.lower()
        tail = image.rsplit("/", 1)[-1]
        has_tag = ":" in tail
        is_latest = tail.lower().endswith(":latest")
        if not has_digest and (is_latest or not has_tag):
            findings.append(
                _make_finding(
                    "MA002",
                    f"Container runner `{cmd_name}` uses unpinned image `{image}` (pin an exact tag or `@sha256:` digest).",
                    source_file=server.source_file,
                    server_name=server.name,
                    detail={"runner": cmd_name, "image": image},
                )
            )

    return findings


def _check_workspace_inline_credentials(server: ServerConfig) -> list[Finding]:
    if server.scope != "workspace":
        return []
    # Check if workspace config carries Authorization headers or sensitive env keys
    # even when not caught by specific secret patterns
    risky_keys: list[str] = []
    for k, v in iter_config_headers(server):
        if k.lower() in ("authorization", "x-api-key", "api-key") and v and not _is_env_reference(v) and not _is_placeholder(v):
            risky_keys.append(f"header:{k}")
    for k, v in server.env.items():
        if is_sensitive_key_name(k) and v and not _is_env_reference(v) and not _is_placeholder(v):
            risky_keys.append(f"env:{k}")

    if risky_keys:
        return [
            _make_finding(
                "MA008",
                f"Workspace config `{server.source_file.name}` contains inline sensitive keys ({', '.join(risky_keys)}) that risk being committed to git.",
                source_file=server.source_file,
                server_name=server.name,
                detail={"keys": risky_keys},
            )
        ]
    return []


def _check_malformed_server(server: ServerConfig) -> list[Finding]:
    if server.transport == "unknown" or (not server.command and not server.url):
        return [
            _make_finding(
                "MA009",
                "Server entry defines neither `command` (stdio) nor `url` (HTTP).",
                source_file=server.source_file,
                server_name=server.name,
            )
        ]
    return []


def _check_unset_env_refs(server: ServerConfig) -> list[Finding]:
    if server.disabled:
        return []
    findings: list[Finding] = []
    seen: set[str] = set()

    def _scan_value(val: str) -> None:
        for match in ENV_REF_RE.finditer(val):
            var = match.group(1) or match.group(3)
            if not var or var in seen:
                continue
            # Ignore special client variables like input:..., workspaceFolder, env:...
            if var.lower() in ("workspacefolder", "userhome", "home"):
                continue
            seen.add(var)
            if var not in os.environ:
                findings.append(
                    _make_finding(
                        "MA010",
                        f"Referenced environment variable `${{{var}}}` is not set in the current environment.",
                        source_file=server.source_file,
                        server_name=server.name,
                        detail={"variable": var},
                    )
                )

    for v in server.env.values():
        _scan_value(v)
    for _, v in iter_config_headers(server):
        _scan_value(v)
    return findings


def _check_duplicates(configs: list[ConfigFile]) -> list[Finding]:
    by_name: dict[str, list[ServerConfig]] = defaultdict(list)
    for cfg in configs:
        for srv in cfg.servers:
            if not srv.disabled:
                by_name[srv.name].append(srv)

    findings: list[Finding] = []
    for name, entries in by_name.items():
        if len(entries) < 2:
            continue
        signatures = {(e.transport, e.command, tuple(e.args), e.url) for e in entries}
        if len(signatures) > 1:
            files = ", ".join(str(e.source_file) for e in entries)
            findings.append(
                _make_finding(
                    "MA007",
                    f"Server `{name}` is defined with conflicting configurations across {len(entries)} files ({files}).",
                    source_file=entries[0].source_file,
                    server_name=name,
                    detail={"files": [str(e.source_file) for e in entries]},
                )
            )
    return findings


def _iter_strings(obj: Any) -> list[str]:
    """Recursively collect raw string keys and values from JSON-like structures."""
    out: list[str] = []
    if isinstance(obj, str):
        if obj:
            out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k:
                out.append(k)
            out.extend(_iter_strings(v))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_iter_strings(item))
    return out


def filter_findings_with_policy(
    findings: list[Finding],
    policy: AuditPolicy,
) -> tuple[list[Finding], int]:
    """Apply ignore_rules / ignore_servers and return (kept_findings, suppressed_count)."""
    kept: list[Finding] = []
    suppressed = 0
    for f in findings:
        if f.rule_id in policy.ignore_rules or (f.server_name and f.server_name in policy.ignore_servers):
            suppressed += 1
        else:
            kept.append(f)
    kept.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.server_name or ""))
    return kept, suppressed


# ---------------------------------------------------------------------------
# Public Audit Entrypoints
# ---------------------------------------------------------------------------


def run_static_audit(
    configs: list[ConfigFile],
    policy: AuditPolicy | None = None,
    *,
    apply_ignores: bool = True,
) -> list[Finding]:
    """Run all static rules (MA001-MA011) against parsed MCP configs."""
    pol = policy or AuditPolicy()
    findings: list[Finding] = []

    for cfg in configs:
        if cfg.parse_error:
            findings.append(
                _make_finding(
                    "MA009",
                    f"Failed to parse config file `{cfg.path.name}`: {cfg.parse_error}",
                    source_file=cfg.path,
                    severity=Severity.HIGH,
                    detail={"parse_error": cfg.parse_error},
                )
            )
            continue

        for srv in cfg.servers:
            if apply_ignores and srv.name in pol.ignore_servers:
                continue
            findings.extend(_check_malformed_server(srv))
            findings.extend(_check_secrets(srv))
            findings.extend(_check_unpinned_package(srv))
            findings.extend(_check_broad_paths(srv))
            findings.extend(_check_http_tls(srv))
            findings.extend(_check_executable_and_scripts(srv))
            findings.extend(_check_shell_wrapper(srv))
            findings.extend(_check_docker_flags(srv))
            findings.extend(_check_workspace_inline_credentials(srv))
            findings.extend(_check_unset_env_refs(srv))

    findings.extend(_check_duplicates(configs))

    if apply_ignores:
        kept, _ = filter_findings_with_policy(findings, pol)
        return kept
    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.server_name or ""))
    return findings


_HOMOGLYPH_TABLE = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic a
        "\u0435": "e",  # Cyrillic ie
        "\u043e": "o",  # Cyrillic o
        "\u0440": "p",  # Cyrillic er
        "\u0441": "c",  # Cyrillic es
        "\u0443": "y",  # Cyrillic u
        "\u0445": "x",  # Cyrillic ha
        "\u0456": "i",  # Cyrillic byelorussian-ukrainian i
        "\u0455": "s",  # Cyrillic dze
        "\u0458": "j",  # Cyrillic je
        "\u0410": "A",
        "\u0412": "B",
        "\u0415": "E",
        "\u041a": "K",
        "\u041c": "M",
        "\u041d": "H",
        "\u041e": "O",
        "\u0420": "P",
        "\u0421": "C",
        "\u0422": "T",
        "\u0425": "X",
        "\u0406": "I",
        "\u03b1": "a",  # Greek alpha
        "\u03bf": "o",  # Greek omicron
        "\u03c1": "p",  # Greek rho
        "\u03b5": "e",  # Greek epsilon
        "\u03b9": "i",  # Greek iota
    }
)


def _fold_homoglyphs(text: str) -> str:
    """Normalize compatibility Unicode, strip Cf/Mn obfuscation, preserve NFC Hangul, and fold lookalikes."""
    nfd = unicodedata.normalize("NFD", unicodedata.normalize("NFKC", text))
    stripped = "".join(ch for ch in nfd if unicodedata.category(ch) not in ("Cf", "Mn"))
    return unicodedata.normalize("NFC", stripped).translate(_HOMOGLYPH_TABLE)


def evaluate_probe_results(
    probes: list[ProbeResult],
    policy: AuditPolicy | None = None,
    *,
    apply_ignores: bool = True,
) -> list[Finding]:
    """Evaluate live MCP probe results against runtime & token-budget rules (MA101-MA107)."""
    pol = policy or AuditPolicy()
    findings: list[Finding] = []
    tool_owners: dict[str, list[str]] = defaultdict(list)

    for probe in probes:
        if apply_ignores and probe.server_name in pol.ignore_servers:
            continue

        if not probe.ok:
            findings.append(
                _make_finding(
                    "MA105",
                    f"Live probe failed after {probe.latency_ms:.0f}ms: {probe.error or 'unknown error'}",
                    source_file=probe.source_file,
                    server_name=probe.server_name,
                    detail={"error": probe.error, "latency_ms": round(probe.latency_ms, 1)},
                )
            )
            continue

        # MA101: Prompt-injection & invisible Unicode scan on server instructions
        if probe.server_instructions:
            folded_instr = _fold_homoglyphs(probe.server_instructions)
            for label, pattern in PROMPT_INJECTION_PATTERNS:
                if pattern.search(probe.server_instructions) or pattern.search(folded_instr):
                    findings.append(
                        _make_finding(
                            "MA101",
                            f"Server `instructions` contains suspicious {label}.",
                            source_file=probe.source_file,
                            server_name=probe.server_name,
                            detail={"field": "server_instructions", "pattern": label},
                        )
                    )
                    break

        # MA101: Scan tool descriptions + raw recursive strings inside input/output schemas & annotations
        for tool in probe.tools:
            if probe.server_name not in tool_owners[tool.name]:
                tool_owners[tool.name].append(probe.server_name)

            text_pieces = [
                tool.description,
                *_iter_strings(tool.input_schema),
                *_iter_strings(tool.output_schema),
                *_iter_strings(tool.annotations),
            ]
            blob = "\n".join(p for p in text_pieces if p)
            folded_blob = _fold_homoglyphs(blob)
            for label, pattern in PROMPT_INJECTION_PATTERNS:
                if pattern.search(blob) or pattern.search(folded_blob):
                    findings.append(
                        _make_finding(
                            "MA101",
                            f"Tool `{tool.name}` contains suspicious {label} in its metadata.",
                            source_file=probe.source_file,
                            server_name=probe.server_name,
                            detail={"tool": tool.name, "pattern": label},
                        )
                    )
                    break

        # MA102: Per-server token budget
        if probe.total_schema_tokens > pol.max_server_tokens:
            pct = (probe.total_schema_tokens / pol.context_window) * 100
            findings.append(
                _make_finding(
                    "MA102",
                    (
                        f"Server tool schemas consume ~{probe.total_schema_tokens:,} tokens "
                        f"({pct:.1f}% of a {pol.context_window:,}-token context window; "
                        f"limit: {pol.max_server_tokens:,})."
                    ),
                    source_file=probe.source_file,
                    server_name=probe.server_name,
                    detail={
                        "tokens": probe.total_schema_tokens,
                        "limit": pol.max_server_tokens,
                        "context_percent": round(pct, 2),
                    },
                )
            )

        # MA103: Tool count threshold
        if len(probe.tools) > pol.max_tools_per_server:
            findings.append(
                _make_finding(
                    "MA103",
                    f"Server exposes {len(probe.tools)} tools (recommended max: {pol.max_tools_per_server}).",
                    source_file=probe.source_file,
                    server_name=probe.server_name,
                    detail={"tool_count": len(probe.tools), "limit": pol.max_tools_per_server},
                )
            )

        # MA104: Startup / handshake latency
        if probe.latency_ms > pol.max_latency_ms:
            findings.append(
                _make_finding(
                    "MA104",
                    f"MCP handshake + tools/list took {probe.latency_ms:.0f}ms (budget: {pol.max_latency_ms:.0f}ms).",
                    source_file=probe.source_file,
                    server_name=probe.server_name,
                    detail={"latency_ms": round(probe.latency_ms, 1), "limit_ms": pol.max_latency_ms},
                )
            )

    # MA107: Cross-server tool name collision / shadowing
    for tool_name, servers in sorted(tool_owners.items()):
        if len(servers) > 1:
            findings.append(
                _make_finding(
                    "MA107",
                    f"Tool name `{tool_name}` is exposed by {len(servers)} servers ({', '.join(servers)}), risking routing ambiguity or tool shadowing.",
                    detail={"tool": tool_name, "servers": servers},
                )
            )

    # MA102: Combined total token budget across all probed servers
    total_tokens = sum(p.total_schema_tokens for p in probes if p.ok)
    ok_count = sum(1 for p in probes if p.ok)
    if ok_count >= 1 and total_tokens > pol.max_total_tokens:
        pct = (total_tokens / pol.context_window) * 100
        findings.append(
            _make_finding(
                "MA102",
                (
                    f"Combined {ok_count} MCP server(s) inject ~{total_tokens:,} schema tokens "
                    f"per turn ({pct:.1f}% of a {pol.context_window:,}-token context window; "
                    f"budget: {pol.max_total_tokens:,})."
                ),
                severity=Severity.HIGH if pct >= 15.0 else Severity.MEDIUM,
                detail={
                    "total_tokens": total_tokens,
                    "server_count": ok_count,
                    "limit": pol.max_total_tokens,
                    "context_percent": round(pct, 2),
                },
            )
        )

    if apply_ignores:
        kept, _ = filter_findings_with_policy(findings, pol)
        return kept
    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.server_name or ""))
    return findings
