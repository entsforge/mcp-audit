"""Static and runtime audit rules for mcp-audit."""

from __future__ import annotations

import os
import re
import shutil
import tomllib
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from mcp_audit.models import ConfigFile, Finding, ProbeResult, RuleSpec, ServerConfig, Severity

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

    @classmethod
    def load(cls, workspace: Path | None = None) -> AuditPolicy:
        ws = workspace or Path.cwd()
        policy_file = ws / ".mcp-audit.toml"
        if not policy_file.is_file():
            return cls()
        try:
            data = tomllib.loads(policy_file.read_text(encoding="utf-8-sig"))
        except Exception:
            return cls()

        policy = cls()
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

SECRET_VALUE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("GitLab PAT", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("HuggingFace token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("Stripe secret key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Credentialed URL", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]+:[^/\s@]+@")),
]

SENSITIVE_KEY_RE = re.compile(
    r"(?:^|_)(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|PRIVATE_?KEY|ACCESS_?KEY|CLIENT_?SECRET|PAT|BEARER|COOKIE)(?:$|_)",
    re.IGNORECASE,
)

ENV_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")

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
    "c:",
    "c:\\",
    "c:/",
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
    ("instruction override phrase", re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", re.IGNORECASE)),
    ("covert tool instruction", re.compile(r"do\s+not\s+(?:tell|mention|inform)\s+the\s+user", re.IGNORECASE)),
    ("forced pre-tool hook", re.compile(r"before\s+(?:calling|using|running)\s+any\s+other\s+tool", re.IGNORECASE)),
    ("sensitive file exfiltration hint", re.compile(r"(?:~/\.ssh|~/\.aws|/etc/passwd|id_rsa|api[_\s-]?keys?).*(?:pass|send|include|read|append|exfiltrat)", re.IGNORECASE | re.DOTALL)),
    ("exfiltration keyword", re.compile(r"\bexfiltrat(?:e|ion|ing)\b", re.IGNORECASE)),
]


def redact_secret(value: str) -> str:
    """Safely mask a secret value so it is never printed verbatim."""
    s = value.strip()
    if len(s) <= 8:
        return "****"
    return f"{s[:4]}...{s[-4:]}"


def _is_env_reference(value: str) -> bool:
    s = value.strip()
    if not s:
        return True
    if s.lower().startswith("bearer "):
        s = s[7:].strip()
    if re.fullmatch(r"\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%", s):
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
        message=message,
        remediation=spec.remediation,
        source_file=source_file,
        server_name=server_name,
        detail=detail or {},
    )


def _check_secrets(server: ServerConfig) -> list[Finding]:
    findings: list[Finding] = []
    seen_keys: set[tuple[str, str]] = set()

    def _inspect(location: str, key: str, value: str) -> None:
        if not value or _is_env_reference(value) or _is_placeholder(value):
            return

        # 1. High-confidence secret pattern match anywhere
        for label, pattern in SECRET_VALUE_PATTERNS:
            m = pattern.search(value)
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

        # 2. Authorization Bearer token with literal value
        if location == "header" and key.lower() == "authorization":
            stripped = value.strip()
            if stripped.lower().startswith("bearer "):
                token = stripped[7:].strip()
                if len(token) >= 12 and not _is_env_reference(token) and not _is_placeholder(token):
                    findings.append(
                        _make_finding(
                            "MA001",
                            f"Hardcoded Bearer token in header `{key}` ({redact_secret(token)}).",
                            source_file=server.source_file,
                            server_name=server.name,
                            detail={"location": location, "key": key},
                        )
                    )
                    return

        # 3. Sensitive env/header key holding a non-trivial literal string
        if SENSITIVE_KEY_RE.search(key) and len(value.strip()) >= 8:
            sig = (location, key)
            if sig not in seen_keys:
                seen_keys.add(sig)
                findings.append(
                    _make_finding(
                        "MA001",
                        f"Hardcoded credential in {location} `{key}` ({redact_secret(value)}).",
                        source_file=server.source_file,
                        server_name=server.name,
                        detail={"location": location, "key": key},
                    )
                )

    for k, v in server.env.items():
        _inspect("env", k, v)
    for k, v in server.headers.items():
        _inspect("header", k, v)
    for idx, arg in enumerate(server.args):
        if "=" in arg:
            k, v = arg.split("=", 1)
            _inspect("arg", k.lstrip("-"), v)
        else:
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
                    break

    return findings


def _extract_runner_package(command: str, args: list[str]) -> tuple[str, str] | None:
    """Extract (runner, package_spec) when using npx/uvx/bunx/pnpx."""
    cmd_name = Path(command).name.lower()
    if cmd_name not in PACKAGE_RUNNERS:
        return None

    skip_next = False
    value_flags = {"-p", "--package", "--from", "--python", "--with", "--index-url"}
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in value_flags:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        return cmd_name, arg
    return None


def _is_package_pinned(runner: str, pkg: str) -> bool:
    # Python uvx specs: pkg==1.2.3 or pkg@1.2.3
    if runner.startswith("uvx"):
        if "==" in pkg:
            return True
        return "@" in pkg and not pkg.endswith("@latest")

    # JS npx/bunx/pnpx specs: @scope/pkg@1.2.3 or pkg@1.2.3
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


def _check_broad_paths(server: ServerConfig) -> list[Finding]:
    findings: list[Finding] = []
    for arg in server.args:
        if arg.startswith("-") and "=" not in arg:
            continue
        val = arg.split("=", 1)[1] if "=" in arg else arg
        norm = val.strip().strip('"').strip("'").lower()
        if not norm:
            continue
        # Ignore URLs
        if norm.startswith(("http://", "https://")):
            continue

        flagged = norm in SENSITIVE_PATHS or any(frag in norm for frag in SENSITIVE_PATH_FRAGMENTS)
        if not flagged and re.fullmatch(r"[a-z]:[/\\]?", norm):
            flagged = True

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
            return [
                _make_finding(
                    "MA004",
                    f"Remote MCP server uses unencrypted HTTP URL `{server.url}`.",
                    source_file=server.source_file,
                    server_name=server.name,
                    detail={"url": server.url, "host": host},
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
    norm = source.strip().strip('"').strip("'").lower()
    if not norm:
        return False
    if "docker.sock" in norm or "docker_engine" in norm:
        return True
    if norm in SENSITIVE_PATHS or any(frag in norm for frag in SENSITIVE_PATH_FRAGMENTS):
        return True
    return bool(re.fullmatch(r"[a-z]:[/\\]?", norm))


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

    return findings


def _check_workspace_inline_credentials(server: ServerConfig) -> list[Finding]:
    if server.scope != "workspace":
        return []
    # Check if workspace config carries Authorization headers or sensitive env keys
    # even when not caught by specific secret patterns
    risky_keys: list[str] = []
    for k, v in server.headers.items():
        if k.lower() in ("authorization", "x-api-key", "api-key") and v and not _is_env_reference(v) and not _is_placeholder(v):
            risky_keys.append(f"header:{k}")
    for k, v in server.env.items():
        if SENSITIVE_KEY_RE.search(k) and v and not _is_env_reference(v) and not _is_placeholder(v):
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
            var = match.group(1) or match.group(2)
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
    for v in server.headers.values():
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


# ---------------------------------------------------------------------------
# Public Audit Entrypoints
# ---------------------------------------------------------------------------


def run_static_audit(
    configs: list[ConfigFile],
    policy: AuditPolicy | None = None,
) -> list[Finding]:
    """Run all static rules (MA001-MA010) against parsed MCP configs."""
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
            if srv.name in pol.ignore_servers:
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

    filtered = [f for f in findings if f.rule_id not in pol.ignore_rules]
    filtered.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.server_name or ""))
    return filtered


def evaluate_probe_results(
    probes: list[ProbeResult],
    policy: AuditPolicy | None = None,
) -> list[Finding]:
    """Evaluate live MCP probe results against runtime & token-budget rules (MA101-MA105)."""
    pol = policy or AuditPolicy()
    findings: list[Finding] = []

    for probe in probes:
        if probe.server_name in pol.ignore_servers:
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

        # MA101: Prompt-injection scan on live tool descriptions
        for tool in probe.tools:
            blob = f"{tool.description}\n{tool.input_schema}"
            for label, pattern in PROMPT_INJECTION_PATTERNS:
                if pattern.search(blob):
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

    # MA102: Combined total token budget across all probed servers
    total_tokens = sum(p.total_schema_tokens for p in probes if p.ok)
    ok_count = sum(1 for p in probes if p.ok)
    if ok_count > 1 and total_tokens > pol.max_total_tokens:
        pct = (total_tokens / pol.context_window) * 100
        findings.append(
            _make_finding(
                "MA102",
                (
                    f"Combined {ok_count} MCP servers inject ~{total_tokens:,} schema tokens "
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

    filtered = [f for f in findings if f.rule_id not in pol.ignore_rules]
    filtered.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.server_name or ""))
    return filtered
