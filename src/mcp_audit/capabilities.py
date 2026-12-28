"""Tool capability and risk classification for `mcp-audit check` (MCP X-Ray).

Combines official MCP `ToolAnnotations` (`readOnlyHint`, `destructiveHint`,
`openWorldHint`) with transparent, word-boundary heuristics over tool names,
descriptions, and input schema property names. Zero runtime dependencies.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from mcp_audit.models import ToolInfo

CAPABILITY_ORDER: tuple[str, ...] = (
    "shell_exec",
    "destructive",
    "file_write",
    "network",
    "read_only",
    "other",
)

CAPABILITY_LABELS: dict[str, str] = {
    "shell_exec": "Shell / Code Exec",
    "destructive": "Destructive",
    "file_write": "File Write",
    "network": "Network / External",
    "read_only": "Read-Only",
    "other": "Other / Unclassified",
}

_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_TOKEN_RE = re.compile(r"[a-z0-9]+")

# Word-level signals checked against tokenized tool names
_SHELL_EXEC_VERBS = frozenset({"exec", "execute", "eval", "spawn"})
_SHELL_INTERPRETER_TOKENS = frozenset({"shell", "bash", "sh", "zsh", "powershell", "cmd", "terminal"})
_SHELL_EXEC_NOUNS = frozenset(
    {"command", "shell", "bash", "sh", "zsh", "powershell", "cmd", "terminal", "process", "script", "code", "repl", "subprocess"}
)
_RUN_VERBS = frozenset({"run", "start", "launch", "invoke"})

_DESTRUCTIVE_VERBS = frozenset(
    {
        "delete",
        "del",
        "remove",
        "rm",
        "drop",
        "truncate",
        "destroy",
        "purge",
        "wipe",
        "kill",
        "terminate",
        "erase",
        "uninstall",
        "revoke",
        "force",
    }
)

_FILE_WRITE_VERBS = frozenset(
    {"write", "edit", "patch", "save", "append", "mkdir", "makedirs", "touch", "chmod", "chown", "rename", "move", "mv", "copy", "cp"}
)
_FILE_NOUNS = frozenset(
    {"file", "files", "dir", "directory", "folder", "path", "notebook", "document", "workbook", "sheet", "worksheet"}
)
_CREATE_VERBS = frozenset({"create", "update", "modify", "set", "replace", "insert", "apply", "format"})

_NETWORK_NAME_TOKENS = frozenset(
    {
        "http",
        "https",
        "fetch",
        "curl",
        "request",
        "webhook",
        "browser",
        "navigate",
        "goto",
        "click",
        "screenshot",
        "scrape",
        "crawl",
        "download",
        "upload",
        "email",
        "mail",
        "slack",
        "discord",
        "tweet",
        "publish",
        "deploy",
        "push",
        "merge",
        "pr",
        "issue",
        "comment",
        "github",
        "web",
        "url",
    }
)

_READ_ONLY_VERBS = frozenset(
    {
        "read",
        "get",
        "list",
        "ls",
        "find",
        "search",
        "query",
        "fetch",
        "inspect",
        "describe",
        "show",
        "view",
        "check",
        "ping",
        "status",
        "health",
        "info",
        "stats",
        "count",
        "summarize",
        "summary",
        "explain",
        "analyze",
        "preview",
        "diff",
        "lookup",
        "resolve",
        "tree",
        "cat",
        "head",
        "tail",
        "grep",
        "stat",
        "exists",
    }
)

# High-precision description phrase patterns (avoid matching unrelated words)
_DESC_SHELL_RE = re.compile(
    r"\b(?:executes?|runs?|spawns?|invokes?|launch(?:es)?)\s+"
    r"(?:(?:a|an|arbitrary|the)\s+)*(?:(?:shell|bash|terminal|system|os|cli)\b"
    r"|command(?:s|\s+line)?\b|code\b)"
    r"|\b(?:shell\s+command|command\s+line)\s+execution\b",
    re.IGNORECASE,
)
_DESC_DESTRUCTIVE_RE = re.compile(
    r"\b(?:permanently\s+delete|delete\s+(?:a\s+|the\s+)?(?:file|directory|folder|table|database|branch|repo|repository|record|resource)|drop\s+table|kill\s+(?:a\s+|the\s+)?process|terminate\s+(?:a\s+|the\s+)?process)\b",
    re.IGNORECASE,
)
_DESC_FILE_WRITE_RE = re.compile(
    r"\b(?:write|overwrite|append|edit|modify|create|move|rename|patch)\s+(?:to\s+)?(?:a\s+|an\s+|the\s+|local\s+)?(?:file|files|directory|folder|disk)\b",
    re.IGNORECASE,
)
_DESC_NETWORK_RE = re.compile(
    r"\b(?:http\s+request|send\s+(?:an?\s+)?(?:http|api|webhook|email|message)|navigate\s+to\s+(?:a\s+)?url|fetch\s+(?:a\s+)?(?:url|web\s*page)|open\s+(?:a\s+)?url|browser\s+page)\b",
    re.IGNORECASE,
)


def _tokenize_name(name: str) -> list[str]:
    spaced = _CAMEL_SPLIT_RE.sub(r"\1 \2", name)
    return _TOKEN_RE.findall(spaced.lower())


def _schema_prop_tokens(schema: dict[str, Any]) -> set[str]:
    props = schema.get("properties")
    if not isinstance(props, dict):
        return set()
    out: set[str] = set()
    for key in props:
        if isinstance(key, str):
            out.update(_tokenize_name(key))
    return out


@dataclass
class ToolCapability:
    """Classified capability profile for a single MCP tool."""

    name: str
    estimated_tokens: int
    tags: list[str] = field(default_factory=list)
    risk: str = "low"  # "high" | "medium" | "low"
    source: str = "inferred"  # "annotated" | "inferred" | "mixed"
    annotations: dict[str, Any] = field(default_factory=dict)
    annotation_conflicts: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "name": self.name,
            "estimated_tokens": self.estimated_tokens,
            "tags": list(self.tags),
            "risk": self.risk,
            "source": self.source,
            "annotations": dict(self.annotations),
        }
        if self.annotation_conflicts:
            data["annotation_conflicts"] = list(self.annotation_conflicts)
        return data


@dataclass
class CapabilitySummary:
    """Aggregated capability breakdown across all tools exposed by a server."""

    tools: list[ToolCapability] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    annotated_tools: int = 0
    inferred_tools: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "counts": dict(self.counts),
            "annotated_tools": self.annotated_tools,
            "inferred_tools": self.inferred_tools,
            "tools": [t.to_dict() for t in self.tools],
        }


def classify_tool(tool: ToolInfo) -> ToolCapability:
    """Classify a single tool using MCP annotations first, then word-boundary heuristics."""
    ann = tool.annotations if isinstance(tool.annotations, dict) else {}
    read_only_hint = ann.get("readOnlyHint") if isinstance(ann.get("readOnlyHint"), bool) else None
    destructive_hint = (
        ann.get("destructiveHint") if isinstance(ann.get("destructiveHint"), bool) else None
    )
    open_world_hint = ann.get("openWorldHint") if isinstance(ann.get("openWorldHint"), bool) else None

    has_annotation = any(v is not None for v in (read_only_hint, destructive_hint, open_world_hint))

    name_tokens = _tokenize_name(tool.name)
    name_set = set(name_tokens)
    prop_tokens = _schema_prop_tokens(tool.input_schema)
    desc = tool.description or ""

    tags: list[str] = []
    conflicts: list[str] = []
    used_annotation = False
    used_inference = False

    # 1. Shell / code execution (always checked even if annotations claim readOnly)
    # Bare interpreter names (e.g. `bash`, `shell`) count as execution, while compound read
    # queries like `read_shell_history` do NOT unless paired with an exec/run verb.
    is_bare_interpreter = len(name_tokens) == 1 and bool(name_set & _SHELL_INTERPRETER_TOKENS)
    is_shell_name = (
        bool(name_set & _SHELL_EXEC_VERBS)
        or is_bare_interpreter
        or (bool(name_set & _RUN_VERBS) and bool(name_set & _SHELL_EXEC_NOUNS))
    )
    is_shell_desc = bool(_DESC_SHELL_RE.search(desc))
    if is_shell_name or is_shell_desc:
        tags.append("shell_exec")
        used_inference = True
        if read_only_hint is True:
            conflicts.append("readOnlyHint=true conflicts with inferred shell_exec")

    # 2. Destructive actions (keep strong inferred evidence even if destructiveHint=false)
    inferred_destructive = bool(name_set & _DESTRUCTIVE_VERBS) or bool(_DESC_DESTRUCTIVE_RE.search(desc))
    if destructive_hint is True:
        tags.append("destructive")
        used_annotation = True
    elif inferred_destructive:
        tags.append("destructive")
        used_inference = True
        if destructive_hint is False:
            conflicts.append("destructiveHint=false conflicts with inferred destructive")
        if read_only_hint is True:
            conflicts.append("readOnlyHint=true conflicts with inferred destructive")

    # 3. File write / local mutation (never silently erased by readOnlyHint=true)
    is_file_write_name = bool(name_set & _FILE_WRITE_VERBS) or (
        bool(name_set & _CREATE_VERBS)
        and (bool(name_set & _FILE_NOUNS) or ("path" in prop_tokens and "content" in prop_tokens))
    )
    is_file_write_desc = bool(_DESC_FILE_WRITE_RE.search(desc))
    if is_file_write_name or is_file_write_desc:
        tags.append("file_write")
        used_inference = True
        if read_only_hint is True:
            conflicts.append("readOnlyHint=true conflicts with inferred file_write")

    # 4. Network / external world access
    inferred_network = (
        bool(name_set & _NETWORK_NAME_TOKENS)
        or bool(_DESC_NETWORK_RE.search(desc))
        or ("url" in prop_tokens and not (name_set & _FILE_NOUNS))
    )
    if open_world_hint is True:
        tags.append("network")
        used_annotation = True
    elif inferred_network:
        tags.append("network")
        used_inference = True
        if open_world_hint is False:
            conflicts.append("openWorldHint=false conflicts with inferred network")

    # 5. Read-only (when no mutating/exec capability is present)
    mutating = any(t in tags for t in ("shell_exec", "destructive", "file_write"))
    if read_only_hint is True and not mutating:
        tags.append("read_only")
        used_annotation = True
    elif not mutating and read_only_hint is not False and bool(name_set & _READ_ONLY_VERBS):
        tags.append("read_only")
        used_inference = True

    # 6. Fallback
    if not tags:
        tags.append("other")
        if has_annotation:
            used_annotation = True
        else:
            used_inference = True

    # Preserve canonical tag ordering
    ordered_tags = [t for t in CAPABILITY_ORDER if t in tags]

    if "shell_exec" in ordered_tags or "destructive" in ordered_tags:
        risk = "high"
    elif "file_write" in ordered_tags or "network" in ordered_tags:
        risk = "medium"
    else:
        risk = "low"

    if (used_annotation and used_inference) or (conflicts and has_annotation):
        source = "mixed"
    elif used_annotation:
        source = "annotated"
    else:
        source = "inferred"

    return ToolCapability(
        name=tool.name,
        estimated_tokens=tool.estimated_tokens,
        tags=ordered_tags,
        risk=risk,
        source=source,
        annotations={
            k: v
            for k, v in ann.items()
            if k in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")
        },
        annotation_conflicts=conflicts,
    )


def summarize_capabilities(tools: list[ToolInfo]) -> CapabilitySummary:
    """Classify all tools from a probe result and return aggregated counts."""
    classified = [classify_tool(t) for t in tools]
    counts: dict[str, int] = {cap: 0 for cap in CAPABILITY_ORDER}
    annotated_tools = 0
    inferred_tools = 0
    for tc in classified:
        if tc.source in ("annotated", "mixed"):
            annotated_tools += 1
        else:
            inferred_tools += 1
        for tag in tc.tags:
            counts[tag] = counts.get(tag, 0) + 1
    return CapabilitySummary(
        tools=classified,
        counts=counts,
        annotated_tools=annotated_tools,
        inferred_tools=inferred_tools,
    )
