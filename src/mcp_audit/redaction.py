"""Unified secret detection & redaction helpers used across all output paths."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

# High-confidence provider token prefixes and patterns
# Use (?<![A-Za-z0-9]) instead of \b before prefixes so tokens after `_` (e.g. `cfg_ghp_...`) are also caught.
SECRET_VALUE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI API key", re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9])")),
    ("Anthropic API key", re.compile(r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9])")),
    ("GitHub token", re.compile(r"(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}(?![A-Za-z0-9])")),
    ("GitHub fine-grained PAT", re.compile(r"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}(?![A-Za-z0-9])")),
    ("Google API key", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{30,}(?![A-Za-z0-9])")),
    ("AWS Access Key ID", re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("Slack token", re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9])")),
    ("GitLab PAT", re.compile(r"(?<![A-Za-z0-9])glpat-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9])")),
    ("HuggingFace token", re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{20,}(?![A-Za-z0-9])")),
    ("Stripe secret key", re.compile(r"(?<![A-Za-z0-9])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}(?![A-Za-z0-9])")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Credentialed URL", re.compile(r"\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]+:[^/\s@]+@")),
]

KNOWN_TOKEN_PREFIX_RE = re.compile(
    r"^(sk-proj-|sk-ant-|sk-live-|sk-test-|sk_live_|sk_test_|rk_live_|rk_test_|"
    r"github_pat_|ghp_|gho_|ghu_|ghs_|ghr_|glpat-|xox[baprs]-|AIza|AKIA|ASIA|hf_|sk-)"
)

SENSITIVE_KEY_RE = re.compile(
    r"(?:^|[_-])(?:API[_-]?KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASS|AUTH|AUTHORIZATION|PRIVATE[_-]?KEY|"
    r"ACCESS[_-]?KEY|CLIENT[_-]?SECRET|PAT|BEARER|COOKIE|CREDENTIAL)(?:$|[_-])",
    re.IGNORECASE,
)

# In URL query params, bare `?key=...` is also commonly an API credential
SENSITIVE_QUERY_KEY_RE = re.compile(
    r"^(?:key|api[_-]?key|access[_-]?key|token|secret|password|passwd|auth)$",
    re.IGNORECASE,
)

_SENSITIVE_WORDS = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "secret",
        "secrets",
        "token",
        "tokens",
        "auth",
        "authorization",
        "bearer",
        "cookie",
        "credential",
        "credentials",
        "pat",
        "apikey",
    }
)

# Suffixes indicating a path/config/metadata option rather than an inline secret value
_NON_SECRET_SUFFIX_WORDS = frozenset(
    {
        "file",
        "path",
        "dir",
        "folder",
        "url",
        "uri",
        "name",
        "env",
        "var",
        "type",
        "mode",
        "format",
        "limit",
        "count",
        "timeout",
        "ttl",
        "expiry",
        "expire",
        "length",
        "size",
        "prefix",
        "suffix",
        "enabled",
        "disable",
        "disabled",
    }
)

# Compound `*_key` names that are clearly non-secret structural keys
_BENIGN_KEY_PREFIXES = frozenset(
    {"sort", "primary", "foreign", "cache", "routing", "partition", "idempotency", "group", "index", "join", "shard"}
)

# Safe HTTP header names whose values may remain visible in discover / dry-run
_SAFE_HEADER_NAMES = frozenset(
    {"content-type", "accept", "user-agent", "accept-encoding", "accept-language", "cache-control", "x-request-id"}
)

_HEADER_FLAGS = frozenset({"-h", "--header"})
_HEADER_KV_RE = re.compile(r"^([A-Za-z0-9_-]+)(\s*:\s*)(.+)$")
_FLAG_EQ_RE = re.compile(r"^(--?[A-Za-z0-9_.-]+|[A-Za-z_][A-Za-z0-9_.-]*)=(.*)$")
_AUTH_SCHEME_RE = re.compile(r"^(Bearer|Basic|Token|Digest|ApiKey)(\s+)([^\s\"']+)$", re.IGNORECASE)
_AUTH_HEADER_TEXT_RE = re.compile(
    r"(\bAuthorization\s*:\s*(?:Bearer|Basic|Token|Digest|ApiKey)\s+)([^\s\"']+)",
    re.IGNORECASE,
)
_BEARER_TEXT_RE = re.compile(r"\b(Bearer)(\s+)([A-Za-z0-9._~+/=-]{8,})", re.IGNORECASE)
_AUTH_PROSE_WORDS = frozenset({"token", "tokens", "auth", "header", "headers", "secret", "secrets", "credential", "credentials", "scheme"})
_URL_IN_TEXT_RE = re.compile(r"(?:git\+)?[a-zA-Z][a-zA-Z0-9+.-]*://[^\s\"'`,;)>]+")
_JSON_SECRET_KV_RE = re.compile(
    r'("([A-Za-z0-9_-]+)"\s*:\s*")([^"\\]*(?:\\.[^"\\]*)*)(")',
)
_SINGLE_QUOTE_SECRET_KV_RE = re.compile(
    r"('([A-Za-z0-9_-]+)'\s*:\s*')([^'\\]*(?:\\.[^'\\]*)*)(')",
)
_INLINE_ENV_ASSIGN_RE = re.compile(
    r"(?<![A-Za-z0-9_/-])([A-Za-z_][A-Za-z0-9_]*)=([^\s\"'`;&|]+)",
)


def split_identifier_words(name: str) -> list[str]:
    """Split snake_case, kebab-case, and camelCase/PascalCase names into lowercase words."""
    # Insert separator before camelCase transitions: dbPassword -> db_Password, APIKey -> API_Key
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", spaced)
    return [w.lower() for w in re.split(r"[^A-Za-z0-9]+", spaced) if w]


def is_sensitive_key_name(name: str) -> bool:
    """Return True if an identifier (`--dbPassword`, `--openai-key`, `GITHUB_TOKEN`) holds a secret.

    Excludes file/path/metadata suffixes like `--token-file` or `--password-path`.
    """
    words = split_identifier_words(name)
    if not words:
        return False
    if len(words) >= 2 and words[-1] in _NON_SECRET_SUFFIX_WORDS:
        return False
    if any(w in _SENSITIVE_WORDS for w in words):
        return True
    # Match `*-key` / `*Key` (e.g. `--openai-key`, `stripeKey`) unless a benign structural key
    return words[-1] == "key" and len(words) >= 2 and words[0] not in _BENIGN_KEY_PREFIXES


def is_sensitive_flag(flag: str) -> bool:
    """Return True if a long CLI flag name (e.g. `--dbPassword`, `--openai-key`) carries secrets.

    Intentionally excludes short single-dash flags like `-p` (port/publish/package)
    and path flags like `--token-file`.
    """
    if not flag.startswith("--") or "=" in flag:
        return False
    return is_sensitive_key_name(flag.lstrip("-"))


def _scrub_secret_patterns(text: str) -> str:
    out = text
    for label, pattern in SECRET_VALUE_PATTERNS:
        if label == "Credentialed URL":
            continue
        out = pattern.sub(lambda m: redact_secret(m.group(0)), out)
    return out


def redact_secret(value: str) -> str:
    """Safely mask a secret value without leaking suffix entropy.

    - Known structured tokens keep only their public type prefix (e.g. `ghp_***`).
    - Passwords and generic secrets are completely masked as `****`.
    """
    s = value.strip()
    if not s:
        return "****"
    auth_m = _AUTH_SCHEME_RE.fullmatch(s)
    if auth_m:
        scheme, sp, inner = auth_m.group(1), auth_m.group(2), auth_m.group(3)
        return f"{scheme}{sp}{redact_secret(inner)}"
    m = KNOWN_TOKEN_PREFIX_RE.match(s)
    if m:
        return f"{m.group(1)}***"
    return "****"


def redact_url(url: str) -> str:
    """Mask userinfo credentials, secret tokens in path/fragment, and sensitive query parameters."""
    prefix = ""
    working = url
    if working.lower().startswith("git+"):
        prefix = working[:4]
        working = working[4:]

    try:
        parsed = urlsplit(working)
    except Exception:
        return url

    if not parsed.scheme or not parsed.netloc:
        return url

    # 1. Mask userinfo: `user:pass@host` -> `user:****@host`, `token@host` -> `<redacted>@host`
    netloc = parsed.netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        if ":" in userinfo:
            user, pwd = userinfo.split(":", 1)
            netloc = f"{user}:{redact_secret(pwd)}@{hostport}"
        elif userinfo.lower() != "git":
            netloc = f"{redact_secret(userinfo)}@{hostport}"

    # 2. Mask known secret tokens embedded in URL path or fragment (e.g. `/mcp/sk-proj-...`)
    path = _scrub_secret_patterns(parsed.path)
    fragment = _scrub_secret_patterns(parsed.fragment)

    # 3. Mask sensitive query params or values matching secret patterns
    query = parsed.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted_pairs: list[tuple[str, str]] = []
        changed = False
        for k, v in pairs:
            if (
                is_sensitive_key_name(k)
                or SENSITIVE_QUERY_KEY_RE.fullmatch(k)
                or any(p.search(v) for _, p in SECRET_VALUE_PATTERNS)
            ):
                redacted_pairs.append((k, redact_secret(v)))
                changed = True
            else:
                redacted_pairs.append((k, v))
        if changed:
            query = urlencode(redacted_pairs, safe="*")

    return prefix + urlunsplit((parsed.scheme, netloc, path, query, fragment))


def _redact_json_secrets(text: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        prefix, key, val, suffix = m.group(1), m.group(2), m.group(3), m.group(4)
        if _is_env_placeholder_like(val):
            return m.group(0)
        if is_sensitive_key_name(key) or any(p.search(val) for _, p in SECRET_VALUE_PATTERNS):
            return f"{prefix}{redact_secret(val)}{suffix}"
        return m.group(0)

    out = _JSON_SECRET_KV_RE.sub(_repl, text)
    if "'" in out:
        out = _SINGLE_QUOTE_SECRET_KV_RE.sub(_repl, out)
    return out


def _redact_inline_assignments(text: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        key, val = m.group(1), m.group(2)
        if not val or val == "****" or val.endswith("***") or _is_env_placeholder_like(val):
            return m.group(0)
        if is_sensitive_key_name(key):
            return f"{key}={redact_secret(val)}"
        return m.group(0)

    return _INLINE_ENV_ASSIGN_RE.sub(_repl, text)


def redact_text(text: str) -> str:
    """Scrub URLs (userinfo/path/query), auth headers, inline JSON/dict/env secrets, and known tokens."""
    # 1. Redact embedded URLs (handles userinfo, path tokens, query params)
    out = _URL_IN_TEXT_RE.sub(lambda m: redact_url(m.group(0)), text)

    # 2. Redact inline JSON / Python-dict secret fields (`{"password":"..."}`, `{'password':'...'}`)
    if (":" in out) and ('"' in out or "'" in out):
        out = _redact_json_secrets(out)

    # 3. Redact inline shell/env assignments (`export MY_PASSWORD=secret`)
    if "=" in out:
        out = _redact_inline_assignments(out)

    # 3. Redact `Authorization: Bearer/Basic/Token/Digest/ApiKey <cred>` headers and standalone `Bearer <token>`
    out = _AUTH_HEADER_TEXT_RE.sub(
        lambda m: m.group(0)
        if m.group(2).startswith(("$", "%"))
        else f"{m.group(1)}{redact_secret(m.group(2))}",
        out,
    )
    out = _BEARER_TEXT_RE.sub(
        lambda m: m.group(0)
        if m.group(3).startswith(("$", "%")) or m.group(3).lower() in _AUTH_PROSE_WORDS
        else f"{m.group(1)}{m.group(2)}{redact_secret(m.group(3))}",
        out,
    )

    # 4. Redact known provider token patterns
    return _scrub_secret_patterns(out)


def redact_value(obj: Any) -> Any:
    """Recursively redact secrets inside structured finding `detail` payloads."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, dict):
        return {k: redact_value(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_value(v) for v in obj]
    return obj


def _is_env_placeholder_like(val: str) -> bool:
    s = val.strip()
    m = _AUTH_SCHEME_RE.fullmatch(s)
    if m:
        s = m.group(3).strip()
    return bool(
        re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%", s)
    )


def redact_args(args: list[str]) -> list[str]:
    """Mask secrets in CLI argument arrays (sensitive flags, headers, JSON strings, URLs, tokens)."""
    result: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        low = arg.lower()

        # Header flag (`-H "Authorization: Basic ..."`, `--header "X-Custom: ..."`)
        if low in _HEADER_FLAGS and i + 1 < len(args):
            result.append(arg)
            hdr_val = args[i + 1]
            hdr_m = _HEADER_KV_RE.match(hdr_val)
            if hdr_m:
                hname, sep, hval = hdr_m.group(1), hdr_m.group(2), hdr_m.group(3)
                if hname.lower() in _SAFE_HEADER_NAMES or _is_env_placeholder_like(hval):
                    result.append(hdr_val)
                else:
                    result.append(f"{hname}{sep}{redact_secret(hval)}")
            else:
                result.append(redact_text(hdr_val))
            i += 2
            continue

        # Space-separated sensitive long flag (`--dbPassword val`, `--openai-key val`)
        if is_sensitive_flag(arg) and i + 1 < len(args):
            result.append(arg)
            nxt = args[i + 1]
            result.append(nxt if _is_env_placeholder_like(nxt) else redact_secret(nxt))
            i += 2
            continue

        # Key=Value flag (`--openai-key=secret`, `--dbPassword=secret`, `--header=Authorization: ...`)
        eq_m = _FLAG_EQ_RE.match(arg)
        if eq_m:
            flag_part, val_part = eq_m.group(1), eq_m.group(2)
            key_clean = flag_part.lstrip("-")
            if is_sensitive_key_name(key_clean) and not _is_env_placeholder_like(val_part):
                result.append(f"{flag_part}={redact_secret(val_part)}")
            elif key_clean.lower() == "header" and ":" in val_part:
                hdr_m = _HEADER_KV_RE.match(val_part)
                if hdr_m and hdr_m.group(1).lower() not in _SAFE_HEADER_NAMES and not _is_env_placeholder_like(hdr_m.group(3)):
                    result.append(f"{flag_part}={hdr_m.group(1)}{hdr_m.group(2)}{redact_secret(hdr_m.group(3))}")
                else:
                    result.append(f"{flag_part}={redact_text(val_part)}")
            elif "://" in val_part:
                result.append(f"{flag_part}={redact_url(val_part)}")
            else:
                result.append(f"{flag_part}={redact_text(val_part)}")
            i += 1
            continue

        # Standalone header-style argument (`"Authorization: Basic ..."`, `"X-Api-Key: ..."`)
        hdr_m = _HEADER_KV_RE.match(arg)
        if hdr_m and "://" not in arg and not arg.lstrip().startswith("{"):
            hname, sep, hval = hdr_m.group(1), hdr_m.group(2), hdr_m.group(3)
            if is_sensitive_key_name(hname) and not _is_env_placeholder_like(hval):
                result.append(f"{hname}{sep}{redact_secret(hval)}")
                i += 1
                continue

        # Standalone URL or JSON/token argument
        if "://" in arg:
            result.append(redact_url(arg))
        else:
            result.append(redact_text(arg))
        i += 1

    return result


def redact_known_secrets(text: str, known_secrets: list[str] | set[str] | tuple[str, ...] | None) -> str:
    """Scrub explicit caller-supplied opaque secret values (e.g. --env / --header) from text."""
    if not text:
        return text
    cleaned = redact_text(text)
    if not known_secrets:
        return cleaned
    # Replace longest literals first so substrings cannot leave fragments behind
    candidates = sorted({s for s in known_secrets if isinstance(s, str) and len(s) >= 4}, key=len, reverse=True)
    for secret in candidates:
        if secret in cleaned:
            cleaned = cleaned.replace(secret, redact_secret(secret))
    return cleaned


def collect_server_known_secrets(server: Any) -> list[str]:
    """Collect literal secret values supplied on a ServerConfig (`env`, `headers`, URL password)."""
    secrets: list[str] = []
    for k, v in (getattr(server, "env", None) or {}).items():
        if not isinstance(v, str):
            continue
        s = v.strip()
        if len(s) >= 4 and not _is_env_placeholder_like(s) and (is_sensitive_key_name(k) or redact_text(s) != s):
            secrets.append(s)
    for k, v in (getattr(server, "headers", None) or {}).items():
        if not isinstance(v, str):
            continue
        s = v.strip()
        if len(s) >= 4 and not _is_env_placeholder_like(s) and (is_sensitive_key_name(k) or redact_text(s) != s):
            secrets.append(s)
            m = _AUTH_SCHEME_RE.match(s)
            if m:
                cred = m.group(3).strip()
                if len(cred) >= 4 and not _is_env_placeholder_like(cred):
                    secrets.append(cred)
    url = getattr(server, "url", None)
    if isinstance(url, str) and "://" in url:
        try:
            parts = urlsplit(url)
            if parts.password and len(parts.password) >= 4:
                secrets.append(parts.password)
        except ValueError:
            pass
    return secrets
