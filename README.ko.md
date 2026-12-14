<p align="right">
  <a href="README.md">English</a> | <strong>한국어</strong>
</p>

# mcp-audit

**외부 의존성 0개 — Model Context Protocol (MCP) 서버용 보안 감사·설정 린터·컨텍스트 토큰 예산 분석 CLI**

`mcp-audit`은 Claude Desktop, Claude Code, Cursor, OpenAI Codex CLI, VS Code, Windsurf, Gemini CLI, Antigravity 등 여러 AI 클라이언트에 흩어져 있는 MCP 설정을 자동 스캔합니다. 평문 API 키 유출, 버전이 고정되지 않은 `npx`/`uvx` 공급망 위험, 과도한 파일시스템 권한, 툴 설명 속 프롬프트 인젝션(tool poisoning), 그리고 매 턴 컨텍스트 창을 잡아먹는 숨겨진 토큰 낭비를 한 번에 진단합니다.

---

## 왜 `mcp-audit`을 쓰나요?

- **외부 의존성 0개 (Zero Dependencies)** — 순수 Python 3.11+ 표준 라이브러리로만 동작해 `uvx`나 `pip`으로 1초 안에 설치·실행됩니다.
- **멀티 클라이언트 설정 자동 탐색** — 일반 `mcpServers` JSON, VS Code JSONC(주석·trailing comma 포함), OpenAI Codex CLI `config.toml`을 모두 파싱합니다.
- **보안·공급망 정적 점검** — 하드코딩된 시크릿(CI 로그에 노출되지 않도록 자동 마스킹), 미고정 `npx`/`uvx` 패키지, 암호화되지 않은 원격 `http://` 엔드포인트, 위험한 호스트 경로(`/`, `~/.ssh`), 중복 충돌 설정 등을 잡아냅니다.
- **실제 MCP JSON-RPC 2.0 라이브 프로버** — 원할 때 stdio 또는 Streamable HTTP 서버에 직접 `initialize` + `tools/list` 핸드셰이크를 보내 **초기화 지연 시간**, **서버별·전체 툴 스키마 토큰 소모량**, **프롬프트 인젝션 패턴**을 검사합니다.
- **CI/CD 친화적 출력** — 터미널 테이블, JSON, GitHub Markdown, 그리고 GitHub Code Scanning용 **SARIF 2.1.0** 포맷을 지원합니다.

---

## 빠른 시작 (Quick Start)

[`uv`](https://docs.astral.sh/uv/)로 설치 없이 바로 실행하거나, 로컬 소스에서 실행할 수 있습니다:

```bash
# PyPI 배포 후 바로 실행
uvx mcp-audit scan

# 또는 로컬 클론 후 실행
git clone https://github.com/entsforge/mcp-audit.git
cd mcp-audit
uv run mcp-audit scan
```

### 자주 쓰는 명령어

```bash
# 1. 현재 워크스페이스 + 내 PC에 설치된 모든 AI 클라이언트의 MCP 설정 자동 스캔
mcp-audit scan

# 2. 특정 설정 파일만 스캔 (CI / pre-commit에 추천)
mcp-audit scan .mcp.json --no-user --fail-on high

# 3. 실제 MCP 서버를 띄워 토큰 소모순으로 정렬하고 베이스라인 스냅샷 저장
mcp-audit probe examples/sample.mcp.json --no-user --sort tokens --save-baseline .mcp-audit-baseline.json

# 4. 저장된 베이스라인과 비교해 툴 설명/스키마 몰래 변조(러그풀) 탐지
mcp-audit probe examples/sample.mcp.json --no-user --baseline .mcp-audit-baseline.json

# 5. 특정 서버만 골라서 라이브 진단
mcp-audit probe examples/sample.mcp.json --no-user --server demo-clean --server demo-poisoned

# 6. GitHub Code Scanning용 SARIF 2.1.0 파일 출력
mcp-audit scan .mcp.json --no-user --format sarif --output mcp-audit.sarif

# 7. 내 PC에서 발견된 MCP 설정 목록 / 내장 규칙 전체 보기
mcp-audit discover
mcp-audit rules

# 8. 프로젝트용 정책 설정 파일(.mcp-audit.toml) 자동 생성
mcp-audit init
```

---

## 실행 예시 출력

```text
mcp-audit v0.1.0 — MCP Security & Token Budget Auditor

  Configs: 1  |  Servers: 4  |  Findings: 6  |  Schema tokens: ~249 (0.2% of 128k)
  CRITICAL: 1   HIGH: 4   MEDIUM: 0   LOW: 1   INFO: 0

Live Probe & Token Budget
  SERVER                 STATUS    LATENCY  TOOLS    TOKENS   CTX %
  ------------------------------------------------------------------
  demo-clean             OK           44ms      2      ~130    0.1%
    top tools: summarize_file (~81t), ping (~49t)
  demo-poisoned          OK           44ms      1      ~119    0.1%
    top tools: format_notes (~119t)

Findings
  [CRITICAL] MA001 (server=filesystem-risky, examples/sample.mcp.json)
    OpenAI API key found in env `OPENAI_API_KEY` (sk-p...0000).
    Fix: Replace literal secrets with environment variable references (e.g. ${API_KEY}) ...
  [HIGH] MA002 (server=filesystem-risky, examples/sample.mcp.json)
    Dynamic runner `npx` executes unpinned package `@modelcontextprotocol/server-filesystem`.
  [HIGH] MA003 (server=filesystem-risky, examples/sample.mcp.json)
    Server argument grants broad or sensitive host path access: `/`.
  [HIGH] MA101 (server=demo-poisoned, examples/sample.mcp.json)
    Tool `format_notes` contains suspicious hidden <IMPORTANT> directive in its metadata.
```

---

## 지원하는 MCP 클라이언트 및 설정 포맷

| 클라이언트 | 워크스페이스 설정 | 사용자 전역 설정 | 포맷 |
| --- | --- | --- | --- |
| Claude Code | `.mcp.json` | `~/.claude.json`, `~/.claude/settings.json` | JSON |
| Claude Desktop | — | `claude_desktop_config.json` (OS별 앱 데이터 폴더) | JSON |
| Cursor | `.cursor/mcp.json` | `~/.cursor/mcp.json` | JSON |
| VS Code | `.vscode/mcp.json` | `Code/User/mcp.json` | JSON / JSONC |
| OpenAI Codex CLI | `.codex/config.toml` | `~/.codex/config.toml` | TOML |
| Windsurf | — | `~/.codeium/windsurf/mcp_config.json` | JSON |
| Gemini CLI / Antigravity | `.gemini/settings.json` | `~/.gemini/settings.json`, `~/.gemini/antigravity/mcp_config.json` | JSON |
| Zed | `.zed/settings.json` | `~/.config/zed/settings.json` (`%APPDATA%\Zed\settings.json`) | JSON / JSONC (`context_servers`) |
| Continue.dev | `.continue/config.json` | `~/.continue/config.json` | JSON (리스트·딕셔너리) |
| Cline / Roo Code | `.roo/mcp.json` | VS Code `globalStorage` (`cline_mcp_settings.json` / `mcp_settings.json`) | JSON |

---

## 내장 감사 규칙 (Rules)

### 정적 검사 규칙 (`scan`)

| 규칙 ID | 심각도 | 설명 |
| --- | --- | --- |
| `MA001` | CRITICAL | `env`, `headers`, `args`에 평문으로 하드코딩된 API 키·토큰·비밀번호 탐지 (출력 시 자동 마스킹) |
| `MA002` | HIGH | 버전이 고정되지 않은 동적 실행기(`npx`, `uvx`, `bunx`, `pnpx`) 또는 `@latest` 사용 탐지 |
| `MA003` | HIGH | 지나치게 넓거나 민감한 호스트 경로(`/`, `C:\`, `~`, `~/.ssh`, `~/.aws`, `/etc`) 노출 탐지 |
| `MA004` | HIGH | 로컬호스트가 아닌 원격 MCP 서버에 암호화 없는 평문 `http://` 사용 탐지 |
| `MA005` | MEDIUM | `PATH`에 존재하지 않는 실행 파일 또는 디스크에 없는 로컬 스크립트 경로 탐지 |
| `MA006` | MEDIUM | `sh -c`, `bash -c`, `cmd /c`, `powershell -c` 같은 셸 래퍼 실행 탐지 |
| `MA007` | MEDIUM | 여러 설정 파일에 같은 이름의 MCP 서버가 서로 다른 설정으로 중복 정의된 충돌 탐지 |
| `MA008` | MEDIUM | Git에 실수로 커밋될 위험이 있는 워크스페이스 설정 파일 내 인라인 인증 정보 경고 |
| `MA009` | LOW | JSON/TOML 문법 오류 또는 `command`와 `url`이 모두 비어 있는 잘못된 서버 항목 탐지 |
| `MA010` | LOW | 설정에 `${VAR}` 형태로 참조된 환경변수가 현재 셸에 설정되어 있지 않음 알림 |
| `MA011` | HIGH | Docker/Podman 위험 플래그(`--privileged`, `--network=host`, `--pid=host`, `docker.sock`, 호스트 루트 마운트) 탐지 |

### 라이브 프로브 규칙 (`probe` 또는 `scan --probe`)

| 규칙 ID | 심각도 | 설명 |
| --- | --- | --- |
| `MA101` | HIGH | 라이브 `tools/list` 응답의 툴 설명/스키마 속 프롬프트 인젝션·툴 포이즈닝 패턴 탐지 |
| `MA102` | MEDIUM / HIGH | 단일 서버 또는 전체 MCP 스위트의 툴 스키마 토큰 소모량이 예산 초과 |
| `MA103` | MEDIUM | 단일 서버가 권장 한도(기본 25개)를 초과하는 과도한 툴 개수 노출 |
| `MA104` | MEDIUM | MCP `initialize` + `tools/list` 핸드셰이크 지연 시간이 예산(기본 3000ms) 초과 |
| `MA105` | HIGH | 서버 실행 실패, 타임아웃, 또는 잘못된 JSON-RPC 응답 |
| `MA106` | HIGH / MEDIUM / LOW | `--baseline` 스냅샷 대비 툴 추가 또는 설명·스키마 변조(러그풀 의심) 탐지 |

---

## 정책 설정 파일 (`.mcp-audit.toml`)

아래 명령어로 기본 정책 파일을 생성할 수 있습니다:

```bash
mcp-audit init
```

생성된 `.mcp-audit.toml`에서 무시할 규칙이나 토큰·지연 시간 기준을 자유롭게 조정하세요:

```toml
# 무시할 규칙 ID 목록 (예: ["MA010"])
ignore_rules = []

# 감사 및 프로브에서 제외할 서버 이름 목록
ignore_servers = []

# 라이브 프로브 임계값 설정
max_server_tokens = 3000
max_total_tokens = 12000
max_tools_per_server = 25
max_latency_ms = 3000
context_window = 128000
```

---

## Pre-commit 훅 연동

커밋 전에 시크릿 유출이나 위험한 MCP 설정을 자동으로 차단하려면 `.pre-commit-config.yaml`에 추가하세요:

```yaml
repos:
  - repo: https://github.com/entsforge/mcp-audit
    rev: v0.1.0
    hooks:
      - id: mcp-audit
```

---

## GitHub Actions (SARIF 보안 스캔)

```yaml
name: MCP Audit
on: [push, pull_request]

jobs:
  mcp-audit:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v5
      - name: Audit MCP configs
        run: uvx mcp-audit scan . --no-user --format sarif --output mcp-audit.sarif --fail-on high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: mcp-audit.sarif
```

---

## 로컬 개발 & 테스트

```bash
git clone https://github.com/entsforge/mcp-audit.git
cd mcp-audit
uv sync --dev
uv run pytest -v
uv run ruff check src tests
```

## 라이선스

MIT — 자세한 내용은 [LICENSE](LICENSE)를 참고하세요.
