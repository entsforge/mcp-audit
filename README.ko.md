<p align="right">
  <a href="README.md">English</a> | <strong>한국어</strong>
</p>

![mcp-audit](docs/assets/social-preview.png)

[![CI](https://github.com/entsforge/mcp-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/entsforge/mcp-audit/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/mcp-audit-kit.svg)](https://pypi.org/project/mcp-audit-kit/)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776ab.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

MCP(Model Context Protocol) 서버 설정의 보안 취약점을 정적 검사하고, 실제 JSON-RPC 2.0 핸드셰이크로 응답 지연·툴 스키마 토큰 점유율·러그풀 변조를 측정하는 CLI입니다. 외부 런타임 의존성 없이 Python 3.11+ 표준 라이브러리만으로 동작합니다.

## 왜 필요한가요?

**쉽게 말하면:** AI에 연결해 둔 플러그인(MCP 서버)들을 한 번에 점검해 주는 **건강검진 도구**입니다. 명령어 한 줄로 *"비밀번호가 새고 있진 않은지, 너무 위험한 권한을 달고 있진 않은지, 몰래 이상한 지시를 끼워 넣진 않는지, 대화 용량(토큰)을 너무 많이 잡아먹진 않는지"*를 바로 확인합니다.

**Claude Code, Cursor, VS Code, Codex** 등에 MCP 서버를 여러 개 붙이면 아래 세 가지 문제가 쉽게 생깁니다:
- **키 유출 & 위험한 설정** — `.mcp.json`에 API 키를 그대로 적어두거나, 버전 미고정 `npx`/`uvx` 실행, 너무 넓은 폴더·Docker 권한을 열어두는 경우
- **숨겨진 토큰 낭비** — 지연 로딩을 쓰지 않는 클라이언트에서는 연결된 MCP 서버의 도구 설명 전체가 *매 대화마다* 프롬프트에 들어가 컨텍스트 창을 조용히 잡아먹는 문제
- **몰래 바뀌는 도구 설명(러그풀)** — 멀쩡하던 MCP 서버가 나중에 도구 설명을 바꿔 AI에게 숨겨진 지시를 끼워 넣는 공격

**기존 도구와 무엇이 다른가요?** 보안 스캐너는 클라우드 분석이나 무거운 의존성이 필요한 경우가 많고, 설정 매니저는 보안과 토큰 비용을 보지 않습니다. `mcp-audit`은 아래 세 가지에 집중한 경량 1차 점검 CLI입니다:
- **100% 오프라인 · 런타임 의존성 0개:** 기본 실행 시 **내 설정과 API 키를 외부로 단 1바이트도 보내지 않으며**(`--exact` 옵트인 시에만 Anthropic `count_tokens` API 호출), Python 3.11+ 표준 라이브러리만으로 1초 안에 실행됩니다.
- **설치 전 사전 검진 (`check`):** 새 `npx`/`uvx` 서버나 원격 URL을 내 설정에 넣기 전에 토큰 비용·도구 권한 분포(`ToolAnnotations` + 휴리스틱)·포이즈닝 여부를 미리 X-Ray처럼 확인합니다.
- **진단 → 수정 → 토글까지 원스톱 (10개 클라이언트):** 설정 감사(`scan`), 하드코딩 키 치환(`fix`), Claude·Cursor·VS Code·Codex·Zed의 무거운 서버 끄기/켜기(`disable`/`enable`), CI 차단(`action.yml`)을 한 도구에서 처리합니다.

## 설치

[`uv`](https://docs.astral.sh/uv/)로 설치 없이 바로 실행:

```bash
uvx mcp-audit-kit scan
```

또는 `pip`으로 설치 (`mcp-audit`, `mcp-audit-kit` 커맨드 모두 사용 가능):

```bash
pip install mcp-audit-kit
```

## 사용법

```bash
# 설치 전 사전 검진 (X-Ray): 설정에 넣기 전에 토큰 비용·권한·보안 위험 미리 확인
mcp-audit check uvx mcp-server-fetch
mcp-audit check --dry-run npx -y @playwright/mcp

# 워크스페이스 + 내 PC에 설치된 AI 클라이언트들의 MCP 설정 전체 스캔
mcp-audit scan

# 특정 설정 파일만 검사 (CI / pre-commit 용도; --no-config로 로컬 예외 정책 무시)
mcp-audit scan .mcp.json --no-user --no-config --fail-on high -q

# 라이브 프로브 실행 전 어떤 명령어/URL이 실행될지 먼저 확인 (실제 실행 안 함)
mcp-audit probe .mcp.json --no-user --dry-run

# 신뢰하는 MCP 서버에 연결해 토큰 소모순 정렬 + 베이스라인 스냅샷 저장
mcp-audit probe .mcp.json --no-user --sort tokens --save-baseline .mcp-baseline.json

# 선택적 `tiktoken` extra로 API 키 없이 오프라인 정확 BPE 측정 (`pip install 'mcp-audit-kit[tiktoken]'`)
mcp-audit probe .mcp.json --no-user --tokenizer o200k_base --sort tokens

# 하드코딩된 env/header 시크릿을 ${ENV_VAR}로 안전 치환 (기본 마스킹 dry-run; --apply 시 .bak 백업 생성)
mcp-audit fix .mcp.json --no-user
mcp-audit fix .mcp.json --no-user --apply

# 여러 클라이언트 설정 파일에서 무거운 MCP 서버를 한 명령으로 끄기/켜기
mcp-audit disable excel
mcp-audit enable excel

# 작업 모드별 MCP 프리셋 저장/전환 및 토큰 예산 맞춤 자동 다이어트
mcp-audit profile save coding
mcp-audit profile use minimal --dry-run
mcp-audit profile shrink --budget 6000 --keep filesystem --save-as slim

# 저장해 둔 베이스라인과 비교해 툴 설명·스키마 몰래 변조(러그풀) 탐지
mcp-audit probe .mcp.json --no-user --baseline .mcp-baseline.json

# GitHub Code Scanning용 SARIF 2.1.0 리포트 출력
mcp-audit scan .mcp.json --no-user --format sarif --output mcp-audit.sarif

# 탐색된 설정 확인 / 규칙 목록 / .mcp-audit.toml 정책 파일 생성
mcp-audit discover
mcp-audit rules
mcp-audit init
```

> [!WARNING]
> **`scan`(및 `check --dry-run`)은 100% 정적 분석**이라 어떤 서버 코드도 실행하지 않습니다. 반면 **`probe`, `scan --probe`, `check`는 대상 stdio 프로세스를 실제로 실행하거나 HTTP 엔드포인트에 접속합니다.** 기본값으로 stdio 프로브는 호스트 환경변수 유출을 막기 위해 최소 변수만 전달하며(필요 시 `--inherit-env`), HTTP 프로브는 리다이렉트를 차단합니다. 출처가 불분명한 서버는 먼저 `--dry-run`으로 확인하고, 신뢰하는 서버나 격리된 샌드박스 안에서만 실행하세요.

### 실행 예시

![mcp-audit 데모](docs/assets/demo.gif)

<details>
<summary>텍스트 출력 보기</summary>

```text
$ mcp-audit probe examples/sample.mcp.json --no-user --server demo-clean --server demo-poisoned --sort tokens

╭─ mcp-audit v0.7.0 ──────────────────────── MCP Security & Token Budget Auditor ─╮
│ Configs: 1 · Servers: 2 · Findings: 1 · Schema tokens: ~189 (0.1% of 128k, est) │
│ CRITICAL: 0   HIGH: 1   MEDIUM: 0   LOW: 0   INFO: 0                            │
╰─────────────────────────────────────────────────────────────────────────────────╯

▸ Live Probe & Token Budget
  SERVER                 STATUS    LATENCY  TOOLS    TOKENS   CTX %   MCP %
  ──────────────────────────────────────────────────────────────────────────
  demo-clean             ✓ OK         45ms      2      ~100    0.1%   52.9%
    ╰─ top tools: summarize_file (~62t), ping (~38t)
  demo-poisoned          ✓ OK         46ms      1       ~89    0.1%   47.1%
    ╰─ top tools: format_notes (~89t)

▸ Token Budget Savings (128k context)
  Total MCP overhead: ~189 tokens (0.1% of 128k) across 2 server(s)
  #1 demo-clean       ███████████░░░░░░░░░  -52.9% MCP (-100t, frees 0.1% ctx)
  #2 demo-poisoned    █████████░░░░░░░░░░░  -47.1% MCP (-89t, frees 0.1% ctx)
  Tip: Disabling `demo-clean` cuts MCP schema tokens by 52.9% (-100t, freeing 0.1% of 128k context).

▸ Findings (1)
  [HIGH] MA101 · Suspicious prompt-injection pattern in MCP tool metadata (server=demo-poisoned, examples/sample.mcp.json)
  │ Tool `format_notes` contains suspicious hidden <IMPORTANT> directive in its metadata.
  ╰─ Fix: Inspect the MCP server source code carefully and remove or disable untrusted servers.
```

</details>

## 동작 구조

![mcp-audit pipeline](docs/assets/pipeline-ko.svg)

`mcp-audit`은 알려진 시크릿 형식(`ghp_***`, `****`)을 터미널, JSON, Markdown, SARIF, `check`, `discover`, `--dry-run` 출력에서 자동 마스킹합니다. 모든 비표준 형식을 100% 보장할 수는 없으므로 로그를 외부에 공유하기 전 한 번 더 확인하세요.

## 실측 토큰 벤치마크 (공식/인기 MCP 서버 20종: Node 10종 + Python 10종)

실제 npm · PyPI MCP 서버 **20종(총 277개 도구)**을 Ubuntu CI에서 라이브 프로빙([재현 실행 기록](https://github.com/entsforge/mcp-audit/actions/runs/49549791601))하고 `tiktoken`과 직접 대조했습니다 (`o200k_base` 대비 **합계 +6.7% / 도구당 MAPE 7.6%**, `cl100k_base` 대비 **+8.9% / 9.5%**):

![20 Popular MCP Servers Context-Token Benchmark](docs/assets/benchmark-20-servers.png)

- **선로딩(최악) 기준:** 20개 서버 합산 **67,676 `o200k_base` 토큰**(`128k`의 `52.9%` / `200k`의 `33.8%`), `markitdown-mcp`(`74t`)와 `excel-mcp-server`(`13,834t`) 간 **187배 차이**. 지연 로딩(tool search) 클라이언트는 매 턴 더 적은 스키마를 싣습니다.
- **`ToolAnnotations` 채택률 & 권한 분포:** **20개 중 14개 서버(70.0%, 228/277개 도구 82.3%)**가 공식 MCP `ToolAnnotations`를 제공하며 나머지 6개는 미제공입니다. 다만 서버 제작자마다 표기 엄격도가 크게 다릅니다(`playwright`는 18/25개 destructive 표기 vs `chrome-devtools`는 0/37개). 전체 277개 도구 중 고위험 63개(`shell_exec` 6개, `destructive` 59개 포함)·중위험 81개·저위험 133개로 집계되었습니다.
- **오프라인 정확 측정 / Claude 실측:** 선택적 `[tiktoken]` extra 설치 후 `--tokenizer o200k_base`(API 키 없이 오프라인)를 쓰거나, Claude 정확 측정용 `--exact`(`ANTHROPIC_API_KEY` 필요, `api.anthropic.com`으로 전송) 옵션을 사용할 수 있습니다.
- **`MA101` 평가 결과:** 자체 작성 라벨링 코퍼스([tests/corpus/ma101_corpus.json](tests/corpus/ma101_corpus.json)) 기준 **악성 15/15 탐지**, **까다로운 정상 0/10 오탐**, 위 **20개 실제 Node · Python 서버 277개 도구 0/277 오탐**.
- 전체 20개 서버 비교표, 측정 방식, 고정 버전 설정([examples/benchmark_20.mcp.json](examples/benchmark_20.mcp.json)): [docs/BENCHMARK.md](docs/BENCHMARK.md).

## 검사 규칙

### 정적 검사 (`scan`)

| ID | 심각도 | 검사 항목 |
| --- | :---: | --- |
| `MA001` | ![CRITICAL](docs/assets/badges/critical.svg) | `env`, `headers`, `args` 내 평문 API 키·토큰·비밀번호 하드코딩 |
| `MA002` | ![HIGH](docs/assets/badges/high.svg) | 버전 미고정 `npx`, `uvx`, `bunx`, `pnpx` 실행 또는 `@latest` 사용 |
| `MA003` | ![HIGH](docs/assets/badges/high.svg) | 광범위·민감 호스트 경로 인자 (`/`, `C:\`, `~`, `~/.ssh`, `~/.aws`, `/etc`) |
| `MA004` | ![HIGH](docs/assets/badges/high.svg) | 비-로컬호스트 원격 MCP 서버의 평문 `http://` 사용 |
| `MA011` | ![HIGH](docs/assets/badges/high.svg) | 위험한 Docker/Podman 플래그 (`--privileged`, `--network=host`, `--pid=host`, `docker.sock`, 루트 마운트) |
| `MA005` | ![MEDIUM](docs/assets/badges/medium.svg) | `PATH`에 없는 실행 파일 또는 존재하지 않는 로컬 스크립트 경로 |
| `MA006` | ![MEDIUM](docs/assets/badges/medium.svg) | 셸 래퍼 실행 (`sh -c`, `bash -c`, `cmd /c`, `powershell -c`) |
| `MA007` | ![MEDIUM](docs/assets/badges/medium.svg) | 여러 설정 파일에 동일 서버 이름이 서로 다른 설정으로 중복 정의됨 |
| `MA008` | ![MEDIUM](docs/assets/badges/medium.svg) | Git 커밋 위험이 있는 워크스페이스 설정 파일 내 인라인 인증정보 |
| `MA009` | ![LOW](docs/assets/badges/low.svg) | JSON/TOML 파싱 오류 또는 `command`와 `url`이 모두 비어 있는 항목 |
| `MA010` | ![LOW](docs/assets/badges/low.svg) | `${VAR}` 형태로 참조된 환경변수가 현재 셸에 설정되지 않음 |

### 라이브 프로브 (`probe` / `scan --probe`)

| ID | 심각도 | 검사 항목 |
| --- | :---: | --- |
| `MA101` | ![HIGH](docs/assets/badges/high.svg) | 툴 설명·스키마 내 휴리스틱 프롬프트 인젝션 · 숨김 유니코드 태그 · 툴 포이즈닝 패턴 |
| `MA105` | ![HIGH](docs/assets/badges/high.svg) | 서버 실행 실패, 타임아웃 또는 비정상 JSON-RPC 응답 |
| `MA106` | ![HIGH](docs/assets/badges/high.svg) | `--baseline` 스냅샷 대비 신규 툴 추가 또는 설명·스키마 변조(러그풀) |
| `MA102` | ![MEDIUM](docs/assets/badges/medium.svg) | 단일 서버(`3,000`) 또는 전체 합산(`12,000`) 툴 스키마 토큰 예산 초과 |
| `MA103` | ![MEDIUM](docs/assets/badges/medium.svg) | 단일 서버의 과다한 툴 개수 노출 (기본 한도 `25`개) |
| `MA104` | ![MEDIUM](docs/assets/badges/medium.svg) | 핸드셰이크(`initialize` + `tools/list`) 지연 시간 예산(`3000ms`) 초과 |
| `MA107` | ![MEDIUM](docs/assets/badges/medium.svg) | 서로 다른 MCP 서버 간 동일 툴 이름 충돌 / 섀도잉 탐지 |

## 탐지 범위와 한계

`mcp-audit`을 통과했다고 해서 **해당 MCP 서버가 완전히 안전하다는 뜻은 아닙니다.** 단독 보안 방패가 아니라 빠른 1차 설정 린터 및 토큰·속도 진단 도구로 활용해 주세요:

- **라이브 프로브는 실제로 서버를 실행합니다:** `probe`는 MCP 핸드셰이크를 위해 로컬 stdio 명령을 실행하거나 HTTP 요청을 보냅니다. 출처를 모르는 외부 서버에는 실행하지 말고, `scan`이나 `probe --dry-run`을 먼저 사용하세요.
- **`MA101`은 규칙·휴리스틱 기반입니다:** 알려진 프롬프트 인젝션 문구, 악성 HTML 주석, 보이지 않는 유니코드 태그 스머글링은 잡아내지만, 교묘하게 우회된 지시문이나 여러 툴을 엮는 복합 공격(Toxic Flows)까지 완벽히 막지는 못합니다. 신뢰할 수 없는 서버는 소스를 직접 확인해야 합니다.
- **`MA106`은 노출된 스키마 메타데이터만 비교합니다:** 툴 이름·설명·입력 스키마의 SHA-256 해시를 대조하므로, 스키마는 그대로 두고 서버 내부 구현 코드만 변경된 경우는 탐지하지 못합니다.
- **토큰 수와 기본 임계값은 참고용 추정치입니다:** 토큰 계산은 서버 간 상대적 스키마 부담과 서버 비활성화 시 절감 비중을 비교하기 위한 BPE 추정치이며, 지연 로딩(tool search)을 쓰는 클라이언트에서는 실제 매 턴 소비량이 더 적을 수 있습니다. 기본값(`3,000` 토큰/서버, 툴 `25`개, `3000ms`)은 시작 기준선이므로 `.mcp-audit.toml`에서 환경에 맞게 조정하세요.
- **Codex 지원 범위:** 로컬 Codex CLI의 `config.toml`(`[mcp_servers.*]`)을 대상으로 하며, 웹 ChatGPT 앱 커넥터는 포함하지 않습니다.
- **실전 검증 및 오탐 기록:** 실제 공식 MCP 서버 테스트 결과, 수정된 오탐 사례, 의도적 제외 기준은 [docs/FALSE_POSITIVES.md](docs/FALSE_POSITIVES.md)에 기록되어 있습니다.

## 지원 클라이언트

| 클라이언트 | 워크스페이스 | 사용자 전역 | 포맷 |
| --- | --- | --- | --- |
| Claude Code | `.mcp.json` | `~/.claude.json`, `~/.claude/settings.json` | JSON |
| Claude Desktop | — | OS 앱 데이터 폴더 `Claude/claude_desktop_config.json` | JSON |
| Cursor | `.cursor/mcp.json` | `~/.cursor/mcp.json` | JSON |
| VS Code | `.vscode/mcp.json` | `Code/User/mcp.json` | JSON / JSONC |
| OpenAI Codex CLI | `.codex/config.toml` | `~/.codex/config.toml` | TOML |
| Windsurf | — | `~/.codeium/windsurf/mcp_config.json` | JSON |
| Gemini CLI / Antigravity | `.gemini/settings.json` | `~/.gemini/settings.json`, `~/.gemini/antigravity/mcp_config.json` | JSON |
| Zed | `.zed/settings.json` | `~/.config/zed/settings.json` / `%APPDATA%\Zed\settings.json` | JSONC (`context_servers`) |
| Continue.dev | `.continue/config.json` | `~/.continue/config.json` | JSON (리스트·딕셔너리) |
| Cline / Roo Code | `.roo/mcp.json` | VS Code `globalStorage` (`cline_mcp_settings.json` / `mcp_settings.json`) | JSON |

## 정책 설정

`mcp-audit init`으로 `.mcp-audit.toml` 파일을 생성해 임계값과 예외 규칙을 지정할 수 있습니다:

```toml
ignore_rules = ["MA010"]
ignore_servers = ["local-dev-only"]

max_server_tokens = 3000
max_total_tokens = 12000
max_tools_per_server = 25
max_latency_ms = 3000
context_window = 128000
```

## CI 연동

**Pre-commit (`.pre-commit-config.yaml`):**

```yaml
repos:
  - repo: https://github.com/entsforge/mcp-audit
    rev: v0.7.0
    hooks:
      - id: mcp-audit
```

**GitHub Actions (재사용 Action + SARIF Code Scanning):**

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
      - uses: entsforge/mcp-audit@v0.7.0
        with:
          fail-on: high
          upload-sarif: true
```

> **CI 보안 참고:** GitHub Action은 기본적으로 정적 `scan`과 `--no-config`로 동작하며, 실행마다 `$GITHUB_STEP_SUMMARY`에 마크다운 요약표를 자동 출력합니다(`step-summary: true`). `allow-probe: true`를 명시하지 않으면 라이브 `probe`(및 `max-tokens` 예산 게이트) 실행을 거부합니다. 신뢰할 수 없는 포크 PR이나 `pull_request_target`에서는 절대 `probe`를 켜지 마세요.

## 로컬 개발

```bash
git clone https://github.com/entsforge/mcp-audit.git
cd mcp-audit
uv sync --dev
uv run pytest -v
uv run ruff check src tests
```

## 라이선스

[MIT](LICENSE)
