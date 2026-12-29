<p align="right">
  <a href="README.md">English</a> | <strong>한국어</strong>
</p>

![mcp-audit](docs/assets/social-preview.png)

[![CI](https://github.com/entsforge/mcp-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/entsforge/mcp-audit/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/mcp-audit-kit.svg)](https://pypi.org/project/mcp-audit-kit/)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776ab.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

MCP 설정을 오프라인으로 검사하고, 신뢰하는 서버의 도구와 토큰 예산을 확인하세요. X-Ray로 도구의 권한 단서를 살펴보고 작업별 프로필로 서버 구성을 전환할 수 있습니다. 외부 런타임 의존성 없이 Python 3.11+ 표준 라이브러리만으로 동작합니다.

## 빠른 시작 (서버 실행 없음)

[`uv`](https://docs.astral.sh/uv/)로 설치 없이 바로 실행해 보세요(`uvx`가 CLI를 처음 내려받을 때 네트워크를 사용할 수 있으며, 아래 세 명령은 대상 MCP 서버를 실행하지 않습니다):

```bash
uvx mcp-audit-kit scan
uvx mcp-audit-kit check --dry-run npx -y @playwright/mcp
uvx mcp-audit-kit probe --dry-run
```

1. **`scan`** — 워크스페이스와 사용자 전역 MCP 설정을 정적으로 검사합니다(기준 심각도 이상 발견 시 종료 코드 `1`).
2. **`check --dry-run`** — 추가하려는 명령을 실행 없이 정적으로 검토합니다(이 예시는 버전 미고정 `MA002` 경고를 보여주기 위한 것으로 종료 코드 `1`을 반환하며, `npx`를 실행하거나 실제 도구·토큰을 수집하지 않습니다).
3. **`probe --dry-run`** — 라이브 프로브가 실행할 명령어·URL 목록만 미리 확인합니다.

## 왜 필요한가요?

**쉽게 말하면:** AI에 연결해 둔 플러그인(MCP 서버)들을 한 번에 점검해 주는 **건강검진 도구**입니다. 비밀번호가 새고 있진 않은지, 위험한 권한 단서가 있진 않은지, 몰래 숨겨진 지시를 끼워 넣진 않는지, 대화 용량(토큰)을 과도하게 잡아먹진 않는지 바로 확인합니다.

**Claude Code, Cursor, VS Code, Codex** 등에 MCP 서버를 여러 개 붙이면 아래 세 가지 문제가 쉽게 생깁니다:
- **키 유출 & 위험한 설정** — `.mcp.json`에 API 키를 그대로 적어두거나, 버전 미고정 `npx`/`uvx` 실행, 너무 넓은 폴더·Docker 권한을 열어두는 경우
- **숨겨진 토큰 낭비** — 지연 로딩을 쓰지 않는 클라이언트에서는 연결된 MCP 서버의 도구 설명 전체가 *매 대화마다* 프롬프트에 들어가 컨텍스트 창을 조용히 잡아먹는 문제
- **몰래 바뀌는 도구 설명(러그풀)** — 멀쩡하던 MCP 서버가 나중에 도구 설명을 바꿔 AI에게 숨겨진 지시를 끼워 넣는 공격

**기존 도구와 무엇이 다른가요?**
- **오프라인 정적 검사 · 런타임 의존성 0개:** 정적 명령은 **내 설정과 API 키를 외부로 단 1바이트도 보내지 않으며**(텔레메트리·클라우드 API 없음, `--exact` 옵트인 시에만 Anthropic `count_tokens` API 호출), Python 3.11+ 표준 라이브러리만으로 1초 안에 실행됩니다.
- **설치 전 사전 검진 (`check`):** 신뢰하는 `npx`/`uvx` 서버나 원격 URL을 설정에 넣기 전에 토큰 비용·도구 권한 단서(`ToolAnnotations` + 휴리스틱)·포이즈닝 여부를 X-Ray처럼 확인합니다.
- **진단 → 수정 → 프로필 전환 (10개 클라이언트):** 설정 감사(`scan`), JSON 하드코딩 키 치환(`fix`), 지원하는 JSON/JSONC 설정의 서버 토글(`disable`/`enable`, `profile use`), CI 차단(`action.yml`)을 한 도구에서 처리합니다. *(Codex CLI TOML 설정은 탐색·감사·프로필 상태 저장을 지원하며 자동 편집은 수동 대상입니다 — [지원 클라이언트](#지원-클라이언트) 참고.)*

## 설치

영구 설치 시 `mcp-audit`, `mcp-audit-kit` 커맨드를 모두 사용할 수 있습니다:

```bash
pip install mcp-audit-kit
```

## 정적 검사 및 설정 관리 명령

```bash
# 워크스페이스 + 내 PC에 설치된 AI 클라이언트들의 MCP 설정 전체 정적 스캔
mcp-audit scan

# 특정 설정 파일만 검사 (CI / pre-commit 용도; --no-config로 로컬 예외 정책 무시)
mcp-audit scan .mcp.json --no-user --no-config --fail-on high -q

# 하드코딩된 JSON env/header 시크릿을 ${ENV_VAR}로 안전 치환 (기본 마스킹 dry-run; --apply 시 .bak 및 .orig.bak 백업 생성)
mcp-audit fix .mcp.json --no-user
mcp-audit fix .mcp.json --no-user --apply

# 지원하는 JSON/JSONC 클라이언트 설정에서 무거운 MCP 서버 끄기/켜기
mcp-audit disable excel
mcp-audit enable excel

# 작업 모드별 MCP 프리셋 저장 및 전환
mcp-audit profile save coding
mcp-audit profile use minimal --dry-run

# GitHub Code Scanning용 SARIF 2.1.0 리포트 출력
mcp-audit scan .mcp.json --no-user --format sarif --output mcp-audit.sarif

# 탐색된 설정 확인 / 규칙 목록 / .mcp-audit.toml 정책 파일 생성
mcp-audit discover
mcp-audit rules
mcp-audit init
```

## 신뢰한 서버에서만 실행 (라이브 명령)

> [!WARNING]
> **`check`, `probe`, `scan --probe`, `scan --baseline`, `scan --save-baseline`, `profile shrink`는 설정된 stdio 프로세스를 실제로 실행하거나 HTTP 엔드포인트에 접속합니다.**
> - `profile shrink`는 `--apply`가 없어도 활성 서버를 라이브 프로브하며, `--save-as <name>`을 주면 `--apply`와 무관하게 프로필 저장소에 기록합니다.
> - `--exact` 옵션은 측정한 툴 스키마를 Anthropic `api.anthropic.com`(`/v1/messages/count_tokens`)으로 전송합니다(`ANTHROPIC_API_KEY` 필요).
> - 기본값으로 stdio 프로브는 호스트 환경변수를 격리하며(필요 시 `--inherit-env`), HTTP 프로브는 리다이렉트를 차단합니다. 출처가 불분명한 서버는 `probe --dry-run`이나 `check --dry-run`으로 먼저 확인하고, 신뢰하는 서버나 격리된 샌드박스에서만 실행하세요.

```bash
# 신뢰하는 서버 설치 전 X-Ray 검진
mcp-audit check uvx mcp-server-fetch

# 신뢰하는 MCP 서버에 연결해 토큰 소모순 정렬 + 베이스라인 스냅샷 저장
mcp-audit probe .mcp.json --no-user --sort tokens --save-baseline .mcp-baseline.json

# 선택적 `tiktoken` extra로 API 키 없이 오프라인 정확 BPE 측정 (`pip install 'mcp-audit-kit[tiktoken]'`)
mcp-audit probe .mcp.json --no-user --tokenizer o200k_base --sort tokens

# 활성 서버를 라이브 측정해 토큰 예산에 맞는 비활성화 계획·적용
mcp-audit profile shrink --budget 6000 --keep filesystem --save-as slim

# 저장해 둔 베이스라인과 비교해 툴 설명·스키마 몰래 변조(러그풀) 탐지
mcp-audit probe .mcp.json --no-user --baseline .mcp-baseline.json
```

### 백업 파일 및 잔존 시크릿 관리

`fix --apply`, `disable`, `enable`, `profile use`, `profile shrink --apply` 실행 시(`--no-backup` 미사용) 수정한 파일 바로 옆에 두 개의 백업이 생성·유지됩니다:
- `<설정파일>.bak` — 가장 최근 적용 직전 상태
- `<설정파일>.orig.bak` — 최초 적용 시 보존된 원본 상태

백업에는 원본 내용이 그대로 담기므로 **평문 시크릿이 남아 있을 수 있습니다**(특히 `fix --apply` 직후).
- 사용자 저장소의 `.gitignore`에 실제 백업 파일명(예: `.mcp.json.bak`, `.mcp.json.orig.bak`)을 추가하고, 이미 Git에 추적 중인 파일이 아닌지(`git ls-files`) 별도로 확인하세요. `mcp-audit`은 사용자 `.gitignore`를 자동 편집하지 않습니다.
- 이미 커밋되거나 외부에 노출된 키는 반드시 폐기·재발급하세요.
- 기본 `scan`은 검사한 JSON 설정 바로 옆에 `.bak`/`.orig.bak`가 존재하면 내용을 열지 않고 stderr로 존재 여부만 경고합니다. 신뢰한 로컬 JSON 백업을 직접 검사하거나 복원 후 재검사하려면 아래처럼 경로를 명시하세요:

```bash
uvx mcp-audit-kit scan .mcp.json.bak .mcp.json.orig.bak --no-user --no-config
```

### 종료 코드 계약

- `0` — 이상 없음, 이미 원하는 상태와 일치, 또는 변경/미리보기 정상 완료
- `1` — `--fail-on` 기준 이상 발견, `profile shrink` 예산 미충족, 또는 지정한 서버·프로필 미발견
- `2` — 인자·설정 오류, 파싱/I/O 오류, `--strict-token-budget` 미검증, 또는 지원하지 않는 TOML 편집 필요(**전체 쓰기 0건**)

### 실행 예시

![mcp-audit 데모](docs/assets/demo.gif)

<details>
<summary>텍스트 출력 보기</summary>

```text
$ mcp-audit probe examples/sample.mcp.json --no-user --server demo-clean --server demo-poisoned --sort tokens

╭─ mcp-audit v0.7.1 ──────────────────────── MCP Security & Token Budget Auditor ─╮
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

| 클라이언트 | 워크스페이스 | 사용자 전역 | 포맷 | 탐색·정적 검사 | 프로필 상태 저장 | 자동 편집 (`fix`/`disable`/`enable`/`profile use`) |
| --- | --- | --- | --- | :---: | :---: | :---: |
| Claude Code | `.mcp.json` | `~/.claude.json`, `~/.claude/settings.json` | JSON | 지원 | 지원 | 지원 |
| Claude Desktop | — | OS 앱 데이터 폴더 `Claude/claude_desktop_config.json` | JSON | 지원 | 지원 | 지원 |
| Cursor | `.cursor/mcp.json` | `~/.cursor/mcp.json` | JSON | 지원 | 지원 | 지원 |
| VS Code | `.vscode/mcp.json` | `Code/User/mcp.json` | JSON / JSONC | 지원 | 지원 | 지원 *(주석 손실 가능)* |
| OpenAI Codex CLI | `.codex/config.toml` | `~/.codex/config.toml` | TOML | 지원 | 지원 | 미지원 *(수동 편집, 종료 `2`)* |
| Windsurf | — | `~/.codeium/windsurf/mcp_config.json` | JSON | 지원 | 지원 | 지원 |
| Gemini CLI / Antigravity | `.gemini/settings.json` | `~/.gemini/settings.json`, `~/.gemini/antigravity/mcp_config.json` | JSON | 지원 | 지원 | 지원 |
| Zed | `.zed/settings.json` | `~/.config/zed/settings.json` / `%APPDATA%\Zed\settings.json` | JSONC (`context_servers`) | 지원 | 지원 | 지원 *(주석 손실 가능)* |
| Continue.dev | `.continue/config.json` | `~/.continue/config.json` | JSON (리스트·딕셔너리) | 지원 | 지원 | 지원 |
| Cline / Roo Code | `.roo/mcp.json` | VS Code `globalStorage` (`cline_mcp_settings.json` / `mcp_settings.json`) | JSON | 지원 | 지원 | 지원 |

> **참고:** JSONC 파일은 자동 편집 저장 시 주석이 제거될 수 있습니다(모든 편집 명령에서 stderr 경고 표시). `fix`, `disable`, `enable`, `profile use`에서 Codex TOML 파일 변경이 필요한 경우 종료 코드 `2`로 즉시 중단하며 **어떤 파일도 쓰지 않습니다.** TOML 파일은 직접 수정하거나 지원하는 JSON/JSONC 파일만 지정하세요(`fix`는 위치 인자 예: `mcp-audit fix .mcp.json --no-user`, `disable`/`enable`/`profile use`는 `--path` 예: `mcp-audit disable excel --path .mcp.json --no-user`).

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
    rev: v0.7.1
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
      - uses: entsforge/mcp-audit@v0.7.1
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

### 운영체제별 검증

[CI 배지](https://github.com/entsforge/mcp-audit/actions/workflows/ci.yml)는 Ubuntu·Windows 테스트와 GitHub Action의 기본 동작 검사 결과를 표시합니다. [macOS 검사](https://github.com/entsforge/mcp-audit/actions/workflows/macos-ci.yml)는 매일 정기 실행하거나 릴리스가 게시될 때 또는 수동 요청 시 별도로 실행합니다. macOS 검사가 대기 중이면 해당 커밋의 macOS 동작은 아직 확인되지 않은 상태입니다.

## 라이선스

[MIT](LICENSE)
