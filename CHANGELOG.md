# Changelog

[English](#071---2026-12-29) | [한국어](#한국어-변경-이력)

All notable changes to `mcp-audit` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.7.1] - 2026-12-29

### Behavior Changes & Fixes
- **Atomic TOML & Malformed-Entry Rejection (`fixer.py`, `profiles.py`, `cli.py`)**:
  - **Breaking behavior change for mixed JSON + TOML edits:** `fix`, `disable`, `enable`, and `profile use` now evaluate all selected files before writing and abort with **exit code `2` and 0 files changed** whenever any required edit targets an unsupported TOML file or corrupted non-object server entry (`null` / malformed list slot). Unrelated or already-matching TOML files no longer block supported JSON edits.
  - Resolved legacy v1 profile references to exact `(file, container, raw_key)` targets before expanding `--strict` (missing targets exit `1`, ambiguous matches exit `2`), prioritized exact `raw_key` matches over display aliases/trimmed names across bulk toggles, and avoided rewriting files or creating backups when effective states already match.
- **Complete Backup Visibility & Residual-Secret Protection (`fixer.py`, `cli.py`, `profiles.py`)**:
  - All five write commands (`fix --apply`, `disable`, `enable`, `profile use`, `profile shrink --apply`) now warn on stderr before creating backups, print full redacted paths and `created`/`updated`/`preserved` states for **both** `.bak` and `.orig.bak`, and emit JSONC comment-loss warnings consistently when writing JSONC files.
  - Default `scan` warns on stderr if exact adjacent `.bak`/`.orig.bak` regular files exist next to scanned JSON configs (without opening them or altering JSON/SARIF/exit codes).
  - Blocked `--output`, `--summary-output`, `--save-baseline`, and profile `--file` from overwriting selected configs or their sibling `.bak`/`.orig.bak` backups (exit `2`, including hardlinks/aliases).
- **Per-Field HTTP Header Auditing & Expanded Secret Redaction (`discovery.py`, `rules.py`, `fixer.py`, `cli.py`)**:
  - Inspected `headers`, `httpHeaders`, and Codex `http_headers` independently across `MA001`/`MA008`/`MA010` and TOML edit detection so an earlier hardcoded secret cannot be masked by a later `${VAR}` field, and added in-place `fix` support for JSON `httpHeaders` and Zed nested `command.env`.
  - Redacted secrets and escaped control characters across all profile, `fix`, toggle, `shrink`, and `probe --dry-run` outputs (with JSON key-collision handling and `ascii:backslashreplace`-safe JSON serialization).
- **Clear `profile shrink` Reporting & Documentation Alignment (`cli.py`, `README.md`, `README.ko.md`)**:
  - Separated live probing, config apply (`--apply`), and profile save (`--save-as`) reporting across all flag combinations (fixing the within-budget early-return omission, empty `--save-as=` rejection before probing, 0-target handling, and adding `saved_profile_path` to JSON output).
  - Refreshed English & Korean READMEs with a 3-line zero-execution `uvx mcp-audit-kit` Quick Start, explicit trusted-server live-command warnings, 3-column client capability matrix (correcting Codex auto-edit status), backup management guide, and exit-code contract.
- **CI & Release Verification (`action.yml`, `ci.yml`, `publish.yml`, `pyproject.toml`)**:
  - Wrote `exit-code=2` and empty `report-file` on all Action gate rejections, added Python `3.14` to Ubuntu CI and PyPI classifiers, added PyYAML syntax checks for `action.yml` and all workflow files, and added a post-publish `verify-published` job in `publish.yml` to verify the live PyPI wheel and default Action path.

## [0.7.0] - 2026-12-28

### Security & Reliability Hardening
- **Defense-in-Depth CI & Action Gates (`action.yml`, `cli.py`)**:
  - Disabled `argparse` option abbreviation (`allow_abbrev=False`), added CLI-enforced `--no-live-probe` and `-- "$INPUT_PATH"` argument termination, and blocked output/format flag injection via `extra-args`.
  - Added `--summary-output` so `action.yml` runs the audit once and renders both the primary report and `$GITHUB_STEP_SUMMARY` from the exact same `AuditReport`, without deleting pre-existing user files or overwriting input configs.
  - Added `--strict-token-budget` (enabled automatically when `max-tokens` is set in `action.yml`): rejects static `scan` (exit 2), fails on budget overrun even for a single server or `--fail-on none` (exit 1), and exits 2 if parse/probe failures prevent verifying the total budget.
- **Expanded Secret Redaction (`redaction.py`, `formatters.py`, `fixer.py`)**:
  - Scrubbed caller-supplied opaque secrets (`--env`/`--header`/URL passwords) from `check` errors, tool names, protocol versions, safe config snippets (before JSON serialization), and `serverInfo` fields; tightened pin-version validation and matched provider token prefixes after `_` (e.g. `cfg_ghp_...`) including unified diff headers.
- **Transactional Profile Store v2 & Atomic Multi-File Rollback (`profiles.py`, `fixer.py`)**:
  - Upgraded profiles to schema v2 (`entries` anchored by file path, container, and raw server key) with list-entry re-matching by unique name, strict JSON schema/type validation, refusal to overwrite MCP config files with `--file`, and explicit conflict rejection for ambiguous legacy v1 profiles.
  - Upgraded `apply_patches()` via `commit_files()` to stage configs, `.orig.bak` (preserved once), `.bak`, and profile updates in one recoverable batch with reverse-order rollback on failure.
  - Fixed `profile shrink` to map measured probes back to exact `(file, container, raw_key)` entries, protect `--keep` targets accurately, and report `budget_met=False` on failed probes or uneditable TOML configs.

### Improved
- **Capability Classifier & Terminal Rendering (`capabilities.py`, `formatters.py`, `cli.py`)**:
  - Eliminated false positives on shell-history read tools (`read_shell_history`, `"Inspect shell command history."`) and preserved inferred write/destructive/network evidence with `annotation_conflicts` when server annotations disagree.
  - Added East Asian wide-character, combining-mark, and ZWJ emoji cluster width calculation for terminal panels/tables and universal `_safe_print()` JSON-compatible ASCII escaping across stdout/stderr/argparse.

## [0.6.0] - 2026-12-19

### Added
- **Task Presets & Token-Budget Auto-Shrink (`mcp-audit profile`)**:
  - `mcp-audit profile save <name>`, `list`, `use <name>` (`--dry-run`, `--strict`, `.bak` backups, Zed `"enabled"` support), and `delete <name>` to switch MCP server bundles across discovered client configs in one command.
  - `mcp-audit profile shrink --budget <tokens>` (`--keep`, `--apply`, `--save-as`, optional `--tokenizer`): live-probes active servers and recommends or applies the minimal set of heaviest disables to fit inside your context-token budget (secret-redacted dry-run by default).
- **GitHub Action Step Summary & Token Budget Gate (`action.yml`)**:
  - Added `step-summary: true` (on by default) to render a Markdown audit summary table directly into `$GITHUB_STEP_SUMMARY` without double-spawning servers during `probe`.
  - Added `max-tokens` input (`--max-total-tokens`) while keeping the `allow-probe` security gate and 40-char commit SHA pinning intact.
- **20-Server `ToolAnnotations` Adoption & Capability Breakdown (`docs/BENCHMARK.md`)**: Measured all 20 real npm/PyPI MCP servers (277 tools) on Ubuntu CI — 14/20 servers (70.0%, 228/277 tools 82.3%) publish `ToolAnnotations`, 6/20 publish none, with 63 high-risk (6 `shell_exec`, 59 `destructive`), 81 medium-risk, and 133 low-risk tools.

### Improved
- **Unified multi-server state planner (`fixer.py`)**: Extracted `plan_server_states()` so multi-server enable/disable transitions produce a single atomic patch & backup per config file (`plan_server_toggle()` now delegates to it).

## [0.5.0] - 2026-12-16

### Added
- **Pre-Install MCP Server X-Ray (`mcp-audit check`)**: Inspect any `npx`/`uvx` command or remote HTTP MCP URL *before* adding it to your client config—reports verdict (`PASS` / `CAUTION` / `HIGH RISK`), token footprint, tool capability breakdown, security findings, and a secret-redacted `mcpServers` JSON snippet (with version-pinning hints when the server reports a version).
- **Tool Capability Classifier (`capabilities.py`)**: Classifies exposed tools into `shell_exec`, `destructive`, `file_write`, `network`, `read_only`, and `other` using official MCP `ToolAnnotations` (`readOnlyHint`, `destructiveHint`, `openWorldHint`) first, transparent word-boundary heuristics second, and an annotation-spoofing guard for shell execution tools.

### Improved
- **Modern Zero-Dependency Terminal UI**: Upgraded `scan`, `probe`, `check`, `discover`, and `rules` terminal output with rounded Unicode summary cards (`╭─ ... ─╯`), 2-tone block progress bars (`█░`), tree-style findings, and colored severity badges—while automatically detecting terminal encoding (`supports_unicode()`) and falling back cleanly to pure ASCII on legacy shells.
- **Refreshed Demo & Positioning**: Updated `docs/assets/demo.gif` (3 scenes: X-Ray `check`, token profiler `probe`, safe `fix`/`disable`), README differentiators, and streamlined CI macOS matrix to eliminate runner queue timeouts.

## [0.4.0] - 2026-12-15

### Added
- **20-Server Node + Python Context-Token Benchmark (`docs/BENCHMARK.md`, `examples/benchmark_20.mcp.json`)**: Live-probed 10 popular `npx` servers (`desktop-commander`, `chrome-devtools`, `playwright`, `github`, `filesystem`, `repomix`, `everything`, `memory`, `context7`, `sequential-thinking`) alongside 10 `uvx` servers (277 tools total; 67,676 exact `o200k_base` tokens; 0/277 `MA101` FPs) with a refreshed chart (`docs/assets/benchmark-20-servers.png`) and updated `docs/assets/demo.gif`.
- **Safe Remediation Commands (`mcp-audit fix`, `disable`, `enable`)**:
  - `mcp-audit fix` previews redacted unified diffs migrating hardcoded `env`/`headers` secrets to `${ENV_VAR}` placeholders (`--dry-run` by default; `--apply` writes files with `.bak` backups).
  - `mcp-audit disable <server>` / `enable <server>` toggles heavy MCP servers across discovered Claude, Cursor, VS Code, Windsurf, and Zed (`enabled`) JSON configs.
- **Optional Offline BPE Tokenizer (`pip install 'mcp-audit-kit[tiktoken]'`)**: Added `--tokenizer o200k_base|cl100k_base` for exact offline token counting without an API key while keeping default runtime dependencies at zero.

### Improved & Fixed
- **CJK token calibration**: Tuned CJK/Hangul estimator weight (`1.3` -> `0.95`) to reduce Korean/Japanese overestimation vs `o200k_base` from ~+50% to ~±15%.
- **Additional redaction & detection coverage**: Scrub and detect inline shell env assignments (`bash -c "export MY_PASSWORD=..."`), single-quoted dict strings (`{'password': '...'}`), and escaped-quote JSON values, while preserving `"Bearer ${VAR}"` env references cleanly.

## [0.3.2] - 2026-12-15

### Security & CI Hardening
- **Reusable GitHub Action (`action.yml` — `MCP Audit Kit`)**: Drop-in CI step (`uses: entsforge/mcp-audit@v0.3.2`) with 40-char commit SHA pinning for all upstream actions (including `.github/workflows/publish.yml`), `--no-config` enabled by default, shell-injection-safe `env:` input handling, one-line `upload-sarif: true`, and an `allow-probe: true` gate that blocks both `command: probe` and probing flags (`--probe`, `--save-baseline`, `--baseline`) inside `extra-args`.
- **Expanded `MA101` & `MA002` detection + self-authored evaluation corpus**: Added cross-tool shadowing, markdown image exfiltration, base64/hex exfiltration, fabricated user consent, reverse-order `~/.ssh` reads, `disregard`/`forget`/`new system prompt:` overrides, `Cf`/`Mn` obfuscation stripping with NFC Hangul preservation, Cyrillic/Greek homoglyph folding, and high-precision Korean directives (`tests/corpus/ma101_corpus.json`: **15/15** recall, **0/10** benign corpus FPs, **0/114** real MCP server tool FPs). Added `uv tool run` and `npm exec` to `MA002`.
- **Cross-OS CI + Action smoke test**: `.github/workflows/ci.yml` runs across `ubuntu-latest`, `macos-latest`, and `windows-latest` on Python 3.11–3.13 plus an `action-smoke` job verifying `uses: ./` and the `--probe` gate.

### Token Profiler & Calibration
- **Calibrated zero-dependency token estimator**: Re-calibrated `estimate_text_tokens()` against `tiktoken` across 114 English-dominant MCP tool schemas (**+2.0% aggregate / 5.2% per-tool MAPE vs `o200k_base`**; **+4.7% / 7.4% vs `cl100k_base`**), with CJK estimation caveats documented in `docs/BENCHMARK.md`.
- **Opt-in `--exact` Claude token counting**: Calls Anthropic's `/v1/messages/count_tokens` API via stdlib `urllib` (validates `ANTHROPIC_API_KEY` before spawning any MCP server, removes `~` from exact totals, and labels per-tool numbers as `(est)`).
- **Token Budget Savings profiler & 10-server eager-loading benchmark (`docs/BENCHMARK.md`)**: Shows per-server `MCP %` share, ASCII proportion bar, and exact savings when disabling top servers across Terminal, Markdown, and JSON (`token_profile`).
- **Real-world fixes**: Fixed `uvx`/`npx` value-flag parsing (`--prerelease allow`), rolling 40-line `stderr` capture with thread join for crashed stdio servers, and consistent 1-decimal rounding.

## [0.2.0] - 2026-12-15

### Added
- **Expanded client auto-discovery (10 clients)**: Added Zed (`context_servers`), Continue.dev (list & dict), Cline, Roo Code, Windsurf, Gemini CLI, Antigravity, and Codex CLI (`config.toml`) alongside Claude Code/Desktop, Cursor, and VS Code (with string-aware JSONC stripping).
- **Security rules & live probing**: Added `MA011` (risky Docker/Podman flags & unpinned `:latest` images), `MA106` (SHA-256 rug-pull schema drift detection with readable diffs), `MA107` (cross-server tool name collision), parallel probing (`-j`/`--jobs`), `probe --dry-run`, `--no-config`, policy suppression visibility, and `-q`/`--quiet` (contributed in PR #9).
- **Defense-in-depth hardening**: Minimal isolated stdio environment by default (`--inherit-env` opt-in), 4 MiB response caps, HTTP 3xx redirect blocking, HTTP `tools/list` `nextCursor` pagination, cross-platform process-tree termination, real line numbers in SARIF 2.1.0, and centralized best-effort secret redaction across all outputs.

## [0.1.0] - 2026-12-14

### Added
- Initial release of `mcp-audit` (`mcp-audit-kit` on PyPI): zero-dependency Python 3.11+ CLI for static MCP config auditing (`MA001`–`MA010`), live JSON-RPC 2.0 probing (`MA101`–`MA105`), Terminal/JSON/Markdown/SARIF outputs, and `.mcp-audit.toml` policy files.

---

## 한국어 변경 이력

### [0.7.1] - 2026-12-29

#### 주요 동작 변경 및 수정
- **TOML · 손상 엔트리 일괄 사전 중단 (`fixer.py`, `profiles.py`, `cli.py`)**:
  - **혼합 JSON + TOML 편집 동작 변경:** `fix`, `disable`, `enable`, `profile use`가 쓰기 전 전체 선택 파일을 먼저 판정하며, 지원하지 않는 TOML 변경이나 손상된 비-객체 서버 엔트리(`null` / 깨진 리스트 슬롯)가 한 건이라도 필요하면 **종료 코드 `2`와 전체 쓰기 0건**으로 중단합니다. 이미 일치하거나 요청과 무관한 TOML은 JSON 편집을 막지 않습니다.
  - 구버전 v1 프로필 참조를 `--strict` 확장 전에 `(파일, 컨테이너, 원본 키)` 단위로 해석(누락 종료 `1`, 모호 종료 `2`)하고, 일괄 토글에서 정확한 `raw_key`를 표시 별칭·공백 정규화보다 우선 적용하며, 유효 상태가 이미 같으면 불필요한 재작성·백업을 생략합니다.
- **백업 전체 가시성 및 잔존 시크릿 보호 (`fixer.py`, `cli.py`, `profiles.py`)**:
  - 5개 쓰기 명령(`fix --apply`, `disable`, `enable`, `profile use`, `profile shrink --apply`) 모두 쓰기 전 stderr 위험 경고와 성공 후 `.bak`·`.orig.bak` **두 전체 경로 및 `created`/`updated`/`preserved` 상태**를 표시하며, JSONC 주석 손실 경고를 전 편집 경로로 통일했습니다.
  - 기본 `scan`은 검사한 JSON 설정 바로 옆에 `.bak`/`.orig.bak` 일반 파일이 존재하면 내용을 열지 않고 stderr로 존재 여부를 경고합니다(JSON/SARIF/종료 코드 불변).
  - `--output`, `--summary-output`, `--save-baseline` 및 프로필 `--file`이 선택한 설정 파일과 인접 `.bak`/`.orig.bak`을 덮어쓰지 못하도록 차단했습니다(종료 `2`, 하드링크 별칭 포함).
- **원본 HTTP 헤더별 독립 감사 및 출력 마스킹 완성 (`discovery.py`, `rules.py`, `fixer.py`, `cli.py`)**:
  - `headers`, `httpHeaders`, Codex `http_headers` 각 원본 필드를 `MA001`/`MA008`/`MA010`과 TOML 변경 판정에서 독립 검사해 중복 헤더로 시크릿이 가려지는 문제를 차단하고, JSON `httpHeaders`와 Zed 중첩 `command.env`의 `fix` 치환을 지원합니다.
  - `profile`(`list`/`save`/`use`/`delete`/`shrink`), `fix`, 토글, `probe --dry-run` 전 출력 경로에서 시크릿 마스킹·제어문자 이스케이프·`ascii:backslashreplace` 안전 JSON 직렬화를 적용했습니다.
- **`profile shrink` 명확 보고 및 한·영 README 정합성 (`cli.py`, `README.md`, `README.ko.md`)**:
  - `profile shrink`의 라이브 측정, 설정 적용(`--apply`), 프로필 저장(`--save-as`) 결과를 4가지 플래그 조합별로 분리 보고하고, 예산 내 `--save-as` 저장 안내 누락·빈 `--save-as=` 사전 거부·활성 0대상 처리·JSON `saved_profile_path`를 반영했습니다.
  - 한·영 README를 무실행 3줄 `uvx mcp-audit-kit` 빠른 시작, 신뢰한 서버 라이브 명령 경고, 3열 클라이언트 지원표(Codex 자동 편집 미지원 명시), 백업 관리 안내, 종료 코드 계약으로 개편했습니다.
- **CI 및 배포 사후 검증 (`action.yml`, `ci.yml`, `publish.yml`, `pyproject.toml`)**:
  - 모든 Action 게이트 거부 시 `exit-code=2`와 빈 `report-file`을 기록하고, Ubuntu Python `3.14` CI 및 PyPI classifier, 전 워크플로 PyYAML 구문 검사, `publish.yml`의 실 PyPI wheel·기본 Action 사후 검증 잡(`verify-published`)을 추가했습니다.

### [0.7.0] - 2026-12-28

#### 보안 및 신뢰성 강화
- **CI · Action 이중 방어 및 단일 실행 요약 (`action.yml`, `cli.py`)**:
  - 전 파서에 `allow_abbrev=False`를 적용하고 CLI 자체 `--no-live-probe` 강제 플래그와 `-- "$INPUT_PATH"` 위치 인자 분리, `extra-args`를 통한 출력/포맷 플래그 주입 차단을 추가했습니다.
  - `--summary-output` 옵션을 추가해 `action.yml`이 감사를 단 한 번만 실행하고 동일한 `AuditReport`로 본문과 `$GITHUB_STEP_SUMMARY`를 렌더링하도록 개선했으며, 입력/출력 동일 파일 덮어쓰기 및 기존 파일 선삭제 위험을 제거했습니다.
  - `--strict-token-budget`을 추가했습니다(`action.yml`의 `max-tokens` 연동): 정적 `scan`은 즉시 종료 코드 2로 거부하고, 단일 서버이거나 `--fail-on none`이어도 예산 초과 시 종료 코드 1, 파싱/프로브 실패로 전체 예산을 검증할 수 없으면 종료 코드 2를 반환합니다.
- **시크릿 마스킹 경계 전면 확장 (`redaction.py`, `formatters.py`, `fixer.py`)**:
  - `--env` / `--header` / URL 비밀번호로 전달된 불투명 시크릿 원문이 `check` 오류, 도구 이름, 프로토콜 버전, `serverInfo`, JSON 스니펫(직렬화 전 키·값 정제)에 남지 않도록 차단했습니다.
  - `_` 뒤 접두사(`cfg_ghp_...`)와 diff 경로 헤더까지 마스킹하고 핀 힌트 버전 형식을 엄격히 검증합니다.
- **프로필 v2 스키마 & 원자적 다중 파일 롤백 (`profiles.py`, `fixer.py`)**:
  - 프로필을 파일·컨테이너·원본 키 기준의 v2 스키마(`entries`)로 저장하고, 리스트형 설정의 고유 이름 재식별, 엄격한 JSON 타입 검증, MCP 설정 동일 파일 덮어쓰기 차단, 모호한 v1 이름 충돌 거부를 적용했습니다.
  - `commit_files()`로 설정·최초 `.orig.bak`(1회 보존)·최근 `.bak`·프로필 저장소를 단일 복구 경계로 묶어 실패 시 역순 롤백합니다.
  - `profile shrink`가 측정 순번과 원본 `(파일, 컨테이너, 원본 키)`를 정확히 연결해 `--keep` 보호 대상이 꺼지지 않도록 하고, 프로브 실패나 TOML 미편집 시 `budget_met=False`를 정직하게 보고합니다.

#### 개선
- **권한 분류기 및 터미널 표시 폭/인코딩 개선 (`capabilities.py`, `formatters.py`, `cli.py`)**:
  - `read_shell_history` / `"Inspect shell command history."` 같은 조회 도구의 `shell_exec` 오탐을 제거하고, 서버 어노테이션과 쓰기·파괴·네트워크 근거가 충돌할 때 근거를 지우지 않고 `annotation_conflicts`로 기록합니다.
  - 한글 전각·결합 문자·ZWJ 이모지 클러스터 기준 터미널 표시 폭 계산과 모든 stdout/stderr/argparse 경로의 `_safe_print()` ASCII 안전 이스케이프를 적용했습니다.

### [0.6.0] - 2026-12-19

#### 추가
- **작업 모드별 프리셋 & 토큰 예산 자동 다이어트 (`mcp-audit profile`)**:
  - `mcp-audit profile save <name>`, `list`, `use <name>` (`--dry-run`, `--strict`, `.bak` 백업, Zed `"enabled"` 지원), `delete <name>`으로 여러 클라이언트의 MCP 활성 묶음을 한 명령으로 전환합니다.
  - `mcp-audit profile shrink --budget <tokens>` (`--keep`, `--apply`, `--save-as`, 선택 `--tokenizer`): 활성 서버를 라이브 프로브해 지정한 토큰 예산 안에 들어오도록 가장 무거운 서버부터 비활성화하는 조합을 자동 추천·적용합니다 (기본 시크릿 마스킹 dry-run).
- **GitHub Action Step Summary & 토큰 예산 게이트 (`action.yml`)**:
  - `step-summary: true`(기본 활성)로 CI 실행마다 `$GITHUB_STEP_SUMMARY`에 마크다운 요약표를 자동 출력하며, `probe` 시 서버를 두 번 띄우지 않도록 최적화했습니다.
  - `max-tokens` 입력(`--max-total-tokens`)을 추가하면서 `allow-probe` 보안 게이트와 40자리 커밋 SHA 고정은 그대로 유지했습니다.
- **20종 실서버 `ToolAnnotations` 채택률 & 권한 분포 실측 (`docs/BENCHMARK.md`)**: Ubuntu CI에서 실제 npm/PyPI MCP 서버 20종(277개 도구)을 실측해 14/20 서버(70.0%, 228/277 도구 82.3%)의 어노테이션 채택률과 고위험 63(`shell_exec` 6, `destructive` 59)·중위험 81·저위험 133 분포를 공개했습니다.

#### 개선
- **다중 서버 상태 플래너 공용화 (`fixer.py`)**: `plan_server_states()`로 추출해 한 설정 파일에서 여러 서버를 동시에 켜고 끌 때도 단일 패치·단일 백업으로 깔끔하게 처리합니다.

### [0.5.0] - 2026-12-16

#### 추가
- **설치 전 MCP 서버 X-Ray (`mcp-audit check`)**: 새 `npx`/`uvx` 명령어나 원격 HTTP MCP URL을 설정 파일에 추가하기 *전에* 사전 검진합니다. 한 줄 판정(`PASS`/`CAUTION`/`HIGH RISK`), 토큰 비용, 도구 권한 분포, 보안 경고, 시크릿 마스킹된 안전 `mcpServers` JSON 스니펫(버전 핀 고정 힌트 포함)을 출력합니다.
- **도구 권한/위험도 분류기 (`capabilities.py`)**: MCP 공식 `ToolAnnotations`(`readOnlyHint`, `destructiveHint`, `openWorldHint`)를 최우선으로 읽고, 단어 경계 휴리스틱과 `readOnlyHint` 스푸핑 방어를 결합해 `shell_exec`, `destructive`, `file_write`, `network`, `read_only`, `other`로 투명하게 분류합니다.

#### 개선
- **제로-의존성 모던 터미널 UI**: `scan`, `probe`, `check`, `discover`, `rules` 출력에 둥근 요약 카드(`╭─ ... ─╯`), 2톤 블록 게이지(`█░`), 트리형 Finding, 컬러 배지를 적용하고, `supports_unicode()` 자동 감지로 비-UTF8 구형 터미널에서는 순수 ASCII로 안전하게 폴백합니다.
- **데모 GIF 및 CI 개선**: 새 UI와 `check` 흐름이 담긴 3장면 `docs/assets/demo.gif`, README 핵심 차별점 정리, macOS CI 매트릭스 경량화를 반영했습니다.

### [0.4.0] - 2026-12-15

#### 추가
- **20종 Node + Python 통합 토큰 벤치마크 (`docs/BENCHMARK.md`, `examples/benchmark_20.mcp.json`)**: 인기 `npx` 서버 10종(`desktop-commander`, `chrome-devtools`, `playwright`, `github`, `filesystem`, `repomix`, `everything`, `memory`, `context7`, `sequential-thinking`)과 `uvx` 서버 10종(총 277개 도구, `o200k_base` 67,676토큰, `MA101` 오탐 0/277)을 실측하고 새 차트(`docs/assets/benchmark-20-servers.png`)와 `docs/assets/demo.gif`를 반영했습니다.
- **안전 수정·관리 커맨드 (`mcp-audit fix`, `disable`, `enable`)**:
  - `mcp-audit fix`: 하드코딩된 `env`/`headers` 시크릿을 `${ENV_VAR}`로 치환하는 마스킹 diff를 기본 dry-run으로 미리 보여주고, `--apply` 시 `.bak` 백업과 함께 적용합니다.
  - `mcp-audit disable <server>` / `enable <server>`: Claude, Cursor, VS Code, Windsurf, Zed(`enabled`) 등 흩어진 설정 파일에서 무거운 서버를 한 명령으로 끄고 켭니다.
- **선택적 오프라인 BPE 토크나이저 (`pip install 'mcp-audit-kit[tiktoken]'`)**: 기본 런타임 의존성 0개를 유지하면서, API 키 없이 오프라인으로 `o200k_base`/`cl100k_base` 정확 측정을 지원하는 `--tokenizer` 옵션을 추가했습니다.

#### 개선 및 수정
- **CJK(한/일) 토큰 추정 보정**: CJK 계수를 `1.3`에서 `0.95`로 보정해 `o200k_base` 대비 한/일 과대 추정 오차를 약 +50%에서 ±15% 수준으로 줄였습니다.
- **시크릿 마스킹/탐지 보강**: 셸 인라인 할당문(`bash -c "export MY_PASSWORD=..."`), 작은따옴표 dict(`{'password': '...'}`), 이스케이프 따옴표 JSON을 탐지·마스킹하고 `"Bearer ${VAR}"` 환경변수 참조는 안전하게 보존합니다.

### [0.3.2] - 2026-12-15

#### 보안 및 CI 강화
- **재사용 가능한 GitHub Action (`action.yml` — `MCP Audit Kit`)**: `uses: entsforge/mcp-audit@v0.3.2` 한 줄로 CI에 연동할 수 있습니다. `publish.yml` 포함 모든 외부 액션을 40자리 커밋 SHA로 고정하고, 기본 `--no-config`, `env:` 기반 셸 인젝션 방지, 원라인 `upload-sarif: true`, `command: probe`뿐 아니라 `extra-args` 내 `--probe`·`--save-baseline`·`--baseline`까지 차단하는 `allow-probe: true` 안전 게이트를 적용했습니다.
- **`MA101` · `MA002` 탐지 보강 및 자체 평가 코퍼스**: 크로스툴 섀도잉, 마크다운 이미지 유출, base64/hex 유출, 사전 승인 위조, 역순 `~/.ssh` 읽기, `disregard`/`forget`/`new system prompt:`, `Cf`/`Mn` 난독화 제거(NFC 한글 복원 포함), 키릴/그리스어 호모글리프 폴딩, 고신뢰 한국어 우회 패턴을 추가했습니다 (`tests/corpus/ma101_corpus.json`: **15/15** 탐지, **0/10** 정상 오탐, **0/114** 실제 MCP 서버 도구 오탐). `uv tool run`과 `npm exec`도 `MA002`에 포함했습니다.
- **3개 OS CI + Action 스모크 테스트**: `ubuntu-latest`, `macos-latest`, `windows-latest` × Python 3.11–3.13 매트릭스와 `uses: ./` 동작·게이트 검증용 `action-smoke` 잡을 추가했습니다.

#### 토큰 프로파일러 및 정확도 보정
- **제로-의존성 토큰 추정기 실측 보정**: 114개 영문 위주 MCP 도구 스키마를 `tiktoken`과 대조해 보정했습니다 (**`o200k_base` 대비 +2.0% / 도구당 MAPE 5.2%**, **`cl100k_base` 대비 +4.7% / 7.4%**, 한/일 CJK 오차 한계는 `docs/BENCHMARK.md` 명시).
- **선택형 `--exact` Claude 실측 모드**: 표준 라이브러리 `urllib`로 Anthropic `/v1/messages/count_tokens` API를 호출합니다 (서버 실행 전 `ANTHROPIC_API_KEY` 사전 검증, 정확 합계에서 `~` 제거, 도구별 추정치 `(est)` 표기).
- **토큰 절감 프로파일러 & 10개 서버 선로딩 벤치마크 (`docs/BENCHMARK.md`)**: Terminal, Markdown, JSON 출력에 서버별 `MCP %` 점유율, ASCII 비중 막대, 비활성화 시 절감량 요약을 추가했습니다.
- **실전 버그 수정**: `uvx`/`npx` 값 플래그(`--prerelease allow` 등) `MA002` 오탐 수정, 크래시된 stdio 서버의 `stderr` 40줄 꼬리 버퍼 + 스레드 `join`, 소수점 1자리 반올림 일관성 수정.

### [0.2.0] - 2026-12-15

#### 추가 및 개선
- **지원 클라이언트 10종으로 확장**: 기존 Claude Code/Desktop, Cursor, VS Code(문자열 안전 JSONC 파싱)에 더해 Zed(`context_servers`), Continue.dev(리스트/딕셔너리), Cline, Roo Code, Windsurf, Gemini CLI, Antigravity, Codex CLI(`config.toml`) 자동 탐지를 추가했습니다.
- **보안 규칙 및 라이브 프로브 확장**: `MA011`(위험한 Docker/Podman 플래그 및 `:latest` 미고정 이미지), `MA106`(SHA-256 러그풀 스키마 변조 탐지 및 읽기 쉬운 diff), `MA107`(서버 간 툴 이름 충돌), 병렬 프로브(`-j`/`--jobs`), `probe --dry-run`, `--no-config`, 정책 무시 건수 알림, `-q`/`--quiet`(PR #9 기여)을 추가했습니다.
- **심층 방어 강화**: 기본 최소 격리 stdio 환경(`--inherit-env` 선택), 4 MiB 응답 크기 상한, HTTP 3xx 리다이렉트 차단, HTTP `tools/list` `nextCursor` 페이지네이션, 크로스 플랫폼 프로세스 트리 종료, SARIF 2.1.0 실제 줄 번호 매핑, 모든 출력 경로에 대한 중앙 시크릿 마스킹(best-effort)을 적용했습니다.

### [0.1.0] - 2026-12-14

#### 초기 릴리스
- `mcp-audit`(PyPI 패키지명 `mcp-audit-kit`) 최초 공개: 의존성 0개 Python 3.11+ CLI로 정적 MCP 설정 감사(`MA001`–`MA010`), 라이브 JSON-RPC 2.0 프로브(`MA101`–`MA105`), Terminal/JSON/Markdown/SARIF 출력, `.mcp-audit.toml` 정책 파일을 지원합니다.
