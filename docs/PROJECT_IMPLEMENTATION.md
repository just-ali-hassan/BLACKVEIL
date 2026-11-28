# BLACKVEIL (`blackveil-os`) — Project Implementation Plan & Roadmap

| Field | Value |
| :--- | :--- |
| **Document Version** | `v1.0-draft` |
| **Status** | Pre-Alpha — Active Architecture |
| **Delivery Model** | 6 Vertical-Slice Phases (`v0.0.1-bootstrap` → `v1.0.0` GA) |
| **Target Platform** | Windows 11 (64-bit) primary / CI-verified; Windows 10 22H2 best-effort |
| **License** | Apache-2.0 |
| **Related Docs** | [Readme.md](./Readme.md) · [PRD.md](./PRD.md) · [ARCHITECTURE.md](./ARCHITECTURE.md) · [SETUP.md](./SETUP.md) · [FEATURE_DEVELOPMENT.md](./FEATURE_DEVELOPMENT.md) · [TESTING_AND_QA.md](./TESTING_AND_QA.md) |

---

## 1. Phased Vertical-Slice Roadmap (Phase 0 → Phase 5B)

Every phase delivers a tagged, runnable milestone on Windows 11 verified by an automated exit gate before work on the next phase begins.

```mermaid
flowchart LR
    P0["Phase 0 (v0.0.1-bootstrap): Monorepo & CI"] --> P1["Phase 1 (v0.1.0-alpha): Core Spine"]
    P1 --> CP1{"Checkpoint 1: IPC & Job Objects"}
    CP1 --> P2["Phase 2 (v0.2.0-alpha): Policy, Safety & MCP"]
    P2 --> P3["Phase 3 (v0.3.0-alpha): Delegation & Adapters"]
    P3 --> P4["Phase 4 (v0.4.0-alpha): Desktop & Browser Kernel"]
    P4 --> CP2{"Checkpoint 2: UIA, CDP & OCR"}
    CP2 --> P5A["Phase 5A (v0.9.0-rc1): Full Web Control Center"]
    P5A --> P5B["Phase 5B (v1.0.0 GA): Hardening & Packaging"]
```

### Phase 0 — Monorepo, Shared Contracts & CI Bootstrap (`v0.0.1-bootstrap`)
- **Deliverables:** `pnpm` workspace (`packages/shared`, `core`, `adapters`, `daemon`, `cli` + `web/` Vite + React 19 + Tailwind v4 + Base UI shell), Cargo workspace (`drivers/common` 8-trait definitions + `drivers/windows` skeleton), `rust-toolchain.toml`, `.gitattributes` (LF), root `biome.json` (`css.parser.tailwindDirectives: true`), Vitest config, and `.github/workflows/ci.yml` (`windows-latest`).
- **Windows 11 Exit Gate:** `pnpm install && pnpm build && pnpm check` passes green locally and on GitHub Actions `windows-latest`.

### Phase 1 — Core Spine (`v0.1.0-alpha`)
- **Deliverables:**
  - *Rust `blackveil-driver`:* NDJSON JSON-RPC 2.0 priority-lane pipe, `driver.capabilities` (`protocol_version: 1`), `ProcessSupervisor` (`CREATE_SUSPENDED` → Job Object `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` → `ResumeThread`), dedicated Win32 `Ctrl + Alt + Esc` `HotkeyWatchdog`, `SecretStoreBackend` (Windows Credential Manager `blackveil/*`), and `NotificationBackend` (WinRT Toast).
  - *Daemon `blackveild`:* `daemon.lock` single-instance guard, owner-only NTFS ACL hardening (`PROTECTED_DACL` via raw SIDs), loopback Fastify (`127.0.0.1:4242`), `auth.token` + `/healthz` + `/api/v1/health` + `/api/v1/panic/kill` + `/api/v1/shutdown`, SQLite `brain.db` (`0001_initial.sql`, WAL, FTS5 triggers, chunked retention), synchronous 3-layer Secret Redaction Filter, and debounced atomic `BLACKVEIL.md` / `AGENTS.md` syncer.
  - *CLI:* `blackveil init`, `up`, `down`, `status`, `kill`, `secret set/list/delete`, and Windows Task Scheduler autostart (`--autostart`).
- **Windows 11 Exit Gate:** `blackveil init && blackveil up` starts daemon + driver cleanly; `Ctrl + Alt + Esc` kills a spawned child tree in `< 1 s` (targeting `< 250 ms`) and latches `PANIC_HALT_ACTIVE`; secrets echoed into test writes are masked as `[REDACTED:*]` across SQLite and JSONL logs.

### Phase 2 — Policy Kernel, Safety Gates, Approval Spine & MCP Core (`v0.2.0-alpha`)
- **Deliverables:**
  - *Policy & Safety:* 10-stage fail-closed Policy Kernel, `policy.yaml` (`strict | balanced | dev_fast`), AST/token shell classifier (direct `CreateProcessW` argv for Tier 1/2), immutable path/window/domain blacklists, `file_locks` lease manager, Tier-2 pre-mutation shadow snapshots + SHA-256 drift check + atomic rollback (`snapshots/`), Tier-3 approval queue + WinRT Toast, and nonce-hardened `untrusted_source` tainting for outside-root FS & Tier-3 shell.
  - *Auth & Minimal Approval Surface:* `POST /api/v1/auth/ticket`, `GET /auth/callback` (`HttpOnly; SameSite=Strict`), `POST /api/v1/approvals/:id/decide` (server-side `approve_for_trace` guards), CLI `blackveil approvals`, and a thin `127.0.0.1:4242/?approval=<id>` web approval route so Toast `Inspect & Approve` works end-to-end immediately.
  - *MCP Spine:* `/mcp` Streamable HTTP (`@modelcontextprotocol/fastify` v2), `blackveil mcp-stdio` shim (fail-fast default + `--auto-start` + restart recovery), `--profile` (`bridge | coding | operator | full`), MCP Resources & 3 Prompts, Tier-1 `blackveil connect` / `disconnect` (`--dry-run` + `.bak`), and Memory (`4`) + FS/Shell (`5`) + Workspace/Snapshots (`2`) MCP tools.
- **Windows 11 Exit Gate:** `Claude Code` / `Codex CLI` / `Antigravity` connects via `blackveil connect`, searches/writes shared memory, edits a workspace file with automatic pre-mutation snapshot + rollback, and escalates a chained shell command through WinRT Toast → `127.0.0.1:4242/?approval=<id>`.

### Phase 3 — Multi-Agent Delegation, Adapters & Hybrid Memory (`v0.3.0-alpha`)
- **Deliverables:** `agents.yaml` (`version: 1`) + built-in preset merge for all 9 launch AIs + `custom/*` + `blackveil agents test`; `HeadlessCliAdapter` (per-CLI verified flags, `stdin` + immediate EOF, sanitized Windows base env + `env_allowlist`, tamper-resistant `BLACKVEIL_CALL_SIG` Call-Tree stitching, `90 s` idle watchdog); `OpenAiHttpAdapter` (`chat_completions` + `responses`, Local-Only `403` + loopback IP guard, pre-first-byte retries, token/USD accounting); `McpClientAdapter` (Job Object stdio, `ext_<slug>_<tool>` isolation, description sanitization, SHA-256 anti-rug-pull schema pinning, untrusted provenance wrapping); `blackveil_delegate_task`, `blackveil_agents_list`, `blackveil_trace_status` (loop/depth/budget/fan-out guards + `GitMutex`-serialized `isolation: "worktree"`); and optional `sqlite-vec` Hybrid RRF embeddings (Ollama `/api/embed` batched + lazy `worker_threads` ONNX fallback + `120 ms` FTS5-only circuit breaker).
- **Windows 11 Exit Gate:** Parent agent delegates subtasks across a headless CLI and local Ollama/cloud HTTP worker in isolated worktrees with full Call-Tree stitching; `A → B → A` cycle fails deterministically with `LOOP_BLOCKED`; toggling Local-Only blocks cloud calls while keeping local Ollama + FTS5/hybrid search online.

### Phase 4 — Full Desktop & Browser Control Kernel (`v0.4.0-alpha`)
- **Deliverables:**
  - *Browser CDP (`@blackveil/adapters/browser-cdp`):* Auto-discovered Edge/Chrome in isolated Job-Object profile (`10 min` idle shutdown), Tier-3 `LIVE_BROWSER_ATTACH`, pre-navigation blacklist/self-port/Local-Only middleware, `32 KB` ARIA snapshot + nonce-hardened `cdp:` provenance, and all 4 `blackveil_browser_*` tools.
  - *Desktop Control (Rust `blackveil-driver` + 5 `blackveil_desktop_*` tools):* `UiAutomationBackend` (dedicated COM MTA worker, `expected_pid` TOCTOU + UIPI checks, bounded `depth <= 6` / `400` nodes, background-first patterns), `ScreenCaptureBackend` + `OcrBackend` (in-process WGC + `Windows.Media.Ocr` + Tier-3 `CLOUD_VLM_UPLOAD` with `finally` temp PNG purge), and `InputBackend` (`CURSOR_HANDOFF` with `500 ms` arming beat, session `dwExtraInfo` tag, physical mouse/key instant abort, and `reset_modifiers`).
- **Windows 11 Exit Gate:** Isolated browser navigates local dev server and blocks `127.0.0.1:4242` / `file://` / blacklisted domains; background UIA inspects and invokes a dev app without moving the mouse; `CURSOR_HANDOFF` aborts within `< 100 ms` on physical mouse move and releases all modifier keys.

### Phase 5 — Web Control Center, Hardening & v1.0 Release (`v0.9.0-rc1` → `v1.0.0`)
- **Phase 5A — Full Web Control Center (`v0.9.0-rc1`):** `/ws` real-time push protocol (500-event replay ring, dirty-throttled `telemetry.tick`, `4008` slow-consumer guard, jittered reconnect) + remaining REST endpoints (`/traces`, `/spans/:id`, `/activity`, `/worktrees`, `/policy`, `/db/*`); all 5 Tactical Obsidian Control Center views (`/`, `/traces`, `/memory`, `/agents`, `/safety`), offline Geist + JetBrains Mono fonts, `rAF` 1,000-row virtualized Command Deck, `350 ms` chord-arming approval cards, Burnt Ochre `UNTRUSTED` banners, and `blackveil ui`.
- **Phase 5B — Hardening, Benchmarks & Packaging (`v1.0.0 GA`):** `blackveil doctor --security` (`--json` + exit codes `0`/`1`/`2`); 50k-row SQLite `EXPLAIN QUERY PLAN` + FTS5 latency (`< 25 ms` p95 on local reference hardware; `< 50 ms` hard CI ceiling on shared `windows-latest` runners) and 10-min idle RAM (`< 180 MB` total) & CPU (`< 1%`) soak test; NTFS symlink/junction red-team, DNS-rebinding/CSRF/WS-origin, and `taskkill /F` crash-recovery E2E suites; production `pnpm build` bundling and clean global install/uninstall smoke test on a fresh Windows 11 VM.

---

## 2. Execution Cadence, Two-Instance Dogfooding & Definition of Done

### 2.1 Working Mode & Strict Two-Instance Isolation
Execution pairs one human architect/reviewer with AI coding agents orchestrated via `AGENTS.md` and `BLACKVEIL.md` starting immediately after Phase 2 ships. On Windows, contributors must keep two isolated instances:
- **Stable Dogfood Instance (`127.0.0.1:4242` / `%USERPROFILE%\.blackveil`):** Runs the latest tagged milestone (`v0.2.0-alpha`, `v0.3.0-alpha`, etc.) serving live AI coding tools.
- **Active Dev Instance (`127.0.0.1:4243` / `.blackveil-dev`):** Used exclusively by `pnpm dev` and `pnpm test` for compiling, restarting, and testing unreleased changes—preventing Windows file-lock collisions when rebuilding `blackveil-driver.exe` and isolating live coding sessions from broken dev branches.

### 2.2 Micro-Slice Cadence & Sensitive-Path Review Gate
- Every PR/commit targets one vertical capability (avoiding multi-feature mega-diffs).
- Any AI-authored change touching `packages/core/src/policy/`, `packages/core/src/redaction/`, `packages/daemon/src/auth/`, `drivers/windows/`, or `web/` Design System tokens requires explicit line-by-line human review before merge.
- Zero new runtime npm or Cargo dependencies may be added without verifying necessity, Apache-2.0-compatible licensing, and impact on the `< 150 MB` / `< 180 MB` idle RAM budget.

### 2.3 Strict Phase Definition of Done (5 Mandatory Gates)
No phase advances or receives a release tag until all 5 gates pass:
1. **Build & Verification Green:** `pnpm build` and `pnpm check` (`tsc -b` + `biome ci` + `cargo fmt --check` + `cargo clippy -- -D warnings` + `vitest run` + `cargo test`) pass 100% locally and on GitHub Actions `windows-latest`.
2. **Regression Coverage:** Every new safety invariant, policy rule, or bug fix includes an automated regression test under `tests/` or Rust `#[test]`.
3. **Zero-Workaround Live Exit Gate:** The phase's live Windows 11 Exit Gate executes end-to-end without manual patching, token copy-pasting workarounds, or skipped checks.
4. **Same-Commit Doc Sync:** Any schema, API, IPC, or CLI flag refinement discovered during coding updates the matching `docs/*.md` file in the same commit.
5. **Tagged Milestone & Changelog:** Annotated SemVer tag (`v0.1.0-alpha` → `v1.0.0`) with a `CHANGELOG.md` entry before upgrading the dogfooding instance.

---

## 3. Quantitative Go / No-Go Architectural Checkpoints

| Checkpoint | Timing | Measurable Pass Criteria | No-Go Action |
| :--- | :--- | :--- | :--- |
| **Checkpoint 1 — Sidecar IPC & Process Containment** | End of Phase 1 (`v0.1.0-alpha`) | `driver.ping` p99 `< 15 ms`; `Ctrl + Alt + Esc` kills nested child trees in `< 500 ms` across 20 consecutive runs (`< 250 ms` target) with `0` orphans; `taskkill /F` on `blackveild` triggers `stdin` EOF cleanup with `0` surviving children; `0` secret leaks across SQLite & JSONL | Fix Rust `stdout` priority lane, Job Object handle lifecycle, or framing bottleneck before starting Phase 2 |
| **Checkpoint 2 — Desktop UIA, CDP & OCR Reliability** | End of Phase 4 (`v0.4.0-alpha`) | Background UIA inspect/invoke succeeds across `>= 3` real Windows 11 apps without moving the cursor; UIPI elevated windows fail cleanly with `403 UIPI_ELEVATED_WINDOW`; `CURSOR_HANDOFF` physical override aborts in `< 100 ms` with `0` stuck modifiers; CDP blocks `127.0.0.1:4242`, `file://`, and blacklisted domains `100%`; post-browser-idle RAM settles `< 180 MB` | Stabilize COM MTA timeouts, UIA `RuntimeId` refresh, or Chromium idle teardown before building the full Phase 5 Control Center |

---

## 4. v1 Packaging (`optionalDependencies` Pattern) & Release Pipeline

### 4.1 Package Split (`blackveil-os` + `@blackveil/driver-win32-x64`)
- **Main Package (`blackveil-os`):** Ships `tsdown`-bundled ESM output for CLI + `blackveild`, built `web/dist/` static assets (including offline Geist & JetBrains Mono fonts), and SQL migrations (`0001_initial.sql`, etc.); exposes `bin: { "blackveil": "./dist/cli.mjs" }`; declares `"engines": { "node": ">=22.23.0" }`; pins exact-version `optionalDependencies` (`"@blackveil/driver-win32-x64": "<exact_version>"`, never `^`/`~`; future drop-ins `@blackveil/driver-darwin-arm64`, `@blackveil/driver-linux-x64`).
- **Zero Custom Install Scripts:** Neither `blackveil-os` nor `@blackveil/driver-*` runs custom `postinstall` scripts or downloads binaries during `npm i -g blackveil-os`. `better-sqlite3` prebuild resolution is verified across Node 22/24/26 LTS in CI; `sqlite-vec` remains optional.
- **Platform Driver Package (`@blackveil/driver-win32-x64`):** Declares `"os": ["win32"]`, `"cpu": ["x64"]`, `"preferUnplugged": true`; ships strictly `bin/blackveil-driver.exe` (release build: `lto = true`, `codegen-units = 1`, `strip = "symbols"`, zero UPX packing to prevent Defender false positives) + `SHA256SUMS.txt`.
- **Production Resolution:** Resolves `@blackveil/driver-${process.platform}-${process.arch}/bin/blackveil-driver.exe` via `createRequire(import.meta.url).resolve(...)`, enforcing exact `protocol_version: 1` and `driver_version` match on spawn.

### 4.2 Reproducible GitHub Actions Release Pipeline (`.github/workflows/release.yml`)
Triggered strictly on annotated SemVer tags `v*` on `windows-latest` with minimal OIDC permissions (`contents: write`, `id-token: write`, `attestations: write`):
1. **Version & Tag Consistency Check:** Verifies tag matches `blackveil-os/package.json`, `@blackveil/driver-win32-x64/package.json`, `optionalDependencies` pin, and `drivers/windows/Cargo.toml`.
2. **Clean Build & Verification:** Runs `pnpm install --frozen-lockfile && pnpm build && pnpm check`.
3. **Tarball Pack & Clean-Room Smoke Test:** Packs both `.tgz` tarballs, installs them globally into an isolated temp prefix across Node `22`, `24`, and `26` LTS, and executes `blackveil --version → blackveil init → blackveil up → blackveil doctor --security --json → blackveil down → uninstall` before publishing.
4. **Checksums & Ordered OIDC Publish:** Generates `SHA256SUMS.txt` + GitHub build attestations; publishes `@blackveil/driver-win32-x64` first (`npm publish --provenance --access public --tag next|latest`), waits for registry resolution, then publishes `blackveil-os` under the matching dist-tag.
5. **GitHub Release:** Publishes release (`prerelease: true` for `-alpha`/`-rc`) attaching `SHA256SUMS.txt`, `CHANGELOG.md` notes, and provenance links.

### 4.3 Post-v1 Distribution & Code-Signing Roadmap
- **Code Signing:** Enroll in Microsoft Azure Trusted Signing in `release.yml` to Authenticode-sign `blackveil-driver.exe` (eliminating SmartScreen warnings).
- **Native Windows Package Managers:** Publish `winget install Blackveil.OS` and Scoop manifests automatically from the release pipeline.
- **Cross-Platform Expansion:** Add `macos-latest` (`@blackveil/driver-darwin-arm64`) and `ubuntu-latest` (`@blackveil/driver-linux-x64`) matrix legs implementing the same 8 `drivers/common` traits without altering `blackveil-os` core architecture.
