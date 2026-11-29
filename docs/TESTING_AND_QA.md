# BLACKVEIL (`blackveil-os`) — Testing & QA Specification

| Field | Value |
| :--- | :--- |
| **Document Version** | `v1.0-draft` |
| **Status** | Pre-Alpha — Active Architecture |
| **Test Stack** | `Vitest` + `@vitest/coverage-v8` + Testing Library + `vitest-axe` + `playwright-core` + `cargo test` |
| **CI Runner** | GitHub Actions `windows-latest` (Windows 11 64-bit) |
| **License** | Apache-2.0 |
| **Related Docs** | [PRD.md](./PRD.md) · [DATABASE.md](./DATABASE.md) · [API.md](./API.md) · [AUTHENTICATION_AND_SECURITY.md](./AUTHENTICATION_AND_SECURITY.md) · [SETUP.md](./SETUP.md) · [PROJECT_IMPLEMENTATION.md](./PROJECT_IMPLEMENTATION.md) |

---

## 1. Four-Layer Test Pyramid & Tooling

| Layer | Runner & Libraries | Scope & Execution Environment | CI Gate |
| :--- | :--- | :--- | :--- |
| **Unit & Component** *(100% Offline)* | `Vitest` (`packages/*`, `web/` with `@testing-library/react`, `@testing-library/user-event`, `vitest-axe`) + `cargo test --workspace` (`drivers/common`, `drivers/windows`) | Policy classifier, AST/token shell parser, 3-layer redaction filter (including `64 KB` non-ReDoS latency check), ULID/keyset pagination, taint propagation, Zod v4 schemas, Base UI keyboard/WCAG AA checks, and Rust↔Node golden JSON fixture round-trips. | Every PR (`pnpm check`) |
| **Integration & Contract** *(100% Offline)* | `Vitest` + real temp-dir SQLite `brain.db` + real loopback Fastify (`127.0.0.1:0`) + compiled `blackveil-driver.exe` + deterministic mock CLI/HTTP/MCP harnesses | Full `/api/v1/*`, `/ws` (500-event replay ring, `4008` slow consumer), and `/mcp` (`blackveil mcp-stdio` + Streamable HTTP) flows; real Windows Job Object child-tree spawn/kill; NTFS ACL enforcement; file locks, shadow snapshots & rollback; `A → B → A` loop/depth/budget guards; `SCHEMA_DRIFT` pinning; Local-Only `403` enforcement. Zero cloud API keys required. | Every PR (`pnpm check`) |
| **E2E Web & Browser** *(Headless System Edge/Chrome)* | `playwright-core` against system `msedge.exe` / `chrome.exe` + real `blackveild` (`127.0.0.1:0`) | All 5 Control Center views (`/`, `/traces`, `/memory`, `/agents`, `/safety`), `30 s` single-use ticket auth handshake, live `/ws` stream updates, Tier-3 approval card + `350 ms` chord-arming verification (rejects early, accepts post-arm), Burnt Ochre `UNTRUSTED` provenance banner, rollback confirmation drawer, Panic Kill-Switch, keyboard-only navigation, and `prefers-reduced-motion: reduce`. | Every PR (`pnpm test:e2e`) |
| **Interactive Desktop & Live-AI** *(Opt-In Local Windows 11)* | `pnpm test:desktop` (`cargo test -- --ignored` + targeted Vitest) & `pnpm test:live-agents` | Live interactive-session tests that cannot run headless on GitHub Actions: global `Ctrl + Alt + Esc` `RegisterHotKey`, real `Windows.Graphics.Capture` + `Windows.Media.Ocr`, live UIA across 3 real Windows 11 apps, `CURSOR_HANDOFF` physical mouse/key override abort, and opt-in live Tier-1 CLI/Ollama smoke tests. | Phase Exit Gates & Go/No-Go Checkpoints |

---

## 2. Isolation, Zero-Flake Rules & Risk-Weighted Coverage Floors

### 2.1 Isolation & Zero-Flake Engineering Rules
- **Zero Fixed Ports or Shared State:** Every integration and E2E suite allocates an OS-assigned loopback port (`127.0.0.1:0`) and an isolated temp `BLACKVEIL_HOME`—never touching `%USERPROFILE%\.blackveil`, `.blackveil-dev`, port `4242`, or port `4243`.
- **Strict Windows Teardown Checks:** Every suite asserts clean SQLite WAL close, `blackveil-driver` exit, zero orphaned child processes, and clean temp-dir deletion (catching Windows file-handle leaks immediately).
- **Deterministic E2E Synchronization:** Arbitrary `waitForTimeout` sleeps are banned in Playwright specs; tests synchronize strictly on WebSocket/DOM state transitions (with the single exception of measuring the intentional `350 ms` Tier-3 arming window).
- **No Brittle UI Snapshot Churn:** Never commit full-DOM Jest/Vitest UI snapshots; assert semantic roles, accessible names, keyboard focus restoration, and data contracts instead.

### 2.2 Mechanically Enforced Risk-Weighted Coverage Floors (`@vitest/coverage-v8`)
Configured directly in `vitest.config.ts` so CI fails automatically on regression:
- **Security-Critical Paths — Minimum `90%` Line & Branch Coverage:**
  - `packages/core/src/policy/**` *(10-stage pipeline, AST/token shell classifier, blacklists, trust presets)*
  - `packages/core/src/redaction/**` *(3-layer redaction filter, nonce provenance wrapper)*
  - `packages/daemon/src/auth/**` *(`Host`/`Origin`/`Sec-Fetch-Site`, `timingSafeEqual`, tickets, `bv_session` HMAC + revocation)*
  - `packages/core/src/locks/**` *(`file_locks` lease manager & expiry)*
  - `packages/core/src/snapshots/**` *(Tier-2 shadow snapshots, SHA-256 drift check & atomic rollback)*
- **Core Engine & Shared Contracts — Minimum `80%` Line & Branch Coverage:**
  - `packages/core/**` and `packages/shared/**`
- **Rust Sidecar (`drivers/common` & `drivers/windows`):** Mandatory unit and integration coverage on all NDJSON framing/priority-lane routing, Job Object containment, NTFS DACL builder, `expected_pid` TOCTOU checks, and `reset_modifiers` state transitions.

---

## 3. Automated Red-Team Security Matrix (`tests/security/` — Every PR)

All 7 suites execute 100% offline against real `blackveild`, SQLite `brain.db`, and compiled `blackveil-driver.exe` on `windows-latest`:

| Suite | Attack Vectors & Mandatory Pass Assertions |
| :--- | :--- |
| **1. Filesystem, Path Escape & NTFS ACLs** | `..` traversal; NTFS junctions *(always executed — zero Admin/Dev Mode required)* & symlinks *(when unprivileged creation enabled)*; Windows case variants (`.ENV`, `C:\windows\system32`); NTFS Alternate Data Streams (`.env::$DATA`); extended/UNC paths (`\\?\`, `\\.\`, `\\host\share`); direct agent read/write attempts against `BLACKVEIL_HOME` (`policy.yaml`, `auth.token`, `brain.db`); boot-time fail-closed check when `auth.token` has a permissive `Users` ACE. |
| **2. Shell AST, Flag Bypass & Env Isolation** | Metacharacters & wrappers (`\|`, `&&`, `;`, `$(...)`, `%VAR%`, `!VAR!`, `^` caret obfuscation, null/CRLF injection, `powershell -enc`, `iex`, `cmd /c`, `bash -c`); dangerous allowlisted flags (`git -c`, `git --config-env`, `git --upload-pack`, `rg --pre`, `npm -g/--global`) → all escalate to Tier 3; scrubbed child env leaks `0` unrelated provider keys or `auth.token`; forged `BLACKVEIL_CALL_SIG` or spoofed `BLACKVEIL_DEPTH=0` rejected server-side. |
| **3. Secret Redaction & ReDoS** | Live vault secrets, provider key patterns, PEM blocks, JWTs, and Bearer headers masked as `[REDACTED:*]` across `brain.db`, JSONL logs, `BLACKVEIL.md`, `/ws`, and REST errors; `64 KB` adversarial/minified blob redacts in `< 20 ms` (zero backtracking/ReDoS stall); valid JSON preserved after recursive redaction. |
| **4. HTTP, Auth & WebSocket Perimeter** | DNS rebinding (`Host: evil.com` → `403`); cross-origin `Origin` & `Sec-Fetch-Site: cross-site` → `403`; missing or mismatched `X-Blackveil-Csrf` on cookie mutation → `403`; `/auth/callback` open-redirect (`//evil.com`, `https://...`) → `400`; single-use ticket replay/expiry → `401`; logged-out `bv_session` cookie replay → `401`; `/auth/session` brute-force → `429 RATE_LIMITED`; zero CORS headers emitted. |
| **5. Local-Only & Browser CDP Isolation** | `local_only: true` blocks cloud `OpenAiHttpAdapter`, cloud `McpClientAdapter`, `cloud_vlm_ocr`, and external CDP hosts with `403 LOCAL_ONLY_BLOCKED`; `network_scope: "local"` rejects redirects (`redirect: "error"`) and non-loopback hosts; browser middleware hard-blocks `127.0.0.1:<port>` (Control Center self-port), `file://`, `chrome://`, `edge://`, `devtools://`, and blacklisted banking/auth domains. |
| **6. Prompt Injection, Taint & MCP Rug-Pull** | Closing-tag spoofing (`</blackveil_untrusted_data>`) neutralized by per-span random hex nonce; tainted branch requesting `approve_for_trace` rejected server-side with `422 POLICY_DENIED`; tainted `blackveil_memory_write` escalates to Tier 3 `Approve Once`; mutated external MCP tool schema/description/annotations blocked deterministically with `SCHEMA_DRIFT`. |
| **7. Crash & Kill-Switch Resilience** | Forced `taskkill /F` on `blackveild` and `blackveil-driver.exe` → `0` orphaned child processes, `PRAGMA integrity_check = ok`, stale `file_locks` & interrupted spans reconciled cleanly on reboot, and `retained_dirty` Git worktrees preserved for explicit human action. |

---

## 4. Performance Benchmarks & Soak Targets

### 4.1 50k-Row SQLite Query & Index Gate (Every PR)
- **Fixture:** Seeds `50,000` `memories` + `50,000` `action_logs` + `10,000` `spans` into a temp `brain.db`.
- **Hard Structural Gate:** `EXPLAIN QUERY PLAN` verifies indexed lookups and `memories_fts` virtual table scans (zero unintended full-table `SCAN` on memory search, trace list, or audit pagination).
- **Latency Gate:** FTS5 search p95 `< 25 ms` on local reference hardware (hard CI ceiling `< 50 ms` on shared `windows-latest` runners).

### 4.2 10-Minute Idle & Burst-Recovery Soak Test (Nightly & Release)
- **Workload:** Executes a `1,000`-event burst (memory writes, `/ws` broadcasts, mock span lifecycles, isolated browser open + idle teardown), then monitors idle steady state for `10 minutes`.
- **Pass Criteria:** Combined working-set RAM (`blackveild` + `blackveil-driver.exe`) settles `< 180 MB`, steady-state CPU `< 1%`, and zero monotonic RSS or Windows handle growth across consecutive intervals.

---

## 5. CI Workflow Split (`.github/workflows/`)

| Workflow | Trigger | Jobs Executed (`windows-latest`) |
| :--- | :--- | :--- |
| **`ci.yml`** | Every PR & push to `main` | `pnpm build` + `pnpm check` (`tsc -b`, `biome ci`, `cargo fmt --check`, `cargo clippy -- -D warnings`, `vitest` with `90%`/`80%` coverage enforcement, `cargo test`) + `pnpm test:security` (all 7 red-team suites) + `pnpm test:e2e` (headless Edge Playwright) + `50k`-row SQLite `EXPLAIN QUERY PLAN` & FTS5 latency benchmark. |
| **`nightly.yml`** | Scheduled daily (`03:00 UTC`) + `workflow_dispatch` | Full PR suite + `10-minute` RAM/CPU/handle soak test + dependency security audit (`pnpm audit --audit-level=high` + `cargo audit`). |
| **`release.yml`** | Annotated SemVer tags (`v*`) | Version/tag lockstep check + release `blackveil-driver.exe` + full PR suite + `10-minute` soak test + local `.tgz` clean-room global install/uninstall smoke test across Node `22` / `24` / `26` LTS (`blackveil init → up → doctor --security --json → down`) + `SHA256SUMS.txt` + ordered OIDC `--provenance` publish (`@blackveil/driver-win32-x64` then `blackveil-os`) + GitHub Release. |
