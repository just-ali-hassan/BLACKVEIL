# BLACKVEIL (`blackveil-os`) — Agent & Engineering Rules

> Local-first AI operating layer for Windows giving every AI tool one shared memory (`brain.db`), guarded cross-agent delegation, and background-first desktop control.

---

## 1. Identity & 5-Package One-Way DAG

```text
@blackveil/shared  ◄─── web/ (React 19 Control Center, browser-safe only; Zod v4)
       ▲
       ├── @blackveil/core      (memory, sync, policy, delegation, locks, snapshots, redaction)
       ├── @blackveil/adapters  (mcp, cli-runner, openai-http, browser-cdp, rust-driver-rpc)
       ▼
@blackveil/daemon               (blackveild runtime, 127.0.0.1:4242 HTTP/WS/MCP, supervision)
       ▲
@blackveil/cli                  (blackveil CLI & published blackveil-os package entrypoint)
```

- **Native Rust Workspace (`drivers/`):** `drivers/common/` defines the NDJSON JSON-RPC 2.0 dispatcher + **8 OS abstraction traits**; `drivers/windows/` implements `blackveil-driver.exe` (UIA, WGC/OCR, Job Objects, `Ctrl+Alt+Esc`, WinRT Toast, Credential Manager).

---

## 2. Canonical Dev, Build & Verification Commands

- `pnpm install` — Install workspace deps (`Node.js >= 22.23.0`, `pnpm 10+`).
- `pnpm driver:build` — Debug build of Rust `blackveil-driver.exe` (`drivers/Cargo.toml`).
- `pnpm build` — Release `blackveil-driver.exe` + `tsdown` packages + `vite build` *(required when changing `package.json` `exports`, `tsdown`, `web/`, or `drivers/`)*.
- `pnpm dev` — Isolated dev daemon (`127.0.0.1:4243`, `.blackveil-dev`) + Vite HMR (`127.0.0.1:5173`).
- `pnpm check` — **Pre-PR gate:** `tsc -b` + `biome` + `cargo fmt --check` + `cargo clippy -- -D warnings` + `vitest run` + `cargo test`.
- `pnpm test:security` — Run all 7 offline red-team suites (`tests/security/`).
- `pnpm test:e2e` — Headless system Edge/Chrome Playwright E2E suite (`127.0.0.1:0`).
- `pnpm test:desktop` — Opt-in local Windows 11 interactive desktop suite (`RegisterHotKey`, WGC/OCR, live UIA, `CURSOR_HANDOFF`).

---

## 3. Hard Engineering & Security Bans (Fail-Closed)

- **Runtime & Toolchain:**
  - Pure ESM on `Node.js >= 22.23.0` + `pnpm 10+` (**never** use `corepack`).
  - Zero new runtime npm or Cargo dependencies without explicit human approval.
- **Rust Sidecar (`drivers/`):**
  - No `node-pty` and **no `tokio`** in `blackveil-driver` (5 dedicated `std::thread` OS threads + `crossbeam-channel`).
  - **Zero `println!`** on `stdout` (NDJSON JSON-RPC 2.0 only; `tracing` JSONL on `stderr`).
  - Mandatory `// SAFETY:` invariant comment on every `unsafe` block; **zero Win32 types** (`HWND`, `HRESULT`, `PWSTR`) in `drivers/common/`.
- **Perimeter & Secrets:**
  - Bind strictly to `127.0.0.1` (**never** `0.0.0.0`, no `BLACKVEIL_HOST`, zero CORS headers).
  - Zero plaintext secrets in code/configs/logs (`cred://blackveil/...` or `${ENV_VAR}` only; every sink passes `@blackveil/core/redaction`).
  - Never weaken default hard blacklists or Tier-3 `Approve Once` floors.
- **Database (`brain.db`):**
  - Single-writer `blackveild` with `BEGIN IMMEDIATE` transactions and **keyset pagination only** (zero `OFFSET`).
  - Forward-only numbered migrations (`000N_*.sql`); never mutate applied migrations.
- **Web Control Center (`web/`):**
  - Tactical Obsidian OKLCH semantic tokens only (`#090B0E`–`#1D232E`); **zero** raw hex/Tailwind rainbow palettes, purple/cyan neon gradients, glassmorphism, or emojis in chrome.
  - No `@xyflow/react` or `diff2html`; enforce the `350 ms` chord-arming guard on Tier-3 approvals.
- **Isolation & Testing:**
  - Never touch `%USERPROFILE%\.blackveil` or port `4242` in dev/tests (allocate `127.0.0.1:0` + isolated temp `BLACKVEIL_HOME`).
  - **Never** use arbitrary `waitForTimeout` sleeps in Playwright E2E specs.

---

## 4. PR Cadence, Sensitive-Path Review & Same-PR Doc Sync

- **One Vertical Slice per PR:** Use scoped Conventional Commits (`feat(policy): ...`, `fix(driver): ...`, `sec(redaction): ...`).
- **Sensitive-Path Human Review:** Explicitly flag any edit touching `packages/core/src/policy/`, `packages/core/src/redaction/`, `packages/daemon/src/auth/`, `drivers/windows/`, or `web/` Design System tokens for line-by-line human review.
- **Zero Doc Drift:** Update the matching `docs/*.md` file in the same PR whenever changing schemas, APIs, IPC methods, MCP tools, or CLI flags.

---

## 5. Spec Lookup Map (`docs/`) — Read Target Spec Before Coding

| Spec | Scope |
| :--- | :--- |
| [docs/Readme.md](./docs/Readme.md) | Vision, stack, repo map, CLI preview |
| [docs/PRD.md](./docs/PRD.md) | User journeys, pillars, NFRs, release gates |
| [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) | 5-package DAG, sidecar IPC, 10-stage pipeline |
| [docs/DESIGN.md](./docs/DESIGN.md) | OKLCH tokens, 5 views, Tier-3 & panic UX |
| [docs/DATABASE.md](./docs/DATABASE.md) | `brain.db` DDL, FTS5/RRF, indexes, migrations |
| [docs/API.md](./docs/API.md) | `/api/v1/*`, `/ws`, Rust JSON-RPC, error codes |
| [docs/AUTHENTICATION_AND_SECURITY.md](./docs/AUTHENTICATION_AND_SECURITY.md) | Threat model, NTFS ACLs, AST shell, redaction |
| [docs/INTEGRATIONS.md](./docs/INTEGRATIONS.md) | `agents.yaml`, CLI/HTTP/CDP adapters, `connect` |
| [docs/MCP_CONNECTION.md](./docs/MCP_CONNECTION.md) | `/mcp`, `mcp-stdio`, 23 tools, profiles, client |
| [docs/SETUP.md](./docs/SETUP.md) | Windows prerequisites, `pnpm` scripts, autostart |
| [docs/PROJECT_IMPLEMENTATION.md](./docs/PROJECT_IMPLEMENTATION.md) | Phases 0–5B, checkpoints, npm OIDC release |
| [docs/FEATURE_DEVELOPMENT.md](./docs/FEATURE_DEVELOPMENT.md) | Playbooks A–D, feature flags, deprecation |
| [docs/TESTING_AND_QA.md](./docs/TESTING_AND_QA.md) | Test pyramid, `90%`/`80%` floors, 7 red-team suites |
| [docs/DEBUGGING.md](./docs/DEBUGGING.md) | JSONL logs, `doctor`, `debug bundle`, runbook |

---

## 6. Managed BLACKVEIL Sync Block

Do not manually edit or duplicate the sync markers below—BLACKVEIL updates only inside these tags.

<!-- BLACKVEIL:START -->
When BLACKVEIL dogfooding is active (Phase 2+), read gitignored `BLACKVEIL.md` for live task, ADR, and file-lock state, and coordinate cross-agent work via `blackveil_*` MCP tools (`blackveil_memory_search`, `blackveil_memory_write`, `blackveil_delegate_task`, `blackveil_trace_status`).
<!-- BLACKVEIL:END -->
