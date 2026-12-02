# BLACKVEIL (`blackveil-os`)

**Local AI Operating System, Multi-Agent Bridge, and Policy-Gated Desktop Control Kernel for Windows.**

BLACKVEIL runs locally on `127.0.0.1` as a unified memory brain, MCP hub, multi-agent orchestrator, and desktop/browser automation kernel—enforcing fail-closed security, NTFS ACL isolation, synchronous secret redaction, and human-in-the-loop approvals across every connected AI tool.

---

## Core Capabilities

- **Unified Local Brain (`brain.db`):** SQLite WAL storage with hybrid `FTS5` + optional `sqlite-vec` RRF search, keyset-only pagination, TTL pruning, and atomic debounced syncing to `BLACKVEIL.md` and `AGENTS.md`.
- **10-Stage Policy Pipeline:** Every tool call passes through panic/local-only checks, canonical path/URL/window resolution, monotonic hard blacklists, `FileLockManager`, Tier-2 pre-mutation shadow snapshots with atomic rollback, and Tier-3 human approvals bound to TOCTOU `action_hash` checks.
- **Multi-Agent Bridge & MCP Server:** Exposes Streamable HTTP `/mcp` and `blackveil mcp-stdio` with profile isolation (`bridge`, `coding`, `operator`, `full`), `BLACKVEIL_CALL_SIG`-signed Git worktree delegation, anti-rug-pull SHA-256 MCP tool schema pinning, and CLI / OpenAI-HTTP / MCP adapters.
- **Rust Desktop Control Kernel (`blackveil-driver.exe`):** Windows Job Object (`KILL_ON_JOB_CLOSE`) process containment, UIA tree inspection/pattern invocation, offline WinRT OCR, and Tier-3 gated `CURSOR_HANDOFF` with `>= 500 ms` arming delay and instant physical mouse/keyboard abort.
- **Isolated CDP Browser Engine:** Dedicated profiles strictly under `BLACKVEIL_HOME/browser_profiles/` (`PROTECTED_DACL`), pre-socket scheme/domain/IDN-homoglyph/Local-Only guards, WebSocket/popup/OOPIF blocking, and `<blackveil_untrusted_data>` nonce-wrapped output tainting.
- **Hardened Web Control Center:** Loopback React + Tailwind CSS v4 UI served with strict CSP and zero CORS, authenticated via 30-second single-use tickets (`blackveil ui`) and RAM-only CSRF tokens over an RFC 6455 `/ws` replay ring. Includes **Command Deck**, **Traces**, **Memory**, **Agents**, and **Safety** views.

---

## Architecture Overview

```text
BLACKVEIL/
├── packages/
│   ├── shared/              # Zod v4 schemas, IDs, API/WS contracts
│   ├── core/                # brain.db, PolicyPipeline, approvals, snapshots, locks, delegation, redaction
│   ├── adapters/            # RustDriverRpcClient, HeadlessCli, OpenAI HTTP, MCP client, BrowserBackend
│   ├── daemon/              # blackveild (Fastify loopback HTTP, /mcp, /ws replay ring, static UI)
│   ├── cli/                 # blackveil CLI entrypoint & diagnostics (blackveil-os)
│   └── driver-win32-x64/    # Packaged Windows Rust driver + SHA256SUMS.txt
├── drivers/
│   ├── common/              # Shared NDJSON JSON-RPC protocol & dispatcher
│   └── windows/             # blackveil-driver.exe (Job Objects, UIA, WinRT OCR, input, secrets, toast)
├── web/                     # Web Control Center (React, Vite, Tailwind CSS v4, Base UI)
├── scripts/                 # Benchmarks (50k FTS5), 10-min idle soak, clean-room npm pack & smoke test
└── docs/                    # Architecture, security model, API, MCP, desktop control, and setup specs
```

---

## Prerequisites

- **OS:** Windows 11 (x64) *(macOS and Linux driver backends planned post-v1.0)*
- **Node.js:** 26 LTS
- **Package Manager:** `pnpm` 12.x
- **Rust Toolchain:** `cargo` / `rustc` (stable MSVC target for building `blackveil-driver.exe`)

---

## Quick Start (From Source)

```powershell
# 1. Install dependencies and build Rust driver, TS packages, and Web Control Center
pnpm install
pnpm build

# 2. Initialize BLACKVEIL_HOME (configs, owner-only NTFS ACLs, brain.db)
node packages/cli/dist/index.js init

# 3. Start the loopback daemon
node packages/cli/dist/index.js up

# 4. Run security & integrity diagnostics
node packages/cli/dist/index.js doctor --security

# 5. Launch the Web Control Center with a 30-second single-use bootstrap ticket
node packages/cli/dist/index.js ui
```

To connect an MCP client over stdio:

```powershell
node packages/cli/dist/index.js mcp-stdio
```

---

## Essential CLI Commands

| Command | Description |
| --- | --- |
| `blackveil init` | Initialize `BLACKVEIL_HOME`, configs, `brain.db`, and owner-only NTFS ACLs |
| `blackveil up` / `blackveil down` | Start or cleanly stop `blackveild` and `blackveil-driver.exe` |
| `blackveil status` | Show daemon status, port, mode (`active` / `panic_halt`), and driver health |
| `blackveil ui [--no-open]` | Mint a 30-second single-use ticket and open the Web Control Center |
| `blackveil doctor --security [--json]` | Run fail-closed ACL, config, DB, CSP/CORS, driver SHA-256, and log redaction checks |
| `blackveil kill` | Trigger immediate Panic Halt (abort handoffs, kill Job Objects, revoke approvals/locks) |
| `blackveil handoff abort` | Abort an active `CURSOR_HANDOFF` session immediately |
| `blackveil policy show` / `local-only` | Inspect active policy or toggle `local_only` mode (respecting `BLACKVEIL_LOCAL_ONLY=1`) |
| `blackveil secret set\|list\|delete` | Manage vault secrets via piped stdin (zero plaintext in args, logs, or HTTP) |
| `blackveil mcp-stdio` | Bridge stdio MCP clients to `http://127.0.0.1:4242/mcp` |
| `blackveil agents` / `traces` / `memory` | Inspect registered agents, delegation traces, and hybrid memory from the CLI |
| `blackveil db rebuild-index` | Rebuild SQLite search indexes |

---

## Security Model Highlights

- **Loopback Only, Zero CORS:** Binds strictly to `127.0.0.1` (never `0.0.0.0`), rejects non-loopback `Host`/`Origin` headers and percent-encoded path bypasses, and strips all CORS headers.
- **Owner-Only NTFS ACLs:** Enforces `PROTECTED_DACL` on `auth.token`, `daemon.json`, and isolated browser profiles, failing closed with `ACL_TAMPERED` on permissive ACEs or symlink/junction escapes.
- **Zero Secret Persistence in Browser Storage:** Web UI tickets are single-use (30s TTL) and scrubbed immediately via `history.replaceState`; CSRF tokens live strictly in RAM (zero `localStorage` / `sessionStorage`).
- **Synchronous Secret Redaction & Taint Escalation:** Vault secrets and `auth.token` are synchronously redacted across `brain.db`, JSONL logs, MCP responses, and `/ws` events. Untrusted web/desktop outputs wrap in `<blackveil_untrusted_data nonce="...">` and taint sessions so subsequent writes escalate to Tier 3.

---

## Verification & Benchmarks

```powershell
pnpm check           # Typecheck (tsc -b), Biome, cargo fmt/clippy, Vitest, and Cargo tests
pnpm bench:fts5      # 50,000-row FTS5 + keyset pagination latency gate (p95 <= 50 ms)
pnpm soak:idle       # 10-minute idle RAM (< 180 MB) & CPU soak check with 0 orphan processes
pnpm release:smoke   # Clean-room npm tarball install & full CLI security smoke test
```

---

## Documentation

- [Setup & Installation](./docs/SETUP.md)
- [Architecture](./docs/ARCHITECTURE.md)
- [Authentication & Security](./docs/AUTHENTICATION_AND_SECURITY.md)
- [HTTP & WebSocket API](./docs/API.md)
- [MCP Connection & Tool Profiles](./docs/MCP_CONNECTION.md)
- [Desktop & Browser Control](./docs/DESKTOP_CONTROL.md)
- [Implementation Roadmap](./docs/PROJECT_IMPLEMENTATION.md)
- [Agent Rules](./AGENTS.md)