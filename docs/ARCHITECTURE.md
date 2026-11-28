# BLACKVEIL (`blackveil-os`) — System Architecture

| Field | Value |
| :--- | :--- |
| **Document Version** | `v1.0-draft` |
| **Status** | Pre-Alpha — Active Architecture |
| **Runtime** | Node.js 22+ LTS (Pure ESM) + Rust Native Sidecar (`blackveil-driver`) + React/Vite |
| **Primary OS** | Windows 11 (64-bit) primary; Windows 10 22H2 (build 19045+) best-effort |
| **License** | Apache-2.0 |
| **Related Docs** | [Readme.md](./Readme.md) · [PRD.md](./PRD.md) · [DATABASE.md](./DATABASE.md) · [API.md](./API.md) · [AUTHENTICATION_AND_SECURITY.md](./AUTHENTICATION_AND_SECURITY.md) · [MCP_CONNECTION.md](./MCP_CONNECTION.md) |

---

## 1. High-Level System Overview

BLACKVEIL is designed as a **User-Session Background Daemon** with a strict security and process boundary between its platform-agnostic TypeScript orchestrator (`blackveild`) and its OS-native Rust sidecar (`blackveil-driver`):

- **Never a Session-0 Windows Service:** Runs in the user's interactive Windows session so it retains direct access to Windows UI Automation (UIA) trees, `Windows.Graphics.Capture`, WinRT Toast notifications, Windows Credential Manager, and the global `Ctrl + Alt + Esc` hardware kill-switch.
- **Zero Exposed Native Ports:** `blackveil-driver` communicates exclusively with `blackveild` over anonymous parent-child `stdin`/`stdout` NDJSON JSON-RPC 2.0 pipes—never listening on TCP ports or named pipes.
- **Fail-Closed Safety Plane:** Every tool call—whether originating from MCP, CLI, or `blackveil_delegate_task`—flows through one deterministic 10-stage policy and execution pipeline before touching the filesystem, browser, terminal, or desktop.
- **Clean Cross-Platform Boundary:** All OS-specific code lives behind 8 Rust traits in `drivers/common/`, enabling future `drivers/macos/` and `drivers/linux/` drop-in replacements without rewriting the core orchestrator.

```mermaid
flowchart TB
    subgraph Clients["Connected AIs & User Interfaces"]
        MCPHttp["MCP Streamable HTTP Clients"]
        MCPStdio["Stdio MCP Clients (via blackveil mcp-stdio)"]
        CLIAgents["Headless CLIs (Claude, Codex, OpenCode, agy)"]
        HTTPModels["Cloud & Local APIs (Ollama, Gemini, Grok, NIM, Muse)"]
        WebUI["Local Web Control Center (http://127.0.0.1:4242)"]
        CLI["blackveil CLI (init, up, connect, kill, approve)"]
    end

    subgraph Daemon["blackveild — Node.js 22+ LTS (@blackveil/daemon)"]
        Fastify["Fastify Server (/ , /api/v1/* , /ws , /mcp)"]
        Pipeline["10-Stage Policy & Execution Pipeline"]
        Core["@blackveil/core (Memory, Sync, Policy, Delegation, Locks, Snapshots, Redaction)"]
        Adapters["@blackveil/adapters (MCP, CLI Runner, OpenAI HTTP, Playwright/CDP, Driver RPC)"]
        EventBus["Typed Internal Event Bus"]
    end

    subgraph Storage["BLACKVEIL_HOME (~/.blackveil/)"]
        BrainDB[("brain.db (SQLite WAL + FTS5 + optional sqlite-vec)")]
        WorkspaceFiles["Workspace AGENTS.md + BLACKVEIL.md"]
        Snapshots["snapshots/ & worktrees/"]
    end

    subgraph Sidecar["blackveil-driver — Rust Native Sidecar (drivers/windows/)"]
        StdinThread["stdin Reader Thread (EOF -> Kill All)"]
        StdoutThread["stdout Writer Thread (NDJSON Events & Replies)"]
        HotkeyThread["Win32 Message-Pump Thread (Ctrl+Alt+Esc -> TerminateJobObject)"]
        MtaThread["COM MTA Worker Thread (UIA, WGC, Windows.Media.Ocr)"]
        ToastThread["WinRT Toast Worker Thread"]
        WinCred["Windows Credential Manager (SecretStoreBackend)"]
    end

    MCPHttp --> Fastify
    MCPStdio --> Fastify
    WebUI <--> Fastify
    CLI --> Fastify

    Fastify --> Pipeline
    Pipeline --> Core
    Pipeline --> Adapters
    Core <--> EventBus
    Adapters <--> EventBus
    EventBus --> Fastify

    Core --> BrainDB
    Core --> WorkspaceFiles
    Core --> Snapshots

    Adapters <--> HTTPModels
    Adapters <-- "Anonymous stdin/stdout NDJSON JSON-RPC 2.0" --> StdinThread
    StdoutThread -- "NDJSON Responses & Events" --> Adapters
    HotkeyThread -. "Direct Arc TerminateJobObject" .-> CLIAgents
    Adapters --> CLIAgents
```

---

## 2. Monorepo Tooling & Package Architecture

### 2.1 Monorepo & Build Tooling
- **Package Manager & Workspaces:** `pnpm` workspaces (`pnpm-workspace.yaml` covering `packages/*` and `web/`) using the `workspace:*` protocol and strict `node_modules` isolation on **Node.js 22+ LTS** (pure ESM throughout).
- **TypeScript Compilation:** TypeScript Project References (`composite: true`, solution-style root `tsconfig.json`, strict `exports` in every `package.json`) for fast incremental IDE/type checking.
- **Bundling & Formatting:**
  - `tsdown` (Rolldown/Oxc-based ESM bundler) for Node/CLI packages.
  - `Vite` for `web/` (React + TypeScript Control Center).
  - `Biome` for unified linting and formatting.
- **Task Orchestration:** Plain `pnpm -r` / `--filter` scripts in v1 (deferring Turborepo unless CI build times later warrant remote/local caching); `Cargo` manages the native Rust workspace independently under `drivers/`.

### 2.2 Five-Package One-Way DAG (`packages/`)
```text
Dependency flow (strictly acyclic):
  @blackveil/shared  ◄─── web/ (React Control Center, browser-safe only)
         ▲
         ├── @blackveil/core      (memory, sync, policy, delegation, locks, snapshots, redaction)
         ├── @blackveil/adapters  (mcp, cli-runner, openai-http, browser-cdp, rust-driver-rpc)
         ▼
  @blackveil/daemon               (blackveild runtime, event bus, 127.0.0.1:4242 HTTP/WS/MCP, supervision)
         ▲
  @blackveil/cli                  (blackveil CLI & published blackveil-os package entrypoint)
```

| Package | Responsibility | Constraints |
| :--- | :--- | :--- |
| **`@blackveil/shared`** | Canonical TypeScript types, **Zod v4** validation schemas, REST/WS event contracts, risk-tier enums, and structured error codes | 100% browser-safe; zero Node-only APIs (`fs`, `child_process`, etc.) |
| **`@blackveil/core`** | Platform-agnostic domain logic split into `memory/`, `sync/`, `policy/`, `delegation/`, `locks/`, `snapshots/`, and `redaction/` | No direct HTTP/MCP transport or OS driver bindings; receives interfaces/adapters |
| **`@blackveil/adapters`** | External protocol & driver implementations (`mcp/`, `cli-runner/`, `openai-http/`, `browser-cdp/`, `rust-driver-rpc/`) | Implements `@blackveil/core` adapter interfaces |
| **`@blackveil/daemon`** | Composition root for `blackveild`; wires `core` + `adapters` over a typed event bus, hosts `127.0.0.1:4242` HTTP/WS/MCP + built `web/` assets, manages `blackveil-driver` supervision & crash recovery | Sole writer to `brain.db` |
| **`@blackveil/cli`** | Thin CLI (`blackveil`) communicating with `blackveild` over local loopback HTTP; acts as the published `blackveil-os` package entrypoint | Bundles `blackveil mcp-stdio` shim |

---

## 3. Process Topology, IPC & Single-Instance Lifecycle

### 3.1 `blackveild` (Node) ↔ `blackveil-driver` (Rust Sidecar) IPC
- **Transport:** Newline-delimited JSON-RPC 2.0 (NDJSON) over anonymous parent-child `stdin`/`stdout` pipes. Zero TCP ports or Windows named pipes are exposed by the driver, preventing external access and preserving 100% IPC portability for future macOS/Linux drivers.
- **Stream Separation:**
  - `stdout` is strictly reserved for UTF-8 JSON-RPC 2.0 frames.
  - `stderr` is strictly reserved for structured Rust JSONL logs, ingested by `blackveild` into `~/.blackveil/logs/` so diagnostic output never corrupts protocol framing.
- **Heartbeat & Bidirectional Crash Detection:**
  - `blackveild` sends `driver.ping` every **`5 s`**. **3 consecutive misses (`15 s`)** trigger fail-closed denial of in-flight kernel calls and bounded exponential-backoff restart (max **3 restarts in 60s** before entering **Safe/Memory-Only Mode** and alerting the user).
  - If `blackveild` crashes unexpectedly, `blackveil-driver` immediately receives **`EOF` on `stdin`**, triggering instant `ProcessSupervisor::kill_all()` and `InputBackend::reset_modifier_keys()` before exiting cleanly.
- **Large Capture Payloads:** On-demand `Windows.Media.Ocr` executes in-process inside `blackveil-driver` (returning lightweight JSON text + bounding boxes). When an opt-in VLM needs pixels, the driver writes an ephemeral cropped PNG to owner-ACL-locked `~/.blackveil/tmp/` (deleted immediately post-inference) and passes only the file path + SHA-256 over JSON-RPC.

### 3.2 `blackveil` CLI & `blackveil mcp-stdio` ↔ `blackveild` IPC
- **Unified Loopback Server:** `blackveild` binds HTTP/1.1 + WebSocket + MCP Streamable HTTP strictly to **`127.0.0.1:4242`** (configurable via `--port`):
  - `/` & `/api/v1/*` & `/ws` — Web Control Center SPA, REST endpoints, and live WebSocket telemetry.
  - `/api/v1/*` — `blackveil` CLI commands (`status`, `down`, `kill`, `approve`, `doctor`).
  - `/mcp` — Native MCP Streamable HTTP endpoint.
- **`blackveil mcp-stdio` Shim:** Stdio-only MCP clients (e.g., Claude Code, Antigravity, Codex CLI) spawn `blackveil mcp-stdio`, an ultra-thin shim forwarding `stdin`/`stdout` JSON-RPC frames over loopback HTTP/SSE to `http://127.0.0.1:<port>/mcp`. All connected AIs share one live daemon and one `brain.db` connection.
- **Discovery & Session Auth Files:** On startup, `blackveild` atomically writes `~/.blackveil/daemon.json` (`pid`, `instance_id`, `port`, `version`, `started_at`, `token_path`) and rotates a per-session 256-bit random bearer secret in `~/.blackveil/auth.token` (protected with owner-only NTFS ACLs). All HTTP/WS endpoints enforce bearer auth + strict `Host`/`Origin` validation to block DNS rebinding.

### 3.3 Single-Instance Enforcement (`blackveil up`)
1. **Live Health Probe:** `blackveil up` checks `~/.blackveil/daemon.json` (if present) and sends an authenticated `GET http://127.0.0.1:<port>/api/v1/health` verifying `pid` and `instance_id`. If a live matching `blackveild` responds healthy, `blackveil up` prints the active PID/port and exits `0` cleanly.
2. **Exclusive OS File Lock:** Otherwise, `blackveild` acquires an OS-level exclusive lock on `~/.blackveil/daemon.lock` held for its entire lifetime (automatically released by the Windows/POSIX kernel even on `taskkill /F`).
3. **Recovery & Bind:** Cleans stale discovery metadata, runs startup crash reconciliation on `brain.db`, binds `127.0.0.1:4242` (failing with an actionable error if another process owns the port), spawns `blackveil-driver`, and atomically writes fresh `daemon.json` and `auth.token`.

---

## 4. Core Daemon (`blackveild`) Stack & Libraries

| Concern | Package / Choice | Rationale |
| :--- | :--- | :--- |
| **HTTP / WS / Static** | `Fastify` + `@fastify/websocket` + `@fastify/static` | Native Pino integration, clean graceful-shutdown lifecycle hooks, zero-friction SPA serving for `web/` |
| **MCP SDK (v2 Split)** | `@modelcontextprotocol/server`, `@modelcontextprotocol/client`, `@modelcontextprotocol/fastify` | Clean server/client separation, Streamable HTTP + stdio support, built-in localhost `Host`-header DNS-rebinding middleware, ready for MCP Tasks & Apps |
| **SQLite Engine** | `better-sqlite3` (behind `DatabaseAdapter` interface) + optional `sqlite-vec` | Consistent synchronous performance across Node 22+ LTS, first-class `.transaction()` / `.backup()`, reliable `loadExtension()` for `sqlite-vec` |
| **Validation** | `zod` (v4) in `@blackveil/shared` | Single source of truth for REST/WS contracts, `agents.yaml` / `policy.yaml` / `config.yaml`, sidecar JSON-RPC frames, and MCP tool schemas |
| **Logging** | `pino` + `pino-roll` | Rotating JSONL logs in `~/.blackveil/logs/` combining built-in field redaction with our custom secret-pattern/entropy filter |
| **Browser Control** | `playwright-core` | Zero bundled browser downloads; drives system Edge/Chrome for `~/.blackveil/browser-profile` and opt-in `connectOverCDP()` live attach |
| **Utilities** | `yaml`, `commander` | Config parsing (`agents.yaml`, `policy.yaml`, `config.yaml`) and CLI command parsing (`@blackveil/cli`). *(Note: `node-pty` is intentionally omitted—process spawning and optional ConPTY live in Rust `blackveil-driver`.)* |

---

## 5. Rust Native Sidecar (`drivers/common` & `drivers/windows`)

### 5.1 Platform-Agnostic Traits (`drivers/common/`)
`drivers/common/` contains the shared NDJSON JSON-RPC 2.0 dispatcher, framing, and **8 OS Abstraction Traits**, so `drivers/windows/` (v1) and future `drivers/macos/` and `drivers/linux/` crates share 100% of the protocol layer:

| Trait | Responsibility (Windows v1 Implementation) |
| :--- | :--- |
| **`UiAutomationBackend`** | Enumerate windows (process/title metadata for blacklist verification), inspect Accessibility Trees, invoke background-first UIA patterns (`Invoke`, `Value`, `Toggle`, `SelectionItem`, `Scroll`) |
| **`InputBackend`** | Gated Tier-3 foreground `SendInput` under Cursor Handoff Lock + unconditional `reset_modifier_keys()` during kill-switch/crash recovery so `Ctrl`/`Alt`/`Shift` never stick |
| **`ScreenCaptureBackend`** | On-demand, HWND-scoped capture via `Windows.Graphics.Capture` (supports occluded non-minimized windows; never continuous recording) |
| **`OcrBackend`** | Local in-process OCR via `Windows.Media.Ocr` returning structured text + bounding boxes; ephemeral owner-ACL PNG handoff to `~/.blackveil/tmp/` only for opt-in VLM calls |
| **`ProcessSupervisor`** | Spawn & track child process trees inside non-inheritable Windows Job Objects (`CREATE_SUSPENDED` → attach `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` → `ResumeThread`), supporting `kill_job(id)` and `kill_all()` |
| **`HotkeyWatchdog`** | Global `Ctrl + Alt + Esc` (or configured fallback) registration via `RegisterHotKey`, conflict detection, and direct emergency halt trigger |
| **`NotificationBackend`** | Native WinRT Toast notifications for Tier-3 approvals carrying only an opaque `approval_id` + quick `Deny` / `Inspect` actions |
| **`SecretStoreBackend`** | `get`, `set`, `delete`, `list_keys` via Win32 Windows Credential Manager (`CredReadW`, `CredWriteW`, `CredDeleteW`, `CredEnumerateW` with `CRED_TYPE_GENERIC` under `blackveil/` prefix) |

### 5.2 Windows Threading Model (Zero `tokio` Overhead)
`blackveil-driver` intentionally avoids `tokio` to stay well under the `< 30 MB` idle RAM budget, keep binary size compact, and avoid work-stealing conflicts with Win32 message loops and COM apartments. It uses **5 dedicated `std::thread` OS threads** wired via bounded `crossbeam-channel` queues:

1. **`stdin` Reader Thread:** Parses NDJSON JSON-RPC 2.0 requests and dispatches into bounded worker channels. On `stdin` `EOF`, immediately runs `ProcessSupervisor::kill_all()` + `InputBackend::reset_modifier_keys()` before exiting.
2. **`stdout` Writer Thread:** Sole owner of `stdout` (`BufWriter`), serializing JSON-RPC responses and unsolicited events (`driver.kill_triggered`, `driver.toast_action`, `driver.job_exited`, `driver.proc_output`) with zero frame interleaving.
3. **Dedicated Win32 Message-Pump Thread (Priority Kill-Switch):** Runs a native `GetMessageW` loop owning `RegisterHotKey`. Holds a direct `Arc` reference to `ProcessSupervisor` and `InputBackend` so `WM_HOTKEY` executes `TerminateJobObject` + modifier-key reset directly in-thread—bypassing busy worker queues for **`< 250 ms`** kill latency—and emits `driver.kill_triggered`.
4. **Dedicated COM MTA Worker Thread (`COINIT_MULTITHREADED`):** Runs `UiAutomationBackend`, `ScreenCaptureBackend`, and `OcrBackend` (following Microsoft's recommendation of MTA for non-UI UIA client threads to avoid message-pump deadlocks and cleanly drive WinRT `IAsyncOperation::get()`).
5. **Dedicated Toast/Notification Worker Thread:** Dispatches WinRT Toast XML notifications and forwards user `Deny`/`Inspect` activations back to `blackveild` over `stdout`.

**Core Rust Crates:** `windows` (`windows-rs` Win32 + WinRT), `serde` + `serde_json`, `crossbeam-channel`, `tracing` + `tracing-subscriber` (JSONL to `stderr`), `thiserror`.

---

## 6. Deterministic 10-Stage Policy & Execution Pipeline

Every tool invocation enters `blackveild` through one unified middleware pipeline. File locks are **never** held while waiting on human Tier-3 approval, a fast TOCTOU re-check runs immediately after approval resumes, and the `finally` audit block executes unconditionally even on denied/aborted calls.

```mermaid
flowchart TD
    S1["1. Daemon State, Auth & CallContext Pre-Check"] --> S2["2. Zod v4 Schema Validation"]
    S2 --> S3["3. Target Canonicalization (Symlinks, HWND, URL)"]
    S3 --> S4["4. Hard Blacklist & Workspace Scope Check"]
    S4 --> S5["5. 3-Tier Policy Classifier (Tier 1 / 2 / 3)"]
    S5 -->|Tier 3| S6["6. Tier-3 Approval Queue + Toast (Zero Locks Held)"]
    S6 -->|Approved| TOCTOU["Fast TOCTOU Re-Check (Stages 1, 3, 4)"]
    S5 -->|Tier 1 or 2| S7["7. File Lease Lock + Pre-Mutation Snapshot"]
    TOCTOU --> S7
    S7 --> S8["8. Executor Dispatch (FS, Job Object, CDP, UIA, OCR, Delegate)"]
    S8 --> S9["9. Secret Redaction Filter & Untrusted Provenance Tagging"]
    S9 --> S10["10. Guaranteed finally: Audit Commit, Budget Settle, Sync, WS Broadcast, Lock Release"]
    S1 -.->|Deny / Panic| S10
    S4 -.->|Blocked| S10
    S6 -.->|Timeout / Deny| S10
    TOCTOU -.->|Drift Detected| S10
```

### Phase A — Stateless Validation, Policy & Human Consent (Zero Locks Held)
1. **Daemon State, Caller Auth & `CallContext` Pre-Check:** Fast-fail if panic halt or Local-Only cloud block is active; authenticate bearer token/session; validate `CallContext` (`trace_id`, `parent_span_id`, cycle/depth/fan-out limits); pre-check and reserve token/USD budget.
2. **Zod Input Schema Validation:** Parse and validate arguments against `@blackveil/shared` Zod v4 schemas (reject malformed/unknown fields early).
3. **Target Canonicalization:** Resolve Windows symlinks, NTFS junctions, and `..` traversal; resolve `HWND` → process name/PID/window title via `blackveil-driver`; normalize URLs → canonical origin/domain.
4. **Hard Blacklist & Workspace Scope Check:** Unconditional fail-closed deny on any default/user blacklisted path, window/process, or domain, any path inside `BLACKVEIL_HOME` (self-protection), or any target outside the caller's delegated workspace scope.
5. **3-Tier Policy Classifier:** Evaluate `policy.yaml`, workspace rules, agent `trust_level`, and immutable safety invariants to classify as **Tier 1**, **Tier 2**, or **Tier 3**.
6. **Tier-3 Approval Gate (If Tier 3 — Zero Locks Held):** Enqueue the card in `localhost:4242`, dispatch a WinRT Toast (opaque `approval_id` only), and wait fail-closed (5 min default or immediate revoke on `Ctrl + Alt + Esc`). Upon approval, immediately re-run a fast **TOCTOU check** (Stages 1 state + Stages 3–4 canonicalization/blacklist) so symlinks, target windows, or panic state cannot drift during the human wait.

### Phase B — Atomic Execution Transaction & Guaranteed `finally`
7. **File Lease Lock & Pre-Mutation Snapshot:** Acquire daemon-enforced file/glob lease locks (shared read / exclusive write; fast-fail with structured `LOCK_CONFLICT`). For all mutating actions (Tier 2 and mutating Tier 3), capture the pre-change shadow-copy snapshot into `~/.blackveil/snapshots/<trace_short_id>/<span_short_id>/` *while holding the exclusive lock* to eliminate snapshot-to-write races.
8. **Executor Dispatch:** Route the approved, locked call to the concrete executor (Scoped FS, Rust Job Object shell/CLI, Playwright/CDP, Rust UIA/OCR/gated `SendInput`, `brain.db`, or `blackveil_delegate_task`) with per-task timeout and 90 s idle watchdog.
9. **Output Sanitization & Provenance Tagging:** Run the synchronous **Secret Redaction Filter** across outputs/errors, and wrap external DOM, OCR, shell, and untrusted file payloads in explicit untrusted-data provenance markers.
10. **Guaranteed `finally` (Audit Commit, Budget Settle, Broadcast & Lock Release):** Runs unconditionally for succeeded, denied, blocked, and timed-out calls:
    - Commit the redacted span/action log to `brain.db` and settle actual token/USD spend.
    - Trigger debounced atomic `BLACKVEIL.md` / `AGENTS.md` sync if durable memory changed.
    - Broadcast live span/lock/telemetry events over WebSocket to `localhost:4242`.
    - Unconditionally release acquired lease locks and clean up any ephemeral `~/.blackveil/tmp/` files.

---

## 7. Delegation Engine, Adapters & Git Worktree Manager

### 7.1 Unified `AgentAdapter` Interface (`@blackveil/adapters`)
All adapters implement:
- `invoke(task, callCtx, signal, onEvent)` — honors `AbortSignal` (task timeout, 90 s idle watchdog, `Ctrl + Alt + Esc`) and streams progress events for `localhost:4242`.
- `healthCheck()` — verifies binary/endpoint reachability and CLI version compatibility (`blackveil doctor` & Agents dashboard).
- `cancel(spanId)` — aborts in-flight HTTP requests or terminates the bound Job Object.

**Three Adapter Classes:**
- **`McpClientAdapter` (`@modelcontextprotocol/client`):** Streamable HTTP or local stdio (local stdio MCP child servers are spawned via `blackveil-driver`'s `ProcessSupervisor` so zero orphaned MCP processes survive a panic halt).
- **`HeadlessCliAdapter`:** Executes headless CLIs (`claude`, `codex`, `opencode`, `agy`) via `blackveil-driver`, passing a scrubbed allowlisted environment, resetting the 90 s idle watchdog on every output chunk, and parsing structured `--json` / NDJSON streams.
- **`OpenAiHttpAdapter`:** Native `fetch` + `AbortSignal` + SSE streaming (`stream_options: { include_usage: true }`) covering Ollama, Gemini, xAI Grok, NVIDIA NIM, and Meta Muse, recording real token/USD spend (with fallback estimation if omitted) and enforcing `Local-Only Mode` blocks before any outbound call.

### 7.2 Zero-Race Windows Job Object Spawning
`blackveil-driver` spawns all child processes directly (unifying `HeadlessCliAdapter`, Terminal executor, and local stdio MCP servers):
1. Calls `CreateProcessW` with **`CREATE_SUSPENDED`**.
2. Attaches the process to a fresh non-inheritable Windows Job Object configured with **`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`**.
3. Calls `ResumeThread`—guaranteeing zero child instructions execute outside Job Object containment.
4. **Dual Stream Mode:** Defaults to clean redirected `stdout`/`stderr` pipes (keeping `--json` streams free of ANSI escape codes) and allocates a native Windows ConPTY (`CreatePseudoConsole`) only for presets marked `pty: true` in `agents.yaml`. Streams chunk-capped `driver.proc_output` NDJSON notifications back to `blackveild`.

### 7.3 Git Worktree Manager (`@blackveil/core/delegation` — `isolation: "worktree"`)
- **Per-Repo `GitMutex` Queue:** Keyed by canonical `git rev-parse --git-common-dir`, wrapping lock-sensitive Git commands in jittered exponential backoff retry on `.git/index.lock` / `.git/HEAD.lock` contention.
- **Out-of-Repo Isolation Path:** Creates worktrees at `~/.blackveil/worktrees/<ws_hash_10>/<span_short_id>` on temporary branch `blackveil/<span_id>` (from `HEAD`) so IDE indexers and watchers in the main repo never scan duplicate trees. Surfaces a warning in `CallContext` if the main repo has uncommitted changes absent from `HEAD`.
- **Safe Cleanup:** Returns typed diff/ahead-behind summaries for Tier-2/Tier-3 merge review. Clean worktrees are pruned post-merge; dirty worktrees left after failure, timeout, or `Ctrl + Alt + Esc` are **never** auto-deleted and are marked `retained_dirty` in `brain.db` for explicit user inspection or discard.

---

## 8. Memory Engine, Async Embeddings & Atomic Context Sync

### 8.1 Single-Writer SQLite Connection (`brain.db`)
Owned exclusively by `blackveild` via synchronous `better-sqlite3` behind `DatabaseAdapter` with startup pragmas:
- `PRAGMA journal_mode = WAL;`
- `PRAGMA synchronous = NORMAL;` *(configurable to `FULL`)*
- `PRAGMA busy_timeout = 5000;`
- `PRAGMA foreign_keys = ON;`
- `PRAGMA auto_vacuum = INCREMENTAL;`
- `PRAGMA cache_size = -16000;` *(16 MB cap protecting idle RAM budget)*
- `PRAGMA journal_size_limit = 67108864;` *(64 MB WAL cap)*
- `PRAGMA temp_store = MEMORY;`

All writes flow through `MemoryRepository` using the synchronous **Secret Redaction Filter** inside `BEGIN IMMEDIATE` transactions. Only durable memories (ADR, task, summary, preference) are indexed into FTS5 + optional `sqlite-vec`; high-volume `action_logs` stay indexed on structured columns (`trace_id`, `workspace_id`, `created_at`) to keep FTS5 `< 25 ms` p95.

### 8.2 Non-Blocking SQLite-Backed Embedding Worker Queue
- Durable writes commit immediately to `memories` + FTS5 and upsert `(memory_id, content_hash, status='pending')` into `embedding_jobs` so pending work survives restarts or Ollama downtime.
- A throttled background worker (concurrency `1–2`, exponential backoff) processes jobs out-of-band:
  - **Ollama:** Async HTTP `fetch`.
  - **Optional Local ONNX:** Lazy-spawned Node `worker_threads` worker (never blocking the main event loop), auto-terminating after a 5-minute idle timeout to preserve the `< 180 MB` idle RAM target.
- **Stale & Model-Drift Guards:** Verifies `content_hash` matches the latest row before upserting into `sqlite-vec`. `brain_meta` tracks `(embed_provider, embed_model, embed_dim)`; switching embedding models recreates the `vec0` table and re-enqueues durable memories in the background while FTS5 serves queries with zero downtime. Search merges FTS5 + `sqlite-vec` via Reciprocal Rank Fusion (RRF), gracefully falling back to FTS5 when vectors are absent.

### 8.3 Debounced Windows-Safe Atomic Context Syncer
- Subscribes to durable memory, task-state, and active-lock events on the internal event bus.
- Coalesces per workspace with a **`750 ms` debounce** (`3,000 ms` `maxWait`) and a per-workspace single-flight lock.
- Checks a deterministic SHA-256 content hash before touching disk (no-op if unchanged) and enforces the **`~8 KB` cap** on `BLACKVEIL.md` (prioritizing active task → active locks → pinned ADRs → recent summaries).
- For `AGENTS.md`, re-reads the live file right before patching strictly inside `<!-- BLACKVEIL:START --> ... <!-- BLACKVEIL:END -->`, preserves line endings (`CRLF` vs. `LF`), and skips safely with a warning if markers are missing or malformed.
- **Windows Atomic Commit:** Writes to a same-directory temp file (e.g., `.BLACKVEIL.md.<pid>.tmp`), flushes, and calls `fs.rename()` wrapped in a 5-attempt (`50–300 ms`) retry backoff for transient Windows `EPERM`/`EBUSY` locks from IDEs or Windows Defender—unlinking the temp file on failure.

### 8.4 Chunked Background Pruning Scheduler
Runs on clean startup (post-crash recovery) and hourly: deletes expired `ttl` records, 30-day / 500 MB rolling logs/traces, and 7-day / 2 GB unpinned snapshots in **500-row batches** yielding via `setImmediate()` so WebSockets and Tier-3 approvals never stall, finishing with `PRAGMA incremental_vacuum(200)` and `PRAGMA wal_checkpoint(PASSIVE)` (reserving blocking `PRAGMA wal_checkpoint(TRUNCATE)` for graceful shutdown).

---

## 9. Runtime Data Directory (`~/.blackveil/`), Path Hardening & BYOK Secrets

### 9.1 `BLACKVEIL_HOME` Directory Layout
Default location `%USERPROFILE%\.blackveil\` (overrideable via `BLACKVEIL_HOME`):

```text
~/.blackveil/                 # Owner-only NTFS ACL; hard-blacklisted from direct agent access
├── config.yaml               # Daemon port, retention, Local-Only toggle, hotkey, embedder config
├── agents.yaml               # Connected AI registry, capability tags, budgets, presets (secret refs only)
├── policy.yaml               # 3-tier risk rules & user-custom path/window/domain blacklists
├── brain.db                  # SQLite WAL shared memory + FTS5 + optional sqlite-vec (+ -wal / -shm)
├── daemon.lock               # OS-level exclusive single-instance lock
├── daemon.json               # Live discovery metadata (pid, instance_id, port, version, token_path)
├── auth.token                # Per-session 256-bit bearer secret (rotated per boot, owner-only NTFS ACL)
├── snapshots/                # Tier-2 shadow-copy archives (<trace_short_id>/<span_short_id>/)
├── worktrees/                # Out-of-repo Git worktrees (<ws_hash_10>/<span_short_id>/)
├── browser-profile/          # Isolated BLACKVEIL Chromium/Edge CDP profile
├── backups/                  # Pre-migration, manual, and corrupt.<ts> SQLite backups (owner-only NTFS ACL)
├── logs/                     # Rotating redacted JSONL daemon & driver logs (14 days / 100 MB cap)
└── tmp/                      # Ephemeral owner-ACL PNG captures for opt-in VLM (swept on boot)
```

- **Hardening & Self-Protection:** `blackveil init` / `blackveild` applies inheritable owner-only NTFS ACLs across `BLACKVEIL_HOME`, verifies strict owner-only ACLs on `auth.token` and `tmp/` at boot, and includes the entire `BLACKVEIL_HOME` tree in the immutable hard blacklist (exposing `worktrees/<ws_hash_10>/<span_short_id>/` solely as the scoped root for its assigned `span_id`).
- **Windows `MAX_PATH` Safety:** Compact 10–12 char IDs under `snapshots/` and `worktrees/` prevent legacy 260-char path failures. All config updates use atomic same-volume temp-file + retry-backoff rename; `tmp/` is unconditionally swept on startup.

### 9.2 BYOK Secrets Management (`${ENV_VAR}` & `cred://blackveil/<key_name>`)
- **Zero-Plaintext Config Rule:** `agents.yaml` and `config.yaml` accept only `${ENV_VAR}` or `cred://blackveil/<key_name>` references—Zod v4 rejects literal secrets and known key prefixes (`sk-`, `AIza`, `nvapi-`, `xai-`) with an actionable message pointing to `blackveil secret set`.
- **Native OS Storage (`SecretStoreBackend`):** Backed in v1 by Windows Credential Manager (`CRED_TYPE_GENERIC` under `blackveil/`) via `windows-rs`. `blackveil secret set <name>` reads from a masked stdin prompt (or piped stdin) so secrets never enter PowerShell `PSReadLine` history.
- **Scoped In-Memory Injection & Dynamic Redaction:** Resolved secrets stay strictly in `blackveild` memory (never written to disk or sent to `localhost:4242`), are injected strictly per-target into the matching `OpenAiHttpAdapter` header or allowlisted `HeadlessCliAdapter` child env, and are dynamically registered into the synchronous **Secret Redaction Filter** so echoed keys are deterministically masked before reaching `brain.db`, JSONL logs, `BLACKVEIL.md`, or WebSocket streams.
