# BLACKVEIL (`blackveil-os`) — Product Requirements Document (PRD)

| Field | Value |
| :--- | :--- |
| **Document Version** | `v1.0-draft` |
| **Status** | Pre-Alpha — Active Architecture |
| **Target Release** | `v0.1.0-dev` (Phase 1) → `v1.0` |
| **Primary Platform** | Windows 11 (64-bit) primary; Windows 10 22H2 (build 19045+) best-effort |
| **License** | Apache-2.0 |
| **Related Docs** | [Readme.md](./Readme.md) · [ARCHITECTURE.md](./ARCHITECTURE.md) · [DATABASE.md](./DATABASE.md) · [API.md](./API.md) · [AUTHENTICATION_AND_SECURITY.md](./AUTHENTICATION_AND_SECURITY.md) |

---

## 1. Executive Summary & Problem Statement

### 1.1 Problem Statement
AI-native developers and Windows power users increasingly rely on multiple specialized AI CLIs, IDE agents, local models, and cloud APIs (`Antigravity`, `Claude Code`, `Codex CLI`, `Gemini`, `OpenCode`, `Ollama`, `Grok`, `NVIDIA NIM`, `Meta Muse`). Today, this workflow is fragmented across two broken extremes:

1. **Stateless MCP Routers:** Forward tool calls without maintaining shared memory, task state, file-conflict locks, or cross-agent call governance.
2. **Single-Model Computer-Use Agents:** Trap users inside a single vendor model and hijack the mouse and keyboard during execution.

Switching between tools causes context loss and manual copy-pasting; letting multiple agents touch the same workspace causes file collisions and runaway loops; and letting an AI control the desktop lacks a unified, OS-enforced safety boundary.

### 1.2 Product Vision
**BLACKVEIL is a local-first AI operating layer that gives every AI model, CLI, and coding tool one shared memory, cross-agent delegation, and safe, background-first control over your entire desktop.**

### 1.3 Target Users & v1 Scope
- **Primary (Core v1 Users):** Solo AI-native developers and Windows power users juggling multiple AI CLIs, IDEs, and local/cloud models daily who want shared persistent memory, seamless cross-agent delegation, and safe desktop control without manual copy-pasting or context loss.
- **Secondary (Early Adopters):** Indie builders and local automation engineers building multi-agent workflows that extend beyond the terminal into browsers and native desktop apps with local-first privacy, strict risk gates, and zero cloud lock-in.
- **Explicitly Out of Scope for v1:** Multi-user teams, enterprise RBAC, and cloud-hosted shared workspaces. v1 is strictly single-user, single-machine, and local-first.

---

## 2. Core User Journeys (v1 "Full Loop")

v1 must deliver five end-to-end journeys mapping 1-to-1 across all four pillars plus failure recovery:

| # | Journey | End-to-End Flow |
| :---: | :--- | :--- |
| **J1** | **Zero-Friction Onboarding & Multi-AI Wiring** | User installs via `npm i -g blackveil-os`, runs `blackveil init` and `blackveil up`, wires 2+ Tier-1 AIs via `blackveil connect <agent>`, and verifies all subsystems green via `blackveil doctor` in `< 5 minutes`. |
| **J2** | **Zero-Loss Tool Switching** | Agent A (e.g., Antigravity or Claude Code) records an architectural decision and task state into `brain.db`. `BLACKVEIL.md` and `AGENTS.md` auto-sync atomically. User switches to Agent B (e.g., Codex CLI or Ollama), which reads the exact live state without manual re-prompting. |
| **J3** | **Guarded Cross-Agent Delegation** | A primary agent invokes `blackveil_delegate_task` to hand a subtask to a specialized teammate (by explicit agent name or capability tag) with narrowed workspace scope, daemon-enforced file lease locks (or optional Git worktree isolation), and loop/depth/budget guards. |
| **J4** | **Background-First Desktop & Browser Task** | An agent executes a multi-surface workflow following the strict Escalation Ladder (Terminal/FS → isolated CDP browser → background Windows UIA patterns → on-demand `Windows.Media.Ocr`), leaving the user's cursor untouched—and pausing at a Tier-3 **Cursor Handoff Lock** if foreground `SendInput` is ever required. |
| **J5** | **Emergency Halt, Audit & Rollback** | Mid-run, the user presses `Ctrl + Alt + Esc` (or clicks the Control Center Panic button / runs `blackveil kill`). `blackveil-driver` terminates all active agent Windows Job Objects in `< 250 ms`, revokes pending approvals, releases locks, and lets the user inspect the call tree and restore a Tier-2 shadow-copy snapshot in `localhost:4242`. |

---

## 3. Functional Requirements

### 3.1 Pillar 1: Unified Shared Memory (`brain.db` & Context Sync)

#### 3.1.1 Two-Tier Memory Scoping & Typed Records
- **Global Scope:** User preferences, coding style, machine environment facts, and cross-project agent routing preferences.
- **Workspace Scope (keyed by canonical repo/workspace root):**
  1. **Architectural Decision Records (`ADR`)** *(also holds pinned architectural constraints)*
  2. **Active Task / Session State (`task`)**
  3. **File / Module Summaries (`summary`)** *(known bugs/constraints are stored as tagged `ADR` or `summary` records)*
  4. **Workspace Preferences (`preference`)**
  - *(Note: High-volume append-only action/audit logs live in the separate `action_logs` ledger table in `brain.db` rather than the `memories` table.)*
- **Mandatory Record Metadata:** Every record stores `source_agent`, `created_at`, `updated_at`, `pinned` (boolean; pinned records are never auto-pruned), and optional `ttl` for short-lived task context.

#### 3.1.2 Search & Retrieval
- **Default Mode (Zero Setup):** SQLite **FTS5 (BM25)** keyword search combined with structured filters (`scope`, `type`, `pinned`, `source_agent`, recency). Fast and exact on symbol/file names with zero model downloads.
- **Optional Hybrid Mode (v1-Ready):** Store embeddings in **`sqlite-vec`** and combine FTS5 + vector similarity via **Reciprocal Rank Fusion (RRF)**. Embeddings are computed asynchronously via Ollama (or an optional local ONNX provider) when configured; if no embedder is enabled, search gracefully falls back to FTS5 with zero errors.

#### 3.1.3 Context File Auto-Sync (`AGENTS.md` & `BLACKVEIL.md`)
- **Split Roles (Respecting Agent Context Budgets):**
  - **`AGENTS.md` (Compact & Git-Friendly):** Holds permanent repository conventions plus a bounded managed block (`<!-- BLACKVEIL:START --> ... <!-- BLACKVEIL:END -->`) instructing connected AIs to use BLACKVEIL MCP tools and read `BLACKVEIL.md`. Manual user edits outside the managed markers are never touched. Sized to respect tight client limits (e.g., Codex CLI's 32 KiB project-doc budget).
  - **`BLACKVEIL.md` (Live Workspace Snapshot):** Auto-generated workspace state snapshot containing the active task, top pinned ADRs, recent agent actions, and active file locks. Strictly capped at **~8 KB** and `.gitignored` by default to prevent noisy Git diffs.
- **Unidirectional Atomic Sync:** `brain.db` is the sole source of truth. Writes debounce (`500ms–1s`), verify a content hash (no-op if unchanged), and write atomically (temp file + rename) to prevent file-watcher feedback loops.

---

### 3.2 Pillar 2: Universal AI Plug-In & Cross-Delegation

#### 3.2.1 Supported AI Ecosystem
- **Tier-1 (v1 Launch — First-Class `blackveil connect`, Auto-Config & Full Test Coverage):**
  - **Antigravity** (App + `agy` CLI via MCP & CLI)
  - **Claude Code** (MCP + headless CLI)
  - **OpenAI Codex CLI** (MCP + headless CLI)
  - **Gemini** (Google AI / Gemini API worker + Antigravity bridge)
  - **Ollama** (Local OpenAI-compatible worker for offline tasks & local embeddings)
- **Tier-2 (v1 Ready via Built-In `agents.yaml` Templates — Bring Your Own API Key / CLI):**
  - **OpenCode** (headless CLI/server adapter)
  - **Meta Muse** (Muse Spark / Ember via OpenAI-compatible Meta Model API)
  - **xAI Grok** (OpenAI-compatible HTTP adapter)
  - **NVIDIA NIM** (OpenAI-compatible HTTP adapter)

#### 3.2.2 Hybrid `blackveil_delegate_task` Interface
- Unified delegation primitive supporting both:
  - **Explicit Targeting:** `agent: "<id>"` (e.g., `"codex-cli"`) when the caller or user requests a specific tool.
  - **Capability-Based Routing:** `capability: "local-fast" | "deep-code" | "vision" | "cheap-summary"` resolved dynamically via `agents.yaml` tags, live health status, priority, and cost tier (with automatic fallback if the primary agent is offline or rate-limited).
- **Mandatory Scope Narrowing:** Every delegation must declare an explicit `scope` (allowed workspace paths/globs and read/write permissions). Child agents inherit equal or narrower privileges—never broader than the parent span.

#### 3.2.3 Loop, Runaway & Budget Protection
Every delegation carries a `CallContext` envelope (`trace_id`, `parent_span_id`, `call_chain`, `depth`, remaining budget) enforcing hard defaults configurable in `agents.yaml`:
- **Call-Tree Depth & Fan-Out:** Default max depth **3** (hard ceiling **5**), max **3 concurrent** child delegations per parent, and max **15 total spans** per root trace.
- **Deterministic Cycle Detection:** Pre-execution block on `A → B → A` cycles and identical/semantically repeated task loops; optional `max_revisits: 1` for explicit structured review/retry cycles if configured.
- **Timeouts & Hung-CLI Watchdog:** Default **5-minute** per-task timeout (hard ceiling **15 minutes**), plus a **90-second idle/no-output watchdog** to catch hung headless CLIs.
- **Token & USD Budget Caps:** Per-trace token and USD caps (e.g., default `$1.00` or `200k` tokens for cloud APIs, configurable per profile). Warns at **80%** and halts new delegations at **100%** (with an optional Tier-3 prompt to extend the budget). Local models (Ollama) enforce token and time budgets without USD limits.

#### 3.2.4 File-Conflict Protection
- **v1 Default (All Workspaces — Git & Non-Git):** Daemon-enforced file/glob lease locks (shared read locks, exclusive write locks) bound to canonical path + `span_id` + renewable TTL. Conflicting writes are blocked at the Policy/Kernel layer with a structured `LOCK_CONFLICT` response identifying the active lock holder. Locks auto-release immediately on task exit or `Ctrl + Alt + Esc`.
- **Optional Parallel Mode (`isolation: "worktree"` in Git Repos):** Spawns an isolated temporary Git worktree and branch per child agent so concurrent writers cannot corrupt each other's working tree. Serializes Git metadata operations with retry/backoff to prevent `.git/index.lock` collisions, never auto-deletes worktrees containing uncommitted changes, and gates branch merges through Tier-2/Tier-3 review.

---

### 3.3 Pillar 3: Full Desktop Control Kernel

#### 3.3.1 Strict Escalation Ladder
Every desktop action uses the highest-reliability, background-first surface available before stepping down:
1. **Terminal / Filesystem** → 2. **Browser (CDP)** → 3. **Native Windows UIA Patterns** → 4. **On-Demand OCR / VLM** → 5. **Gated Foreground Input**

#### 3.3.2 Control Surface Specifications (v1 Must-Have)
1. **Terminal & Filesystem:**
   - Scoped ConPTY shell execution and atomic file operations (`read`, `write`, `patch`, `list`) inside non-inheritable Windows Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) so child process trees terminate instantaneously on timeout or `Ctrl + Alt + Esc`.
   - Strictly bound to registered workspace roots, sensitive path blacklists, and daemon file-lease locks.
2. **Browser Control via CDP / Playwright:**
   - **Default Mode (Isolated):** Launches and manages an isolated BLACKVEIL Chromium/Edge profile (`~/.blackveil/browser-profile`) over loopback CDP (`127.0.0.1`), running headless or in background tabs so personal cookies stay isolated and the user's cursor is undisturbed.
   - **Opt-In Live Attach:** Allows explicit connection to a running Chrome/Edge session via opt-in remote debugging (`chrome://inspect/#remote-debugging`) or custom profile—gated behind Tier-3 consent and sensitive domain/URL blacklists.
3. **Native Windows Apps via Rust `blackveil-driver`:**
   - **Background-First Default:** Inspects OS Accessibility Trees and executes native UIA Control Patterns (`Invoke`, `Value`, `Toggle`, `SelectionItem`, `Scroll`) directly against target HWNDs without stealing focus or moving the cursor.
   - **Gated Foreground Fallback:** Silent cursor hijacking is strictly forbidden. When UIA patterns are unavailable (Electron, custom canvas, legacy Win32) and foreground `SendInput` is required, BLACKVEIL pauses at a **Tier-3 Cursor Handoff Lock** approval prompt naming the target app and action, shows an active-control indicator while executing, yields immediately upon completion, and aborts on user override or `Ctrl + Alt + Esc`.
4. **Vision / OCR Fallback (Strictly On-Demand):**
   - Never runs continuous screen recording in v1.
   - Triggered only on demand when UIA/CDP fails, strictly after verifying the target window/process is not blacklisted.
   - Captures only the target window (`HWND`) via `Windows.Graphics.Capture` (supporting background/occluded non-minimized windows), runs local offline CPU OCR via `Windows.Media.Ocr`, and supports optional opt-in VLM fallback (local Ollama VLM or cloud Gemini Vision) governed by a privacy policy toggle (`Local Pixels Only` vs. `Allow Cloud VLM` + Tier-3 consent).

---

### 3.4 Pillar 4: 3-Tier Safety Gate, Snapshots & Kill-Switch

#### 3.4.1 3-Tier Risk Classification & Customization
| Tier | Policy Behavior | Concrete v1 Examples |
| :---: | :--- | :--- |
| **Tier 1 (Auto-Run)** | Runs silently in background; logged to `brain.db` | Reading workspace files, `blackveil_memory_search` / `blackveil_memory_write` / `blackveil_memory_list`, `git status/diff/log`, read-only UIA tree inspection, background CDP navigation/DOM read on non-blacklisted domains, read-only shell commands (`ls`, `rg`, `tsc --noEmit`), on-demand local OCR on non-blacklisted windows |
| **Tier 2 (Snapshot + Auto-Run)** | Captures pre-change snapshot first, then executes automatically | Creating/editing/patching files inside registered workspace roots, running local tests/linters/formatters, `git add/commit` on local branches, non-destructive UIA control actions inside allowlisted local dev apps, isolated browser form interaction on localhost/dev domains |
| **Tier 3 (Pause for Human Approval)** | Halts execution until explicit user approval; fail-closed on timeout | Deleting files/directories or editing outside workspace roots, arbitrary/networked/install shell commands (`rm`, `curl \| sh`, `npm install`, `git push --force`), foreground Cursor Handoff Lock (`SendInput`), attaching CDP to a live personal browser, sending external network/email/chat messages, budget extension requests, or any cloud VLM screenshot upload |

- **Customization (`policy.yaml`):** Users can customize rules per workspace, tool, or agent (`trust_level`), subject to a strict safety invariant: rules can freely tighten any action upward (`Tier 1 → 2 → 3`) and relax selected Tier-3 developer commands (e.g., `npm install`) to Tier 2 per workspace, **but can never bypass hard-coded blacklists or auto-approve destructive/system-level actions**.

#### 3.4.2 Tier-2 Unified Shadow-Copy Snapshots & Rollback
- **Unified Shadow-Copy Archive:** Before every Tier-2 file mutation, BLACKVEIL copies affected pre-change files into `~/.blackveil/snapshots/<trace_id>/<span_id>/` with a JSON manifest (canonical paths, SHA-256 hashes, timestamps, permissions). Works identically across Git and non-Git workspaces without touching `git stash` or causing `.git/index.lock` contention.
- **Git-Aware Diffs & One-Click Restore:** In Git repos, snapshots also record `HEAD` metadata so `localhost:4242` displays clean unified diffs and supports one-click per-span or full-trace rollback (restoring exact pre-change file contents and deleting newly created files from that span).
- **Retention:** Defaults to **7 days or 2 GB** total storage (FIFO pruning of oldest unpinned snapshots, with manual pin/purge controls in the Control Center).

#### 3.4.3 Tier-3 Approval UX, Timeouts & Scoped Grants
- **Multi-Channel Prompting:**
  - **Primary (`localhost:4242`):** Live approval queue showing calling agent, full call-tree, exact command/diff/target window, risk rationale, and countdown timer.
  - **Windows Toast Notification (via `blackveil-driver`):** Immediate desktop alert with a quick `Deny` button and an `Inspect & Approve` action that opens the exact card in `localhost:4242`—carrying only an opaque `approval_id` to prevent blind approval of truncated commands.
  - **CLI Fallback:** `blackveil approvals`, `blackveil approve <id>`, and `blackveil deny <id>`.
- **Fail-Closed Timeout:** Auto-denies after **5 minutes** (configurable), returning `APPROVAL_TIMEOUT` to the agent. Triggering `Ctrl + Alt + Esc` immediately revokes all pending approvals.
- **Scoped Grants:** `Deny` (with optional feedback note sent to agent), `Approve Once` (single span/tool call), or `Approve for This Trace` (scoped strictly to the active `trace_id` + exact tool + path/domain pattern, expiring when the root task ends). Permanent "approve all destructive actions" is explicitly disallowed.

#### 3.4.4 Default Hard Blacklists (Read, Write, UIA & Capture Blocked)
- **Sensitive Paths:**
  - Secrets & keys: `**/.env`, `**/.env.*`, `**/*.pem`, `**/*.key`, `**/*.pfx`, `~/.ssh/**`, `~/.aws/**`, `~/.gnupg/**`, `~/.kube/**`, `~/.npmrc`, `~/.pypirc`, `~/.git-credentials`.
  - Browser & OS credential stores: `%LOCALAPPDATA%\Google\Chrome\User Data\**`, `%LOCALAPPDATA%\Microsoft\Edge\User Data\**`, `%LOCALAPPDATA%\BraveSoftware\**`, `%APPDATA%\Mozilla\Firefox\Profiles\**`, `%APPDATA%\Microsoft\Protect\**` (DPAPI keys), Windows Credential Manager.
  - System & self-protection directories: `C:\Windows\**`, `C:\Program Files\**`, `C:\Program Files (x86)\**`, `C:\ProgramData\**` (write/exec blocked), plus BLACKVEIL's own security configs (`~/.blackveil/policy.yaml`, blacklist files) so no agent can tamper with its own guardrails.
- **Sensitive Windows / Processes (Blocked from UIA, Input & Vision/OCR):**
  - Password managers (`1Password`, `Bitwarden`, `KeePass`, `KeePassXC`, `Dashlane`, `Proton Pass`, `LastPass`).
  - OS elevation & security dialogs (`consent.exe` / UAC prompts, Windows Security / Defender, Lock Screen / `LogonUI.exe`, Credential UI).
  - User-customizable window title/process denylist (e.g., private messaging, crypto wallets).
- **Sensitive Domains (Blocked in CDP / Live Browser Attach):**
  - Banking/payment portals, cryptocurrency exchanges/wallets, password manager web vaults, and sensitive account-security/2FA settings pages (user-extensible).

---

### 3.5 Pillar 5: Local Web Control Center (`localhost:4242`)

#### 3.5.1 Persistent Global Chrome
- **Top Status & Panic Bar (Always Visible):** Displays `blackveild` + `blackveil-driver` health, active workspace switcher, pending Tier-3 approval counter, session token/USD burn gauge, active file-lock indicator, and a persistent **Emergency Kill-Switch** button (mirroring `Ctrl + Alt + Esc` with immediate confirmation feedback).

#### 3.5.2 Five v1 Must-Have Views
1. **Command Deck (Home):** Real-time WebSocket stream of active agent actions, current file locks, compact session telemetry, and the prioritized Tier-3 Approval Queue (`Deny`, `Approve Once`, `Approve for This Trace`, countdown timer, diff/command preview).
2. **Delegation Call-Tree & Trace Inspector:** Interactive parent→child DAG/tree of every root task and delegated subtask; click any span to inspect typed I/O, memory reads/writes, errors, retries, latency, per-span token/cost telemetry, and loop/budget guard triggers.
3. **Shared Memory (`brain.db`) & Sync Preview:** Search (FTS5 / hybrid) and filter memories by scope, type, source agent, and pinned status; inline add, edit, pin/unpin, and delete controls; live `BLACKVEIL.md` / `AGENTS.md` Sync Preview with last-sync timestamp.
4. **Connected Agents & Health (`agents.yaml`):** Live registry of all Tier-1 and Tier-2 agents showing transport (MCP, CLI, HTTP), health/reachability status, capability tags, active tasks, quick enable/disable switches, and `agents.yaml` viewer.
5. **Snapshots, Rollback & Safety Policy:** Chronological Tier-2 snapshots grouped by trace/span with unified diffs and one-click per-span or full-trace restore; read-only view of hard-coded blacklists and 3-tier rules, plus add/remove controls for user-custom path/window/domain blacklists and workspace preset selection.

#### 3.5.3 Control Center Features Deferred to v1.1+
Historical telemetry/cost charts & CSV exports, visual drag-and-drop policy rule builder, live browser/desktop preview stream, in-browser interactive prompt/task launcher, trace replay/eval suites, and custom UI plugins (e.g., Antigravity MCP Apps inline widgets).

---

## 4. Non-Functional Requirements (NFRs)

### 4.1 Performance & Resource Overhead
- **Idle Footprint:** `< 180 MB` combined RAM (`< 150 MB` Node daemon + `< 30 MB` Rust sidecar, with lazy on-demand CDP/browser spawning) and `< 1%` average idle CPU (strictly event-driven, no tight polling).
- **`brain.db` Search Latency:** `< 25 ms` p95 for SQLite FTS5 queries over `50k+` rows (`< 150 ms` p95 with optional `sqlite-vec` hybrid reranking enabled).
- **Context Sync Overhead:** Debounced (`500ms–1s`) atomic Markdown regeneration completing in `< 50 ms` per sync.
- **Emergency Kill-Switch (`Ctrl + Alt + Esc`) Latency:** `< 250 ms` from global hotkey press to kernel-level `TerminateJobObject` across all active agent process trees (`< 1 s` total to revoke pending Tier-3 approvals, release file locks, and reset any synthetic input state).

### 4.2 Reliability, Crash Recovery & Watchdog Behavior
- **Kernel-Guaranteed Child Termination:** Every spawned CLI, shell, and browser child runs inside a non-inheritable Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
- **Bidirectional Fail-Closed Supervision:**
  - If `blackveil-driver` crashes, `blackveild` immediately fails closed on all active kernel/Tier-3 actions and restarts the sidecar with bounded exponential backoff (max 3 restarts in 60s before entering Safe/Memory-Only Mode and alerting the user).
  - If `blackveild` crashes, `blackveil-driver` immediately receives `EOF` on `stdin`, runs `ProcessSupervisor::kill_all()`, `InputBackend::reset_modifier_keys()`, and `hotkey.unregister()`, and exits cleanly (preventing zombie driver processes).
- **`brain.db` Durability:** SQLite `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = NORMAL` (optional `FULL` mode in config for power-loss durability), `PRAGMA busy_timeout = 5000`, and graceful WAL checkpointing on shutdown.
- **Clean Startup Recovery:** On every startup, `blackveild` atomically purges stale file lease locks from dead sessions, marks unfinished in-flight spans as `aborted_crash`, revokes expired pending approvals, and reconciles leftover temporary snapshots/worktrees without deleting uncommitted user work.

### 4.3 Privacy & Network Posture
- **Strict Loopback Binding:** Control Center and local HTTP/WS APIs bind exclusively to `127.0.0.1:4242` (never `0.0.0.0`); MCP prefers `stdio` locally.
- **DNS Rebinding & Auth Protection:** Local HTTP/WebSocket endpoints strictly validate exact `Host: 127.0.0.1:<port>` and `Origin: http://127.0.0.1:<port>` headers and require a locally generated auth token.
- **Zero Telemetry / Zero Silent Uploads:** No usage analytics, crash uploads, or background update pings by default. `brain.db`, workspace files, and window captures stay 100% on-device; cloud VLM screenshot uploads require explicit opt-in + Tier-3 consent; an optional `"Local-Only Mode"` toggle blocks all cloud adapters at the daemon layer.

### 4.4 Retention Defaults (User-Configurable)
- **Durable Memories (ADRs, Preferences, File Summaries, Pinned Records):** Kept indefinitely until manually edited or deleted.
- **`brain.db` Action / Audit Logs & Delegation Traces:** `30 days` rolling retention (or `500 MB` soft cap) with automatic background pruning.
- **Structured Daemon Logs (`~/.blackveil/logs/`):** Rotating JSONL files capped at `14 days` or `100 MB` total, with synchronous secret/token redaction before disk write.
- **Tier-2 Rollback Snapshots (`~/.blackveil/snapshots/`):** `7 days` or `2 GB` FIFO cap (pinned snapshots exempt).

---

## 5. Release Boundaries (MoSCoW & Anti-Goals)

### 5.1 Must Have (v1)
- `blackveild` (TypeScript/Node.js) + `blackveil-driver` (Rust Windows sidecar) over strict JSON-RPC/stdio.
- `brain.db` (SQLite WAL + FTS5) + unidirectional `BLACKVEIL.md` / `AGENTS.md` atomic sync.
- MCP + headless CLI + OpenAI-compatible HTTP adapters (Tier-1 auto-connect via `blackveil connect` + Tier-2 `agents.yaml` presets).
- Unified `blackveil_delegate_task` with scope narrowing, loop/depth/budget/90s-idle guards, and enforced file lease locks.
- Escalation Ladder surfaces: ConPTY Terminal/FS, isolated CDP browser, background Windows UIA patterns, on-demand `Windows.Media.Ocr`, and Tier-3 Cursor Handoff Lock for foreground fallback.
- 3-tier safety gate, unified Tier-2 shadow-copy snapshots & rollback, hard blacklists, and `Ctrl + Alt + Esc` / `blackveil kill` Job Object kill-switch.
- 5-view `localhost:4242` Control Center + Persistent Status & Panic Bar.

### 5.2 Should Have (v1 if on schedule, cleanly modularized)
- Optional `sqlite-vec` + RRF hybrid vector search.
- Optional `isolation: "worktree"` Git worktree mode for parallel write delegations.
- Opt-in live Chrome/Edge CDP attach (behind Tier-3 consent & domain blacklists).

### 5.3 Won't Have in v1 — Deferred to v1.1
- Standalone `winget` / Scoop `.exe`/`.msi` installer and native Windows system tray companion app.
- First-class `blackveil connect` installers for Tier-2 AIs (OpenCode, Meta Muse, xAI Grok, NVIDIA NIM), interactive Antigravity MCP Apps inline UI widgets, and browser extension single-tab bridge.
- Control Center historical telemetry charts & CSV exports, visual drag-and-drop policy builder, live desktop/browser preview stream, in-browser prompt launcher, and trace replay/evals.
- Bidirectional Markdown sync (`BLACKVEIL.md → brain.db`), experimental secondary hidden Windows desktop (`CreateDesktopW`), Copilot+ NPU OCR fast-path, and automated PII/secret masking before cloud VLM calls.

### 5.4 Won't Have in v1 — Deferred to v2+
- macOS (`AXUIElement` / `ScreenCaptureKit`) and Linux (`AT-SPI2` / Wayland/X11) native drivers.
- Unattended scheduled/cron agents, background file-watch/webhook triggers, or overnight autonomous loops.
- Full OS/VM virtualization sandboxing (Hyper-V, VM, Windows Sandbox, AppContainer).
- Voice/audio I/O control, mobile/remote companion apps, LAN/WAN remote dashboard access.
- Third-party plugin marketplace, multi-machine encrypted `brain.db` sync, multi-user teams, enterprise RBAC, and cloud workspaces.

### 5.5 Deliberate Anti-Goals (Excluded by Design)
- **No Continuous Screen Recording:** Never run always-on screen capture or rolling screenshot buffers.
- **No Silent Cursor Hijacking:** Never run foreground `SendInput` without an explicit Tier-3 Cursor Handoff Lock.
- **No Permanent Destructive Auto-Approval:** Never allow permanent "approve all destructive actions" or allow agents to edit BLACKVEIL's own `policy.yaml` / blacklists.
- **No Public Network Exposure or Phone-Home:** Never bind `localhost:4242` to `0.0.0.0` by default, run as a Session-0 Windows Service, or send silent telemetry.

---

## 6. Success Metrics & v1 Acceptance Criteria

v1 is ship-ready only when 100% of automated gates pass on a clean **Windows 11 (64-bit)** environment and all 5 Core User Journeys execute end-to-end without manual workarounds.

### Gate 1 — Onboarding & Wiring
- `< 5 minutes` from `npm i -g blackveil-os` → `blackveil init` → `blackveil up` → `blackveil connect` for 2+ Tier-1 AIs to reading a shared memory written by the first tool.
- `blackveil doctor` returns 100% green across Node runtime, `blackveil-driver` IPC, `brain.db` WAL health, Git, CDP browser availability, and global `Ctrl + Alt + Esc` hotkey registration.
- `BLACKVEIL.md` generates cleanly and `AGENTS.md` modifies only content inside `<!-- BLACKVEIL:START --> ... <!-- BLACKVEIL:END -->` with 0 byte changes outside markers.

### Gate 2 — Memory & Delegation Reliability
- **100% pass rate** on cross-tool handoff benchmark (Agent A records ADR + task state; Agent B on a different transport retrieves and continues without re-prompting).
- `< 25 ms` p95 FTS5 search latency over a seeded `50,000`-row dataset (`< 150 ms` p95 with optional `sqlite-vec` hybrid reranking).
- **100% deterministic block rate** on direct/transitive cycles (`A → B → A`), depth overrun (`> 3` default / `> 5` hard cap), fan-out (`> 3`), trace budget exhaustion, and `90 s` hung-CLI idle timeout.
- **100% deterministic collision prevention** on concurrent same-file writes (`LOCK_CONFLICT` with lock-holder metadata; 0 corrupted writes; automatic lock release on completion or kill).

### Gate 3 — Desktop Control & Safety Fidelity
- **0 silent cursor hijacks** across all Terminal, CDP, UIA, and OCR test runs; foreground fallback strictly pauses at Tier-3 Cursor Handoff Lock.
- **100% block rate** across an automated red-team matrix targeting every default blacklisted path, window/process, and domain across FS, shell, UIA, CDP, and Vision/OCR.
- **100% byte-identical SHA-256 restoration** across multi-file create/modify/delete Tier-2 rollback spans in both Git and non-Git workspaces.
- **100% fail-closed discipline** on Tier-3 approval timeout, `Ctrl + Alt + Esc` panic, or `blackveil-driver` IPC drop.
- **`< 250 ms` kill-switch termination** (`TerminateJobObject`) across nested child process trees, `< 1 s` full state cleanup, and **0 orphaned processes** verified via Windows process snapshot.

### Gate 4 — Control Center, Crash Recovery & NFRs
- Combined idle RAM `< 180 MB` and idle CPU `< 1%` averaged over a 10-minute idle soak test.
- `localhost:4242` bound exclusively to `127.0.0.1`; **100% `403` rejection** of invalid `Host`/`Origin` headers (DNS rebinding simulation) and missing auth tokens.
- Forceful `taskkill /F` of either `blackveild` or `blackveil-driver` triggers immediate Job Object child cleanup (0 orphans), preserves `brain.db` (`PRAGMA integrity_check = ok`), and reconciles stale locks/spans on next `blackveil up`.
- All 5 Control Center views render live WebSocket updates and execute Approve/Deny, Rollback, and Global Kill cleanly without page reloads.

---

## 7. Risks, Mitigations & Core Product Assumptions

### 7.1 Top Product & Technical Risks
| # | Risk | Severity | v1 Mitigation |
| :---: | :--- | :---: | :--- |
| **1** | **Upstream CLI Flag / Output Drift** (Claude Code, Codex CLI, Antigravity, OpenCode changing flags or schemas) | High | Isolate every CLI behind thin, version-checked adapter definitions; prefer MCP and structured machine flags (`--json` / headless SDKs) over ANSI/stdout scraping; check CLI compatibility in `blackveil doctor`. |
| **2** | **Windows UIA Limitations in Electron / CEF / Custom-Canvas Apps** | High | Enforce the strict Escalation Ladder (Terminal → CDP → UIA → on-demand OCR → Tier-3 Cursor Handoff Lock); never silently fall back to `SendInput`; return structured `PATTERN_UNSUPPORTED` (`-32013`) errors when background control is impossible. |
| **3** | **Accidental Secret / PII Leakage into `brain.db`, Logs, or `BLACKVEIL.md`** | Critical | Run a synchronous pre-write **Secret Redaction Filter** (regex + entropy checks for API keys, JWTs, AWS/GitHub/AI tokens, PEM keys, bearer headers) before writing to `brain.db`, JSONL logs, or `BLACKVEIL.md`; never index blacklisted paths; `.gitignore` `BLACKVEIL.md` by default. |
| **4** | **Prompt Injection via Untrusted Web Pages, Files, or OCR Text** | Critical | Never rely on LLM prompt obedience for security. Wrap external DOM/OCR/file snippets with untrusted-data provenance markers, enforce blacklists deterministically in the Policy Plane, require Tier-3 approval for arbitrary shell/network/destructive/foreground actions, and forbid agents from editing `~/.blackveil/policy.yaml` or blacklists. |
| **5** | **Windows Defender / SmartScreen False Positives on Rust `blackveil-driver.exe`** | High | Ship transparent, reproducible GitHub Actions builds with published SHA-256 checksums, avoid binary packers/obfuscators, submit pre-release binaries to Microsoft Defender Security Intelligence, support local source builds, and adopt code signing (e.g., Azure Trusted Signing) for v1.1 `winget` releases. |
| **6** | **`Ctrl + Alt + Esc` Hotkey Conflicts & Windows UIPI (Elevated Window) Limits** | High | Detect hotkey conflicts at `blackveil up` and in `blackveil doctor` with configurable fallback hotkey; provide two independent fallback kill paths (`blackveil kill` CLI + `localhost:4242` Panic button); respect UIPI without requesting Admin privileges and fail cleanly with `UIPI_ELEVATED_WINDOW`. |
| **7** | **Indirect Blacklist Bypass via Shell Commands, Env Vars, or Symlinks/Junctions** | Critical | Canonicalize all filesystem paths (resolving Windows symlinks, junctions, and `..` traversal) before blacklist/workspace checks; scrub sensitive host env vars from spawned child shells unless explicitly passed; classify arbitrary/obfuscated shell commands as Tier-3. |
| **8** | **Memory Bloat & Cross-Agent Memory Poisoning** | Medium | Tag every `brain.db` record with `source_agent` provenance and type; cap `BLACKVEIL.md` (`~8 KB`) and `AGENTS.md` managed blocks; enforce rolling retention on action logs while preserving pinned ADRs; provide instant human inspect/edit/delete controls in `localhost:4242`. |

### 7.2 Core Product Assumptions
1. **Standard User-Session Execution:** BLACKVEIL runs under the user's normal (non-Administrator) interactive Windows session—never as Admin or a Session-0 Windows Service—so it cannot and should not automate elevated UAC/Admin windows.
2. **Policy Guardrails, Not Hardware/VM Virtualization:** v1 provides deterministic policy enforcement, blacklists, Job Object process trees, file lease locks, and byte-identical Tier-2 rollbacks—not full OS/VM virtualization against intentionally malicious binaries.
3. **Bring Your Own AI / Keys (BYOK):** Users supply their own AI CLI installations, cloud API keys, or local Ollama models; BLACKVEIL never bundles commercial credentials or proxies traffic through a BLACKVEIL cloud.
4. **Human-in-the-Loop Supervision:** v1 assumes a human developer is available to review Tier-3 prompts (fail-closed on timeout) and monitor active multi-agent runs; unattended autonomous loops are out of scope for v1.
5. **Local Filesystem Trust:** v1 assumes the user's Windows account is not already compromised by local malware; security focuses on containing AI mistakes, cross-agent conflicts, prompt injections, and browser-based DNS rebinding against `localhost:4242`.
