# BLACKVEIL (`blackveil-os`) — Local API & IPC Specification

| Field | Value |
| :--- | :--- |
| **Document Version** | `v1.0-draft` |
| **Status** | Pre-Alpha — Active Architecture |
| **Local HTTP / WS Base** | `http://127.0.0.1:4242` · `ws://127.0.0.1:4242/ws` |
| **Sidecar IPC** | Anonymous `stdin`/`stdout` NDJSON JSON-RPC 2.0 (`blackveild` ↔ `blackveil-driver`) |
| **MCP Surface** | `http://127.0.0.1:4242/mcp` & `blackveil mcp-stdio` *(detailed in [MCP_CONNECTION.md](./MCP_CONNECTION.md))* |
| **License** | Apache-2.0 |
| **Related Docs** | [Readme.md](./Readme.md) · [PRD.md](./PRD.md) · [ARCHITECTURE.md](./ARCHITECTURE.md) · [DESIGN.md](./DESIGN.md) · [DATABASE.md](./DATABASE.md) · [AUTHENTICATION_AND_SECURITY.md](./AUTHENTICATION_AND_SECURITY.md) · [MCP_CONNECTION.md](./MCP_CONNECTION.md) |

---

## 1. REST Conventions, Envelopes, Auth & Error Codes (`/api/v1/*`)

### 1.1 Global HTTP Headers & Wire Formats
Every `/api/v1/*` response includes:
- `Content-Type: application/json; charset=utf-8`
- `Cache-Control: no-store` *(prevents local browser caching of memories, traces, or diffs)*
- `X-Request-Id: req_<ulid>` *(matches `meta.request_id` / `error.request_id` for 1:1 correlation with `~/.blackveil/logs/`)*
- `X-Blackveil-Api-Version: 1`

**Wire Format Rules:** Convert SQLite Unix epoch milliseconds to **ISO-8601 UTC strings** at the JSON edge, and express all durations/TTLs explicitly as integer `*_ms` fields.

**Success Envelope:**
```json
{
  "ok": true,
  "data": { ... },
  "meta": {
    "request_id": "req_01J...",
    "latency_ms": 9,
    "has_more": true,
    "next_cursor": "eyJ2IjoxLCJrIjpbMTc2NDMzMjk2MDAwMCw0MTJdfQ"
  }
}
```
*(Non-paginated endpoints omit `has_more` and `next_cursor`.)*

**Error Envelope (Always Redacted — Never Leaks Stack Traces or Secrets):**
```json
{
  "ok": false,
  "error": {
    "code": "LOCK_CONFLICT",
    "message": "Write lease on src/policy.ts is currently held by spn_01J...",
    "retryable": true,
    "details": { "holder_span_id": "spn_01J...", "expires_in_ms": 14200 },
    "request_id": "req_01J..."
  }
}
```

### 1.2 Authentication, Host/Origin Binding & CSRF Hardening
- **Loopback & DNS-Rebinding Guard (Pre-Routing Fastify `onRequest` Hook):**
  - Bind Fastify exclusively to `127.0.0.1` (default port `4242`).
  - Require exact `Host: 127.0.0.1:<port>` on every request—reject any other `Host` with `403 INVALID_ORIGIN`.
  - Emit zero `Access-Control-Allow-Origin` headers (`web/` is strictly same-origin).
- **Two Accepted Auth Modes (All Secret Comparisons via `crypto.timingSafeEqual`):**
  1. **CLI / Local Services:** `Authorization: Bearer <~/.blackveil/auth.token>`. If an `Origin` header is present on a Bearer request, it must match `http://127.0.0.1:<port>`.
  2. **Web Control Center (`web/`):** `HttpOnly; SameSite=Strict; Path=/` session cookie (minted by `/auth/callback?ticket=...` or `POST /api/v1/auth/session` and bound to live `instance_id`) + required session-bound `X-Blackveil-Csrf` header on all state-changing mutations (`POST`, `PUT`, `PATCH`, `DELETE`) + strict `Origin: http://127.0.0.1:<port>` (when sent) and `Sec-Fetch-Site: same-origin` / `none` (when sent by the browser).
- **Mutation Hardening:** All `POST` / `PUT` / `PATCH` / `DELETE` routes with payloads require `Content-Type: application/json` (blocking HTML form simple-request CSRF) and enforce a **`1 MB`** body limit (`413 PAYLOAD_TOO_LARGE`).
- **Unauthenticated Allowlist:** Only `GET /healthz`, `GET /auth/callback`, `POST /api/v1/auth/session`, and static frontend shell assets bypass authentication.

### 1.3 Keyset Pagination (Zero `OFFSET`)
- **Query Params:** `?cursor=<opaque_base64url>&limit=<1..200>` (default `50`; out-of-range limits fail with `400 VALIDATION_ERROR`).
- **Cursor Payload:** Base64url-encoded `{ "v": 1, "k": [...] }` matching the exact SQLite composite index sort key (e.g., `[created_at_ms, log_id]` for `action_logs`; `[started_at_ms, trace_id]` for `traces`). Decoded and Zod-validated on every call; malformed or mismatched cursors fail with `400 INVALID_CURSOR`.

### 1.4 HTTP Status ↔ Canonical `error.code` Mapping (`@blackveil/shared`)
| HTTP Status | Canonical `error.code` Values | `retryable` | Usage |
| :---: | :--- | :---: | :--- |
| `400` | `VALIDATION_ERROR`, `INVALID_CURSOR` | `false` | Zod schema failure, invalid path/filter, corrupted pagination cursor |
| `401` | `UNAUTHORIZED`, `TICKET_INVALID` | `false` | Missing/invalid Bearer token, expired/replayed ticket, stale `instance_id` cookie |
| `403` | `INVALID_ORIGIN`, `BLACKLIST_DENIED`, `LOCAL_ONLY_BLOCKED`, `UIPI_ELEVATED_WINDOW`, `FEATURE_DISABLED`, `ACL_TAMPERED` | `false` | Host/Origin mismatch, immutable/custom blacklist hit, cloud call in Local-Only Mode, elevated Windows UIPI target, disabled `config.yaml` feature flag, or permissive NTFS ACL detected |
| `404` | `NOT_FOUND` | `false` | Unknown workspace, memory, trace, span, approval, snapshot, or worktree ID |
| `408` | `APPROVAL_TIMEOUT`, `IDLE_TIMEOUT` | `false` | Tier-3 fail-closed 5-minute expiry or 90 s CLI/stream idle watchdog abort |
| `409` | `LOCK_CONFLICT`, `ALREADY_DECIDED`, `SNAPSHOT_DRIFT`, `CONFLICT` | `true` *(lock)* / `false` | Lease held by another span (`Retry-After` optional), approval already resolved, post-snapshot drift, idempotency mismatch |
| `413` | `PAYLOAD_TOO_LARGE` | `false` | Request body exceeds `1 MB` limit |
| `422` | `LOOP_BLOCKED`, `DEPTH_CAP`, `POLICY_DENIED`, `SCHEMA_DRIFT` | `false` | `A → B → A` cycle, depth `> 5` exceeded, invalid policy transition, or mutated external MCP tool schema (kept off `429` so clients never auto-retry) |
| `423` | `PANIC_HALT_ACTIVE` | `false` | Daemon panic latch engaged; requires explicit human `Resume Operations` |
| `429` | `BUDGET_CAP`, `RATE_LIMITED` | `false` / `true` | Trace/session token or USD hard ceiling reached; auth endpoint throttling |
| `500` | `INTERNAL_ERROR` | `false` | Unexpected daemon failure (redacted; full trace logged locally with `request_id`) |
| `503` | `DRIVER_UNAVAILABLE`, `SAFE_MODE_ACTIVE`, `PROTOCOL_MISMATCH` | `true` | `blackveil-driver` restarting, halted in Safe / Memory-Only Mode (`Retry-After` included when restarting), or `protocol_version` / `driver_version` mismatch on spawn |

> **MCP Tool-Profile Note:** Raw `tools/call` invocations targeting a tool outside the active session profile fail closed with MCP JSON-RPC `-32601 TOOL_NOT_IN_PROFILE` (see [MCP_CONNECTION.md](./MCP_CONNECTION.md#32-tool-visibility-profiles---profile--profile)).

---

## 2. Complete REST Endpoint Catalog (`/api/v1/*` & `/auth/callback`)

**Auth Tier Legend:**
- **Unauth:** Loopback `Host`-checked only (strictly limited surface; zero sensitive data exposed).
- **Web / CLI:** Accepts `HttpOnly; SameSite=Strict` session cookie (+ session-bound `X-Blackveil-Csrf` on mutations + `Origin`/`Sec-Fetch-Site` checks) **or** `Authorization: Bearer <auth.token>`.
- **CLI Bearer:** Strictly requires `Authorization: Bearer <auth.token>` (browser cookies rejected with `403` to isolate daemon lifecycle and ticket minting).

> **Panic-Latch Invariant:** When `PANIC_HALT_ACTIVE` is engaged, all agent `/mcp` tool calls fail with `423 PANIC_HALT_ACTIVE`, while human Control Center read, rollback, worktree discard, and panic/resume endpoints remain accessible.

### 2.1 System, Auth & Panic Control
| Method & Path | Auth | Contract & Key Notes |
| :--- | :---: | :--- |
| `GET /healthz` | Unauth | Minimal liveness `{ ok: true, status: "up" }` (zero PID, workspace, or secret data). |
| `GET /api/v1/health` | Web / CLI | Authenticated diagnostics: `pid`, `instance_id`, `version`, `uptime_ms`, `driver_status`, `db_status`, `ws_clients`. |
| `GET /api/v1/status` | Web / CLI | Complete Top Bar + Banner hydration: `daemon_mode` (`active \| safe_mode \| panic_halt`), `driver_status`, `active_locks_count`, `pending_approvals_count`, `retained_dirty_worktrees_count`, `active_handoff` (nullable), `active_browsers_count`, `session_tokens`, `session_usd`, `local_only`, `local_only_locked`, `last_panic_receipt`. |
| `GET /api/v1/events` | Web / CLI | Authenticated loopback SSE stream emitting redacted `daemon.status`, `cursor_handoff.state` (including `driver.input_arming` and `driver.handoff_user_abort`), and `panic.triggered` events. |
| `POST /api/v1/auth/ticket` | CLI Bearer | Mints a 256-bit single-use ticket (`30 s` TTL, RAM-only) for `blackveil ui` browser launch. |
| `GET /auth/callback` | Unauth | Validates & atomically consumes `?ticket=...`, validates internal relative `next`, sets `HttpOnly; SameSite=Strict; Path=/` cookie bound to `instance_id`, returns `302` redirect with `Referrer-Policy: no-referrer`. |
| `POST /api/v1/auth/session` | Unauth | Manual token unlock fallback (`{ token }`) → sets identical `HttpOnly` cookie. Rate-limited to `5 attempts/min` (`429 RATE_LIMITED`). |
| `POST /api/v1/auth/logout` | Web / CLI | Clears the browser session cookie and adds `session_id` to the in-memory logout revocation set. |
| `POST /api/v1/panic/kill` | Web / CLI | Fires Kill-Switch immediately (zero confirmation): terminates all Job Objects, revokes pending Tier-3 approvals, releases file locks, latches `PANIC_HALT_ACTIVE`, returns termination receipt. |
| `POST /api/v1/panic/resume` | Web / CLI | Explicit human latch clear; returns `daemon_mode: "active"` (terminated jobs never auto-restart). |
| `POST /api/v1/driver/restart` | Web / CLI | Manually resets driver restart counter and respawns `blackveil-driver` from Safe / Memory-Only Mode. |
| `POST /api/v1/shutdown` | CLI Bearer | Graceful `blackveil down` (flushes syncer, checkpoints WAL with `TRUNCATE`, shuts down driver). |

### 2.2 Workspaces & Context Sync
| Method & Path | Auth | Contract & Key Notes |
| :--- | :---: | :--- |
| `GET /api/v1/workspaces` | Web / CLI | Lists all registered workspaces with canonical path, `ws_hash_10`, `trust_preset`, and last sync metadata. |
| `POST /api/v1/workspaces` | Web / CLI | Registers a repo root (`{ root_path, name?, trust_preset? }`), canonicalizing Windows casing/symlinks. |
| `PATCH /api/v1/workspaces/:id` | Web / CLI | Updates `trust_preset` (`strict \| balanced \| dev_fast`) or display name. |
| `DELETE /api/v1/workspaces/:id` | Web / CLI | Unregisters workspace metadata from `brain.db` (never deletes repository files on disk). |
| `GET /api/v1/workspaces/:id/sync-preview` | Web / CLI | Returns rendered `BLACKVEIL.md` text, `byte_count`, `byte_budget` (`8192`), `sha256`, `last_sync_at`, and `AGENTS.md` managed-block preview + `marker_status` (`ok \| missing \| malformed`). |
| `POST /api/v1/workspaces/:id/sync` | Web / CLI | Triggers immediate single-flight atomic sync of `BLACKVEIL.md` & `AGENTS.md` (bypassing `750 ms` debounce). |

### 2.3 Shared Memory (`brain.db`)
| Method & Path | Auth | Contract & Key Notes |
| :--- | :---: | :--- |
| `GET /api/v1/memories` | Web / CLI | Keyset paginated (`?cursor&limit&scope&workspace_id&type&pinned&source_agent`). |
| `GET /api/v1/memories/search` | Web / CLI | Runs FTS5 / Hybrid RRF (`?q&scope&workspace_id&type&pinned&source_agent&cursor&limit`), returning `{ items, count, mode: "hybrid_rrf" \| "fts5_only", search_mode: "hybrid" \| "fts_only", fallback_reason, latency_ms, pending_vectors }`. |
| `GET /api/v1/memories/status` | Web / CLI | Returns authenticated embedding provider health, `sqlite-vec` load state, `search_mode`, `dimensions`, `indexed_vectors`, `pending_vectors`, and `failed_vectors`. |
| `GET /api/v1/memories/:id` | Web / CLI | Fetches full memory record for Detail Drawer deep-links and CLI inspection. |
| `POST /api/v1/memories` | Web / CLI | Creates durable memory (runs Secret Redaction Filter pre-write, updates FTS5, enqueues `embedding_jobs`). |
| `PATCH /api/v1/memories/:id` | Web / CLI | Updates `title`, `content`, `tags`, `type`, `pinned`, or `ttl_expires_at` (re-runs redaction & vector queue if content changed). |
| `DELETE /api/v1/memories/:id` | Web / CLI | Hard-deletes memory across `memories`, `memories_fts`, `embedding_jobs`, and `vec_memories`; logs metadata-only `MEMORY_DELETED` receipt. |

### 2.4 Traces, Spans, Activity & Active Locks
| Method & Path | Auth | Contract & Key Notes |
| :--- | :---: | :--- |
| `GET /api/v1/traces` | Web / CLI | Keyset paginated Root Traces (`?cursor&limit&workspace_id&status&since&until`). |
| `GET /api/v1/traces/:id` | Web / CLI | Returns trace metadata + hierarchical span tree & waterfall timing summary (omits heavy I/O & diff payloads for fast rendering). |
| `GET /api/v1/spans/:id` | Web / CLI | Lazy-loads full span Detail Drawer payload: redacted `input_json`/`output_json`, inline diff, `untrusted_source`, linked memory ops, locks held, and `error_json`. |
| `GET /api/v1/activity` · `GET /api/v1/audit` | Web / CLI | Keyset paginated `action_logs` hydration (`?cursor&limit&workspace_id&trace_id&span_id&agent&tier&status&q`, zero `OFFSET`, redacted). |
| `POST /api/v1/traces/:id/cancel` | Web / CLI | Aborts active delegation controllers/handoff/browsers for `:id` and marks trace `cancelled`. |
| `GET /api/v1/locks` | Web / CLI | Returns all active unexpired `file_locks` (`?workspace_id` optional). |

### 2.5 Tier-3 Approvals & Cursor Handoff
| Method & Path | Auth | Contract & Key Notes |
| :--- | :---: | :--- |
| `GET /api/v1/approvals` | Web / CLI | Lists pending Tier-3 approvals (`expires_at ASC`) plus optional recent resolved receipts (`?status&limit`). |
| `GET /api/v1/approvals/:id` | Web / CLI | Fetches a single approval receipt by ID (backs expired/resolved Windows Toast deep-links `/?approval=<id>`). |
| `POST /api/v1/approvals/:id/decide` | Web / CLI | Body: `{ decision: "approve_once" \| "approve_for_trace" \| "deny", note? }`. Enforces `422 POLICY_DENIED` if `approve_for_trace` is attempted on irreversible actions, `CURSOR_HANDOFF`, `CLOUD_VLM_UPLOAD`, `LIVE_BROWSER_ATTACH`, or `UNTRUSTED`-tainted spans, and `409 ALREADY_DECIDED` if expired or resolved. |
| `POST /api/v1/handoff/abort` | Web / CLI | Explicitly aborts an active Tier-3 `CURSOR_HANDOFF` via `blackveil-driver` and logs `CURSOR_HANDOFF_USER_ABORT`. |

### 2.6 Connected Agents (`agents.yaml`)
| Method & Path | Auth | Contract & Key Notes |
| :--- | :---: | :--- |
| `GET /api/v1/agents` | Web / CLI | Lists Tier-1, Tier-2, and `custom/*` agents with status (`HEALTHY \| DEGRADED \| OFFLINE \| LOCAL-ONLY`), `role`, `network_scope`, `cost_tier`, transport, capabilities, detected version, secret status, and active span count. |
| `PATCH /api/v1/agents/:id` | Web / CLI | Toggles `enabled: boolean` (atomically updates `agents.yaml`). |
| `GET /api/v1/agents/:id/health` | Web / CLI | Runs live `adapter.healthCheck()` for one agent (returns latency & version check). |
| `POST /api/v1/agents/:id/health` | Web / CLI | Runs live `adapter.healthCheck()` for one agent (returns latency & version check). |
| `POST /api/v1/agents/health` | Web / CLI | Runs bounded-concurrency `healthCheck()` across all enabled agents. |
| `GET /api/v1/agents/config` | Web / CLI | Returns redacted read-only `agents.yaml` structure + secret ref status (`cred://blackveil/...` → `configured \| missing`, never plaintext). |
| `GET /api/v1/agents/:id/pins` | Web / CLI | Lists pinned SHA-256 MCP tool schema hashes (`mcp_pins`) for an external MCP agent. |
| `POST /api/v1/agents/:id/pins/repin` | Web / CLI | Explicitly re-pins live MCP tool schemas (`{ tool_names?: string[] }`) after human review of `SCHEMA_DRIFT` and writes `MCP_SCHEMA_REPINNED` audit event. |

### 2.7 Snapshots, Worktrees, Policy & DB Maintenance
| Method & Path | Auth | Contract & Key Notes |
| :--- | :---: | :--- |
| `GET /api/v1/snapshots` | Web / CLI | Keyset paginated snapshots (`?workspace_id&trace_id&pinned`) + aggregate `storage_used_bytes` / `storage_cap_bytes` (`2 GB`). |
| `GET /api/v1/snapshots/:id/diff` | Web / CLI | Computes live unified diff between snapshot archive and current disk, returning per-file `drifted: boolean` (`MODIFIED SINCE SNAPSHOT`) via SHA-256 check. |
| `POST /api/v1/snapshots/:id/restore` | Web / CLI | Body: `{ create_pre_restore_snapshot: true, force_on_drift?: boolean }`. Returns `409 SNAPSHOT_DRIFT` if drifted and `force_on_drift` is false; restores atomically via temp-file + rename. |
| `GET /api/v1/traces/:id/restore-preview` | Web / CLI | Computes aggregated multi-span diff + live SHA-256 drift check across all trace snapshots before full-trace rollback. |
| `POST /api/v1/traces/:id/restore` | Web / CLI | Rolls back all trace snapshots in reverse chronological order (`{ create_pre_restore_snapshot: true, force_on_drift?: boolean }`). |
| `PATCH /api/v1/snapshots/:id` | Web / CLI | Toggles `pinned: boolean` (exempts snapshot from 7-day / 2 GB FIFO pruning). |
| `POST /api/v1/snapshots/purge` | Web / CLI | Triggers immediate deletion of expired unpinned snapshots and returns freed byte count. |
| `GET /api/v1/worktrees` | Web / CLI | Lists `active` and `retained_dirty` Git worktrees (`?workspace_id&status`). |
| `GET /api/v1/worktrees/:id/diff` | Web / CLI | Runs read-only `git diff` / `git status` inside the worktree via `GitMutex` for review. |
| `POST /api/v1/worktrees/:id/discard` | Web / CLI | Explicitly removes a `retained_dirty` worktree + temporary `blackveil/<span_id>` branch via `GitMutex` and marks `pruned`. |
| `GET /api/v1/policy` | Web / CLI | Returns immutable kernel defaults (read-only), 3-tier summary, user-custom blacklists, and `local_only` state. |
| `PUT /api/v1/policy/blacklists` | Web / CLI | Updates user-custom paths, windows, and domains blacklists (Zod-validated, atomic `policy.yaml` write; never weakens kernel defaults). |
| `PATCH /api/v1/policy/local-only` | Web / CLI | Toggles `local_only: boolean` in `config.yaml` (immediately blocks/unblocks cloud HTTP adapters; attempting to toggle `local_only` off while `BLACKVEIL_LOCAL_ONLY=1` is set fails closed with `422 POLICY_DENIED`). |
| `GET /api/v1/secrets` | Web / CLI | Returns metadata-only secret key names from `SecretStoreBackend.list_keys` + `agents.yaml` `cred://blackveil/...` reference statuses (zero secret values ever fetched or returned). |
| `POST /api/v1/db/backup` | CLI Bearer | Triggers online `better-sqlite3` `.backup()` (`{ output_path? }`), returning `path`, `size_bytes`, and `sha256`. |
| `POST /api/v1/db/rebuild-index` | CLI Bearer | Rebuilds `memories_fts` (`VALUES('rebuild')`) and re-enqueues durable memories into `embedding_jobs` while `blackveild` holds the writer lock. |

---

## 3. WebSocket Real-Time Event Protocol (`ws://127.0.0.1:4242/ws`)

### 3.1 Handshake, Auth & Channel Discipline
- **Pre-Upgrade Validation (Before `101 Switching Protocols`):** Enforces exact `Host: 127.0.0.1:<port>` (`403` on mismatch), auth via either the `HttpOnly; SameSite=Strict` session cookie (bound to live `instance_id`, requiring exact `Origin: http://127.0.0.1:<port>` and `Sec-Fetch-Site: same-origin` when present) or `Authorization: Bearer <auth.token>` for CLI watchers (`crypto.timingSafeEqual`). Rejects unauthorized upgrades with `401` / `403`.
- **Read-Only Push:** Clients may send only `hello` and `subscribe` control frames—zero mutations accepted over `/ws`. Max **`16`** concurrent local clients (`503` on overflow); max **`16 KB`** per server event frame (all payloads pass the Secret Redaction Filter; heavy diffs/I/O stay lazy-loaded via REST).

### 3.2 Wire Envelopes (`@blackveil/shared` Discriminated Unions)
- **Sequenced Domain Event (Stored in 500-Event Replay Ring):**
  ```json
  { "v": 1, "seq": 1042, "ts": "2026-11-28T12:35:00.123Z", "type": "approval.created", "workspace_id": "ws_01J...", "payload": { ... } }
  ```
  *(Note: `workspace_id` is `null` for daemon-wide events like `daemon.status`, `panic.triggered`, `cursor_handoff.state`.)*
- **Ephemeral Telemetry Frame (Excluded from Replay Ring — No `seq`, Dirty-Throttled Max 1 Hz, Zero Frames While Idle):**
  ```json
  { "v": 1, "ts": "2026-11-28T12:35:01.000Z", "type": "telemetry.tick", "payload": { "session_tokens": 48210, "session_usd": 0.142, "active_spans": 2, "active_locks": 3, "pending_approvals": 1, "pending_vectors": 4, "retained_dirty_worktrees": 0 } }
  ```
- **Client → Server Control Frames (Only 2 Allowed, Max `4 KB`):**
  - `{ "v": 1, "type": "hello", "instance_id"?: "...", "last_seq"?: 1042, "workspace_id"?: "ws_..." }`
  - `{ "v": 1, "type": "subscribe", "workspace_id": "ws_..." | null }`

### 3.3 Canonical Event Catalog (11 Sequenced Events + 1 Ephemeral Tick)
| `type` | Sequenced / Replay | Payload Summary & UI State Effect |
| :--- | :---: | :--- |
| `daemon.status` | Yes | `daemon_mode` (`active \| safe_mode \| panic_halt`), `driver_status`, `local_only` — updates Top Bar & Safe Mode banner. |
| `activity.append` | Yes | Compact `action_logs` row summary — pushed into Zustand `1,000`-event ring buffer via `rAF` batcher. |
| `approval.created` | Yes | Full Tier-3 card summary (`approval_id`, `risk_trigger`, `reversibility`, `untrusted_source`, `expires_at`, `preview`) — mounts card + triggers `aria-live="assertive"`. |
| `approval.resolved` | Yes | `approval_id`, `status` (`approved_once \| approved_for_trace \| denied \| expired \| revoked_kill`), `decided_at`, `note?` — removes card. |
| `lock.changed` | Yes | `action` (`acquired \| released \| expired`), `canonical_path`, `mode`, `span_id`, `agent_id`, `expires_at` — updates Active File Locks. |
| `span.updated` | Yes | `trace_id`, `span_id`, `parent_span_id`, `status`, `guard_code?`, `duration_ms`, `tokens`, `usd_cost` — updates `/traces` & `/agents`. |
| `trace.updated` | Yes | `trace_id`, `status`, `tokens_used`, `usd_used`, `ended_at?` — updates `/traces` Root Traces list. |
| `memory.synced` | Yes | `workspace_id`, `status` (`synced \| skipped_unchanged \| skipped_marker_error`), `byte_count`, `sha256`, `synced_at` — refreshes `/memory` preview. |
| `panic.triggered` | Yes | Full Kill-Switch receipt (`ts`, `terminated_jobs`, `revoked_approvals`, `released_locks`, `retained_dirty_worktrees`) — mounts Crimson `PANIC HALT ACTIVE`. |
| `panic.resumed` | Yes | `resumed_at` — clears `PANIC HALT ACTIVE` banner and restores `active` mode. |
| `cursor_handoff.state` | Yes | `state` (`arming \| active \| completed \| user_aborted`), `agent_id`, `target_window`, `arming_ms?`, `started_at` — drives `500 ms` beat & active banner. |
| `telemetry.tick` | No *(max 1 Hz)* | Coalesced Top Bar / `/memory` / `/safety` counters (zero frames emitted while idle). |

### 3.4 Handshake, Replay Ring, Heartbeat & Close Codes
- **`hello` Handshake (`5 s` Deadline):** Sockets failing to send `hello` within `5 s` close with `4002`.
  - *Replay Hit:* Matching `instance_id` + `last_seq` inside the 500-event ring → sends `{ "v": 1, "type": "welcome", "instance_id": "...", "current_seq": N, "replayed_count": K }`, writes events `last_seq + 1 .. N` synchronously, then joins live fan-out.
  - *Replay Miss / Fresh Connect:* Sends `{ "v": 1, "type": "resync_required", "instance_id": "...", "current_seq": N, "reason": "initial" | "seq_evicted" | "instance_changed" }` and streams `seq > N`; client re-hydrates via parallel `GET /api/v1/status`, `/approvals`, `/locks`, `/activity` (ignoring buffered events `<=` hydrated seq).
- **Heartbeat & Backpressure:** RFC 6455 `ping` every `15 s` (drops after `30 s` without `pong`); drops slow consumers exceeding `2 MB` `ws.bufferedAmount` with `4008` (`SLOW_CONSUMER`). Client reconnects with jittered exponential backoff (`500 ms → 1 s → 2 s → 5 s → 10 s`).

| Close Code | Meaning | Web Control Center Behavior |
| :---: | :--- | :--- |
| `1000` | Clean client close / logout | No reconnect |
| `1001` | `blackveild` shutting down (`blackveil down`) | Show Amber reconnecting strip with backoff |
| `4001` | Session expired / `instance_id` rotated | Stop retrying; render Local Unlock Screen |
| `4002` | `hello` handshake timeout (`5 s`) | Reconnect with fresh `hello` |
| `4003` | Invalid client control frame / version mismatch | Log error; do not tight-loop reconnect |
| `4008` | `SLOW_CONSUMER` (`bufferedAmount > 2 MB`) | Immediate reconnect with `hello` (triggers `resync_required`) |

---

## 4. Rust Native Sidecar JSON-RPC 2.0 NDJSON Contract (`blackveild` ↔ `blackveil-driver`)

### 4.1 Transport, Framing & Isolation Rules
- **Wire Format:** `\n`-terminated UTF-8 JSON-RPC 2.0 NDJSON over anonymous `stdin`/`stdout` pipes. `stdout` is strictly JSON-RPC frames (no `println!`); `stderr` carries structured Rust JSONL logs ingested into `~/.blackveil/logs/driver.jsonl`.
- **Priority Lane & Limits:** `1 MB` max single frame (`driver.proc_output` chunks capped at `64 KB`). Rust's `stdout` writer prioritizes safety/control frames (`driver.kill_triggered`, `driver.handoff_user_abort`, `driver.toast_action`, `driver.ping` responses) ahead of `driver.proc_output`.
- **Zero-Orphan & Secret Suppression:** Every Job Object sets `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`; `stdin` `EOF` immediately runs `proc.kill_all`, `input.reset_modifiers`, `hotkey.unregister`, and exits. RPC logging suppresses parameters/results for `secret.get`, `secret.set`, and `proc.spawn env_overrides`.
- **Per-Method Timeouts (Enforced by `blackveild`):** `driver.ping` (`3 s` every `5 s`; 3 consecutive misses / `15 s` → restart), `uia.*` / `input.*` / `secret.*` / `toast.*` (`5 s`), `capture.*` (`10 s`), `proc.kill_job` / `proc.kill_all` (`2 s`).

### 4.2 Request / Response Methods (Daemon → Driver, Mapped 1:1 to 8 Traits)
| Namespace & Method | Key Params | Key Result | Safety / Implementation Invariants |
| :--- | :--- | :--- | :--- |
| `driver.ping` | `{ ts_ms }` | `{ ts_ms, uptime_ms, active_jobs, active_handoff }` | `5 s` heartbeat detecting hung main/COM threads |
| `driver.capabilities` | `{}` | `{ protocol_version: 1, driver_version, pid, os, arch, traits[], hotkey: { registered, chord }, ocr_languages[] }` | Called once on spawn; `protocol_version !== 1` fails closed |
| `driver.shutdown` | `{ timeout_ms }` | `{ terminated_jobs }` | Graceful `kill_all` + `reset_modifiers` + `hotkey.unregister` + exit `0` |
| `proc.spawn` | `{ span_id, cmd, args[], cwd, env_allowlist[], env_overrides?, pty: boolean, cols?, rows? }` | `{ job_id, pid }` | `CREATE_SUSPENDED` → attach Job Object → `ResumeThread`; streams `driver.proc_output` |
| `proc.write_stdin` | `{ job_id, data, encoding: "utf8" \| "base64", close_stdin?: boolean }` | `{ bytes_written }` | Writes to child pipe or ConPTY input; `close_stdin: true` signals EOF atomically |
| `proc.resize_pty` | `{ job_id, cols, rows }` | `{ ok: true }` | Resizes active ConPTY session |
| `proc.kill_job` | `{ job_id, reason }` | `{ terminated: boolean }` | `TerminateJobObject` across entire descendant tree |
| `proc.kill_all` | `{ reason }` | `{ terminated_jobs, active_handoff_aborted }` | Terminates all tracked Job Objects + aborts active handoff + `reset_modifiers` |
| `uia.list_windows` | `{ visible_only?: true }` | `{ windows: [{ hwnd, pid, exe_name, process_name, exe_path, title, class_name, is_elevated, blacklisted, is_foreground, bounds }] }` | `hwnd` hex string (`"0x..."`); `is_elevated` / `blacklisted` flag UIPI & masks blacklisted titles |
| `uia.get_window_meta` | `{ hwnd }` | `{ hwnd, pid, exe_name, process_name, exe_path, title, class_name, is_elevated, blacklisted, is_foreground, bounds }` | Called by Policy Stages 3–4 for canonicalization & blacklists |
| `uia.inspect_tree` | `{ hwnd, expected_pid, max_depth?: 6, max_nodes?: 400, timeout_ms?: 4000 }` | `{ hwnd, pid, truncated, nodes: [{ runtime_id[], role, control_type, name, automation_id?, value?, patterns[], bounds, is_enabled, is_offscreen, children? }] }` | Dedicated COM STA worker; enforces depth/node/timeout caps & never reads `IsPassword=true` values |
| `uia.invoke_pattern` | `{ hwnd, expected_pid, runtime_id[], pattern: "Invoke" \| "Value" \| "Toggle" \| "SelectionItem" \| "Scroll", value? }` | `{ ok: true }` | Re-verifies `expected_pid`, non-elevated UIPI & non-password field; `-32012` if stale |
| `input.handoff` | `{ handoff_id, hwnd, expected_pid, action_type, arming_delay_ms?: 500, timeout_ms?: 10000, mouse_threshold_px?: 12, ... }` | `{ ok: true, handoff_id, arming_delay_ms, executed }` | Enforces `>= 500 ms` arming delay (`driver.input_arming`), physical override monitor, client-rect bounds & `reset_modifiers` |
| `input.abort` | `{ handoff_id?, reason? }` | `{ aborted: boolean, handoff_id?, released_keys[] }` | Immediately aborts active `CURSOR_HANDOFF`, resets modifiers & emits `driver.handoff_user_abort` |
| `input.start_handoff_monitor` | `{ handoff_id, expected_hwnd, expected_pid, arming_delay_ms?: 500, mouse_threshold_px?: 12 }` | `{ active: true }` | Physical override monitor armed across `>= 500 ms` (`arming_delay_ms.max(500)`) |
| `input.send_action` | `{ handoff_id, expected_hwnd, expected_pid, action: "click" \| "double_click" \| "type" \| "hotkey" \| "scroll", ... }` | `{ ok: true }` | Rejects on drift/out-of-rect; tags `SendInput` via session `dwExtraInfo` |
| `input.stop_handoff_monitor` | `{ handoff_id }` | `{ ok: true }` | Stops monitor and ensures `reset_modifiers` |
| `input.reset_modifiers` | `{}` | `{ released_keys[] }` | Sends key-up for any logically held `Ctrl`/`Alt`/`Shift`/`Win` |
| `screen.capture` | `{ hwnd?, expected_pid?, region?, crop?, output?: "inline_base64" \| "temp_file", tmp_dir?, max_bytes? }` | `{ width, height, format: "png", size_bytes, sha256, png_base64?, path? }` | Bounded GDI/WinRT capture (`window_guard` / sensitive overlap guard); `temp_file` requires private `tmp_dir` |
| `screen.ocr` | `{ hwnd?, expected_pid?, region?, crop?, lang? }` | `{ width, height, language, text, lines: [{ text, bbox: [x,y,w,h] }] }` | Strictly local `Windows.Media.Ocr` on COM MTA worker; zero network calls or temp files |
| `capture.window_ocr` | `{ hwnd, expected_pid, lang?, crop? }` | `{ width, height, language, text, lines: [{ text, bbox: [x,y,w,h] }] }` | In-process capture + `Windows.Media.Ocr`; zero temp files |
| `capture.window_png_tmp` | `{ hwnd, expected_pid, crop?, tmp_dir? }` | `{ path, sha256, width, height, size_bytes }` | Ephemeral PNG strictly inside private owner-ACL `~/.blackveil/tmp/` (Tier-3 `CLOUD_VLM_UPLOAD` only) |
| `hotkey.register` | `{ chord?: "Ctrl+Alt+Esc", fallbacks?: ["Ctrl+Alt+Pause"] }` | `{ registered: boolean, active_chord }` | Dedicated `RegisterHotKey` thread; executes `kill_all` in-process on trigger |
| `hotkey.unregister` | `{}` | `{ ok: true }` | Unregisters global hotkey on graceful shutdown |
| `toast.show_approval` | `{ approval_id, agent_name, risk_trigger, reversibility, summary, expires_at_ms }` | `{ shown: boolean }` | WinRT Toast with opaque `approval_id` only (`Deny` & `Inspect & Approve`) |
| `toast.dismiss` | `{ approval_id }` | `{ ok: true }` | Removes Toast immediately when resolved/expired/killed |
| `secret.get` | `{ key }` | `{ found: boolean, value?: string }` | Reads Win32 Credential Manager `blackveil/<key>` (unlogged IPC) |
| `secret.set` | `{ key, value }` | `{ ok: true }` | Writes Win32 Credential Manager `blackveil/<key>` (unlogged IPC) |
| `secret.delete` | `{ key }` | `{ deleted: boolean }` | Deletes `blackveil/<key>` |
| `secret.list_keys` | `{}` | `{ keys: string[] }` | Lists key names only under `blackveil/` (never values) |

### 4.3 Unsolicited Driver → Daemon Notifications (No `id`)
- `driver.kill_triggered` — `{ source: "hotkey", chord, terminated_jobs, active_handoff_aborted, ts_ms }` *(fired after hotkey thread already executed in-process `kill_all` + `reset_modifiers`; instructs `blackveild` to latch `PANIC_HALT_ACTIVE`, revoke approvals, release locks, broadcast `panic.triggered`)*.
- `driver.toast_action` — `{ approval_id, action: "deny" | "inspect", ts_ms }` *(`deny` denies immediately; `inspect` mints a fresh 30 s single-use ticket and opens `/auth/callback?ticket=...&next=/?approval=<id>`)*.
- `driver.proc_output` — `{ job_id, span_id, stream: "stdout" | "stderr" | "pty", seq, encoding: "utf8" | "base64", chunk, truncated?: boolean }`.
- `driver.job_exited` — `{ job_id, span_id, exit_code, killed_by: "normal" | "kill_job" | "kill_all" | "hotkey" | "idle_timeout", duration_ms }`.
- `driver.handoff_user_abort` — `{ handoff_id, trigger: "mouse_move" | "key_press" | "hotkey" | "api_abort" | "window_drift" | "blacklist_popup" | "timeout", ts_ms }`.
- `driver.input_arming` — `{ handoff_id, hwnd, expected_pid, arming_delay_ms, ts_ms }` *(emitted immediately on priority lane when `>= 500 ms` `CURSOR_HANDOFF` arming begins)*.

### 4.4 Sidecar JSON-RPC Error Codes
- **Standard JSON-RPC 2.0:** `-32700` Parse, `-32600` Invalid Request, `-32601` Method Not Found, `-32602` Invalid Params, `-32603` Internal Error.
- **Driver Domain Range (`-32000..-32099`):** `-32010 WINDOW_STALE`, `-32011 UIPI_ELEVATED_WINDOW` *(maps to HTTP `403`)*, `-32012 ELEMENT_STALE`, `-32013 PATTERN_UNSUPPORTED`, `-32014 BLACKLIST_DENIED`, `-32015 LOCKED_SESSION`, `-32016 FEATURE_DISABLED`, `-32017 WINDOW_CHANGED`, `-32020 HANDOFF_NOT_ACTIVE / HANDOFF_ABORTED`, `-32021 PHYSICAL_OVERRIDE_ABORT`, `-32030 JOB_NOT_FOUND`, `-32031 SPAWN_FAILED`, `-32040 OCR_UNAVAILABLE`, `-32041 CAPTURE_FAILED`, `-32050 HOTKEY_CONFLICT`, `-32060 CREDENTIAL_STORE_ERROR`, `-32070 TOAST_FAILED`.

---

## 5. Payload Limits, Idempotency & Versioning Policy

### 5.1 Payload Limits, Backpressure & Rate Caps
| Surface / Boundary | Limit / Cap | Exceeded Behavior |
| :--- | :--- | :--- |
| **REST Request Body** | `1 MB` default | `413 PAYLOAD_TOO_LARGE` |
| **Logical Record Caps** | `memories.content` `64 KB`; `title` `256` chars; `decision_note` `1 KB` | `400 VALIDATION_ERROR` (Zod) |
| **REST Diff Responses** | `2 MB` rendered diff across snapshot/trace/worktree diffs | `200 OK` with `truncated: true` + `total_files` summary |
| **WebSocket Server → Client** | `16 KB` max frame; `16` max concurrent clients; `2 MB` `bufferedAmount` | Reject 17th upgrade (`503`); close slow consumer with `4008` |
| **WebSocket Client → Server** | `4 KB` max control frame (`hello` / `subscribe` only) | Close socket with `4003` (`INVALID_CONTROL_FRAME`) |
| **Sidecar JSON-RPC IPC** | `1 MB` max NDJSON line; `64 KB` max `driver.proc_output` chunk | Truncate excess output with `truncated: true`; prioritize safety frames |
| **Unauth Auth Routes** | `POST /api/v1/auth/session`: `5/min`; `GET /auth/callback`: `20/min` | `429 RATE_LIMITED` with `Retry-After` |
| **Authenticated Loopback Routes** | Unthrottled for responsive local CLI/UI | Agent `/mcp` traffic governed by trace budgets, depth (`<= 5`), and loop guards |

### 5.2 Idempotency & Concurrency Safety on Critical Mutations
- **Optional `Idempotency-Key` Header:** Supported on `POST /api/v1/approvals/:id/decide`, `POST /api/v1/snapshots/:id/restore`, `POST /api/v1/traces/:id/restore`, `POST /api/v1/worktrees/:id/discard`, and `POST /api/v1/memories` (`8..64` char opaque string). Backed by a lightweight in-memory LRU cache (`10 min` TTL, `500` entries) keyed by `(method, path, idempotency_key)` storing `(request_body_sha256, status_code, response_json)`:
  - Matching retry → replays original response verbatim.
  - Mismatched body hash or concurrent duplicate in-flight → fails closed with `409 CONFLICT`.
- **Atomic State & Workspace Guards (Even Without `Idempotency-Key`):**
  - *Approvals:* `UPDATE approvals SET status = ... WHERE approval_id = ? AND status = 'pending'` inside `BEGIN IMMEDIATE` → concurrent/repeat calls deterministically return `409 ALREADY_DECIDED`.
  - *Restores & Discards:* Serialized per `workspace_id` behind an in-daemon async mutation mutex so double-clicks never interleave file writes or `GitMutex`.
  - *Panic Endpoints:* Inherently idempotent (`POST /panic/kill` while halted returns `200 OK` with active receipt; `POST /panic/resume` while active returns `200 OK` no-op).

### 5.3 Versioning & Compatibility Policy
- **REST (`/api/v1/*`):** Additive optional response/request fields and new endpoints are non-breaking within `v1` (`X-Blackveil-Api-Version: 1`); breaking changes bump to `/api/v2/*`.
- **WebSocket (`/ws`):** All frames carry `"v": 1` checked on `hello` (mismatch closes with `4003`); additive events/fields stay compatible within `v: 1`.
- **Rust Sidecar IPC:** `driver.capabilities` enforces exact `protocol_version: 1` on spawn; mismatch fails closed with a binary-mismatch diagnostic.
- **MCP Interface (`/mcp` & `blackveil mcp-stdio`):** Native version negotiation via `@modelcontextprotocol/server` v2; `blackveil_*` tool names remain stable across `v1` and evolve strictly via additive optional Zod v4 parameters.
