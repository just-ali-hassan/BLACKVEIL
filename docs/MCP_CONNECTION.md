# BLACKVEIL (`blackveil-os`) — MCP Connection & Tool Surface Specification

| Field | Value |
| :--- | :--- |
| **Document Version** | `v1.0-draft` |
| **Status** | Pre-Alpha — Active Architecture |
| **MCP SDK** | `@modelcontextprotocol/server`, `@modelcontextprotocol/client`, `@modelcontextprotocol/fastify` (v2 split packages) |
| **Endpoints** | `http://127.0.0.1:4242/mcp` (Streamable HTTP) · `blackveil mcp-stdio` (Stdio Shim) |
| **License** | Apache-2.0 |
| **Related Docs** | [Readme.md](./Readme.md) · [PRD.md](./PRD.md) · [ARCHITECTURE.md](./ARCHITECTURE.md) · [API.md](./API.md) · [AUTHENTICATION_AND_SECURITY.md](./AUTHENTICATION_AND_SECURITY.md) · [INTEGRATIONS.md](./INTEGRATIONS.md) |

---

## 1. MCP Server Topology (`/mcp`), `blackveil mcp-stdio` & Caller Identity

### 1.1 Primary Endpoint (`http://127.0.0.1:4242/mcp`)
Mounted on `blackveild`'s loopback Fastify server via `@modelcontextprotocol/fastify` v2, supporting all three MCP Streamable HTTP verbs:
- **`POST /mcp`:** JSON-RPC 2.0 requests, notifications, and responses (returning `application/json` or streamed `text/event-stream` for long-running Tier-3 waits and cross-agent delegations).
- **`GET /mcp`:** Optional SSE channel for server-initiated notifications (`notifications/tools/list_changed`, `notifications/resources/updated`, `notifications/progress`, `notifications/cancelled`).
- **`DELETE /mcp`:** Explicit session teardown (invoked by `blackveil mcp-stdio` on `stdin` `EOF`).

**Perimeter & Session Security:**
- Enforces exact `Host: 127.0.0.1:<port>`, rejects any present non-loopback `Origin` (`403 INVALID_ORIGIN`), validates `MCP-Protocol-Version`, and verifies `Authorization: Bearer <auth.token>` via `crypto.timingSafeEqual`.
- Mints a CSPRNG `Mcp-Session-Id` on `initialize` bound to `(instance_id, client_id, workspace_id?)`. Enforces a cap of **`64` concurrent MCP sessions** with **`4 h` idle eviction** (returning HTTP `404` per MCP spec when evicted or after `instance_id` rotation).

### 1.2 `blackveil mcp-stdio` Shim (Default Transport Wired by `blackveil connect`)
- **Startup & Relay Discipline:** Reads `~/.blackveil/daemon.json` (`port` + `instance_id`) and `~/.blackveil/auth.token` dynamically on startup, opens a Streamable HTTP session against `http://127.0.0.1:<port>/mcp`, and relays newline-delimited JSON-RPC frames strictly over `stdin`/`stdout`. Zero banners or warnings ever touch `stdout` (shim diagnostics write strictly to `stderr`). On parent `stdin` `EOF` or `SIGINT`/`SIGTERM`, issues a best-effort `DELETE /mcp` (`500 ms` timeout) and exits `0`.
- **Daemon-Offline Policy (Fail Fast Default + Opt-In `--auto-start`):**
  - *Default (Fail Fast):* If `blackveild` is offline (`missing daemon.json` or `ECONNREFUSED`), immediately returns a clear JSON-RPC error (`-32000`, `"blackveild is not running — run 'blackveil up' to start the daemon"`) rather than silently spawning a daemon after an intentional `blackveil down`.
  - *Opt-In `--auto-start`:* `blackveil mcp-stdio --auto-start` (or `blackveil connect <agent> --auto-start`) spawns `blackveild` detached behind `daemon.lock` (preventing concurrent startup races) and polls `GET /healthz` for up to `5 s` before initializing.
- **Daemon-Restart Session Recovery:** If a live IDE session hits `401` or `404` after a user restarts `blackveild`, the shim re-reads `daemon.json` + `auth.token` and transparently re-runs `initialize` once to obtain a fresh `Mcp-Session-Id` (replaying only idempotent metadata calls like `tools/list`, never silently replaying interrupted mutations).
- **Call-Tree & Workspace Forwarding:** Forwards `BLACKVEIL_TRACE_ID`, `BLACKVEIL_SPAN_ID`, `BLACKVEIL_DEPTH`, `BLACKVEIL_PARENT_AGENT`, and `BLACKVEIL_CALL_SIG` as `X-Blackveil-*` HTTP headers whenever present—verified server-side to stitch child calls into the parent Call-Tree and enforce `depth <= 5`. Also forwards `X-Blackveil-Cwd` (`--workspace <path>` or `process.cwd()`) alongside MCP `roots/list` to bind the registered `workspace_id`.

### 1.3 Deterministic Caller Identity Resolution (`client_id`)
Resolved in strict descending priority (authoritative server context first, self-reported metadata last):
1. **Verified Delegation Context (`BLACKVEIL_CALL_SIG`):** Authoritatively binds to the delegated child `agent_id` on the active parent span (cannot be spoofed by child `clientInfo`).
2. **Explicit Shim Flag (`--client <id>`):** Written deterministically by `blackveil connect <agent>`.
3. **Normalized `initialize.clientInfo.name`:** Mapped via canonical alias table (`"Claude Code"` → `claude-code`, `"Antigravity"` → `antigravity`, `"Codex"` → `codex-cli`, `"gemini-cli"` → `gemini`, `"OpenCode"` → `opencode`; unknown clients normalize safely to `mcp:<sanitized_slug>`).

---

## 2. Canonical 23-Tool Catalog (`blackveil_*`)

### 2.1 Global Tool Contract Invariants
- **Schema & Output Format:** Every tool defines strict Zod v4 `inputSchema` and `outputSchema` in `@blackveil/shared`, returning concise human-readable `content` plus typed `structuredContent` (all string fields pass `@blackveil/core/redaction` pre-return).
- **Kernel Pipeline:** Every invocation crosses the 10-stage Policy Kernel (panic latch → blacklist/canonicalization → trust preset + taint escalation → file lease / snapshot / Tier-3 approval → execution → span/audit receipt).
- **Intentional Omissions (Human-Only or Escalated):** Snapshot rollback, worktree discard, policy/blacklist editing, and Kill-Switch resume are **never** exposed as MCP tools (human-only via CLI / `localhost:4242`). File deletion is intentionally omitted as a Tier-2 FS tool (deletions require Tier-3 approval via `blackveil_shell_exec`, except narrow `dev_fast` build-dir rules).
- **Safe / Memory-Only Mode Degradation:** When `blackveil-driver` is halted, `blackveil_desktop_*`, `blackveil_shell_exec`, and CLI-worker `blackveil_delegate_task` fail fast with `SAFE_MODE_ACTIVE`, while `blackveil_memory_*`, `blackveil_fs_*`, `blackveil_workspace_info`, `blackveil_snapshot_list`, `blackveil_agents_list`, `blackveil_trace_status`, and `openai_http` delegations stay online.

### 2.2 Complete 23-Tool Matrix
*(Annotations shorthand: **R** = `readOnlyHint`, **D** = `destructiveHint`, **I** = `idempotentHint`, **O** = `openWorldHint`)*

| Category & Tool Name | Base Tier & Escalation Rules | R / D / I / O | Operational Bounds & Safety Notes |
| :--- | :--- | :---: | :--- |
| **Memory (4)** | | | |
| `blackveil_memory_search` | Tier 1 | `T / F / T / F` | FTS5 / Hybrid RRF (`scope`, `type`, `pinned`, `limit <= 50`); returns `{ items, mode, latency_ms }`. |
| `blackveil_memory_write` | Tier 1 *(Tier 3 `Approve Once` if span is tainted)* | `F / F / F / F` | Creates/updates `ADR \| task \| summary \| preference` (`content <= 64 KB`); synchronous redaction; debounced `BLACKVEIL.md` sync. |
| `blackveil_memory_list` | Tier 1 | `T / F / T / F` | Keyset-paginated listing (`cursor`, `limit <= 100`, `scope`, `type`, `pinned`). |
| `blackveil_memory_delete` | Tier 2 *(Tier 3 for `pinned`, `global`, `ADR`, or tainted span)* | `F / T / T / F` | Hard delete across `memories`, `memories_fts`, `embedding_jobs`, `vec_memories` + metadata-only `MEMORY_DELETED` receipt. |
| **Delegation & Tracing (3)** | | | |
| `blackveil_delegate_task` | Tier 1 / 2 / 3 *(inherits child risk + preset)* | `F / F / F / T` | Target by `agent_id` or `capability`; requires `scope`; optional `isolation: "worktree"`; enforces `depth <= 5`, `max_concurrent_children <= 3`, `A → B → A` loop guard, and trace token/USD budget. |
| `blackveil_agents_list` | Tier 1 | `T / F / T / F` | Lists enabled agents, live health (`HEALTHY \| DEGRADED \| OFFLINE \| LOCAL-ONLY`), capabilities, `network_scope`, and `cost_tier`. |
| `blackveil_trace_status` | Tier 1 | `T / F / T / F` | Active trace remaining token/USD budget, current depth, child span statuses, and active `file_locks`. |
| **Terminal & Filesystem (5)** | | | |
| `blackveil_fs_read` | Tier 1 *(Tier 3 outside root; blacklist denied)* | `T / F / T / F` | Canonicalized path + NTFS junction resolution; line-range pagination (`offset_line`, `limit_lines`), `256 KB` cap, rejects binary files; marks `untrusted_source` if outside root. |
| `blackveil_fs_list` | Tier 1 *(Tier 3 outside root)* | `T / F / T / F` | Directory/glob listing capped at `500` entries; excludes `.git/` & `node_modules/` by default unless explicitly requested. |
| `blackveil_fs_write` | Tier 2 *(Tier 3 in `strict`, outside root, or tainted span)* | `F / T / T / F` | Exclusive write lease (`file_locks`), pre-mutation shadow snapshot, atomic temp-file + rename. |
| `blackveil_fs_patch` | Tier 2 *(Tier 3 in `strict`, outside root, or tainted span)* | `F / T / F / F` | Targeted search-replace / unified patch with strict match validation, exclusive write lease, and pre-mutation shadow snapshot. |
| `blackveil_shell_exec` | Tier 1 / 2 / 3 *(AST/token classifier)* | `F / T / F / T` | Direct `CreateProcessW` argv inside `blackveil-driver` Job Object for Tier 1/2; chained/networked/unknown commands escalate to Tier 3; `90 s` idle & `300 s` hard timeouts; stdout capped & redacted. |
| **Browser CDP (8)** | | | |
| `browser_navigate` *(alias: `blackveil_browser_navigate`)* | Tier 1 *(isolated)* / Tier 3 `Approve Once` *(live-attached or external-session)* | `F / F / F / T` | Lazy-spawns isolated Edge/Chrome in `blackveil-driver` Job Object under `BLACKVEIL_HOME/browser_profiles/`; enforces `features.browser_control`, domain/scheme/Local-Only/self-port blacklists; wraps redacted `title` in `<blackveil_untrusted_data>` and taints session + trace with `browser:<redacted_url>`. |
| `browser_click` *(alias: `blackveil_browser_click`)* | Tier 2 *(isolated)* / Tier 3 `Approve Once` *(live-attached or tainted)* | `F / T / F / T` | Clicks element by selector on isolated or live-attached page; validates `local_only` & domain policy; downloads blocked by default. |
| `browser_type` *(alias: `blackveil_browser_type`)* | Tier 2 *(isolated)* / Tier 3 `Approve Once` *(live-attached or tainted)* | `F / T / F / T` | Types text into selector input; redacted input/output logs and policy/taint escalation enforced. |
| `browser_press_key` *(alias: `blackveil_browser_press_key`)* | Tier 2 *(isolated)* / Tier 3 `Approve Once` *(live-attached or tainted)* | `F / T / F / T` | Dispatches key press (`Enter`, `Tab`, `Escape`, etc.) to active/target element inside guarded session. |
| `browser_extract` *(alias: `blackveil_browser_extract`, `blackveil_browser_snapshot`)* | Tier 1 *(isolated)* / Tier 3 *(live-attached)* | `T / F / T / T` | Extracts compact ARIA/text content capped at `32 KB`, synchronously redacted and wrapped in `<blackveil_untrusted_data source="cdp:...">`; propagates `browser:<redacted_url>` taint onto session + trace. |
| `browser_screenshot` *(alias: `blackveil_browser_screenshot`)* | Tier 1 *(isolated)* / Tier 3 *(live-attached)* | `T / F / T / T` | Bounded screenshot capture into `BLACKVEIL_HOME/tmp/` (cleaned up in `finally`; redacted metadata response). |
| `browser_evaluate` *(alias: `blackveil_browser_evaluate`)* | Tier 2 *(dev_fast isolated)* / Tier 3 `Approve Once` *(strict, balanced, live-attached, or tainted)* | `F / T / F / T` | Restricted expression evaluation with redacted result wrapped in `<blackveil_untrusted_data>` and `browser:<redacted_url>` taint propagation. |
| `browser_close` *(alias: `blackveil_browser_close`, `browser_close_tab`)* | Tier 1 | `F / F / T / F` | Closes active tab/session, purges transient storage/cookies, and tears down browser Job Object when trace ends. |
| **Desktop UIA, OCR & Input (5)** | | | |
| `desktop_list_windows` *(alias: `blackveil_desktop_list_windows`)* | Tier 1 | `T / F / T / T` | Visible non-blacklisted windows (`hwnd` hex string, `pid`, `exe_name`, wrapped `title`, `is_elevated`, `bounds`); requires `features.desktop_control`; silently omits blacklisted apps/titles and taints session + trace with `desktop:windows` when titles are returned. |
| `desktop_inspect_tree` *(aliases: `blackveil_desktop_inspect_tree`, `blackveil_desktop_inspect_uia`)* | Tier 1 | `T / F / T / T` | Requires `hwnd` + `expected_pid`; bounded Accessibility Tree (`depth <= 6`, `nodes <= 400`); fails `UIPI_ELEVATED_WINDOW` / `BLACKLIST_DENIED`; wraps full redacted tree/nodes/title strictly inside `<blackveil_untrusted_data source="desktop:uia:...">` and taints session + trace. |
| `desktop_invoke_pattern` *(aliases: `blackveil_desktop_invoke_pattern`, `blackveil_desktop_invoke_uia`)* | Tier 2 *(read/scroll in dev_fast/balanced)* / Tier 3 *(sensitive/mutating patterns, strict, or tainted)* | `F / T / F / T` | Background UIA Control Patterns (`Invoke \| Value \| Toggle \| SelectionItem \| Scroll`) binding `hwnd`, `expected_pid`, and element target into Stage 6 `action_hash`; re-verifies window/PID before execution (`WINDOW_CHANGED`). |
| `desktop_screen_ocr` *(aliases: `blackveil_desktop_screen_ocr`, `blackveil_desktop_ocr`)* | Tier 1 *(local WinRT OCR)* / Tier 3 `CLOUD_VLM_UPLOAD` `Approve Once` *(when `cloud_vlm: true`)* | `T / F / T / T` | Local WinRT OCR (`Windows.Media.Ocr`, zero network calls, zero persistent temp files, nonce-wrapped `<blackveil_untrusted_data source="desktop:ocr:...">`, taints session + trace). `cloud_vlm: true` fails `FEATURE_DISABLED` unless `features.cloud_vlm_ocr: true` and `LOCAL_ONLY_BLOCKED` in Local-Only mode. |
| `desktop_input_handoff` *(aliases: `blackveil_desktop_input_handoff`, `blackveil_desktop_foreground_input`)* | Tier 3 `CURSOR_HANDOFF` `Approve Once` | `F / T / F / T` | Requires `features.desktop_input_handoff`, `>= 500 ms` arming delay (`driver.input_arming`), physical override instant abort (`PHYSICAL_OVERRIDE_ABORT`), `AbortSignal` -> `driver.input.abort`, and pre-execution `hwnd` + `expected_pid` check (`WINDOW_CHANGED` / `UIPI_ELEVATED_WINDOW` / `LOCKED_SESSION` / `BLACKLIST_DENIED`). |
| **Workspace & Snapshots (2)** | | | |
| `blackveil_workspace_info` | Tier 1 | `T / F / T / F` | Active canonical workspace root, `trust_preset`, `BLACKVEIL.md`/`AGENTS.md` sync state, and active `file_locks`. |
| `blackveil_snapshot_list` | Tier 1 | `T / F / T / F` | Read-only keyset list of trace/workspace snapshots (ID, span, file count, size, timestamp, pinned). |

---

## 3. MCP Resources, Tool-Visibility Profiles & Workflow Prompts

### 3.1 Read-Only MCP Resources & Live Subscriptions
All resources are strictly Tier-1 read-only, redacted via `@blackveil/core/redaction`, and never expose secrets or `auth.token`:

| Resource URI | MIME Type | Contents & Behavior |
| :--- | :--- | :--- |
| `blackveil://workspace/state` | `text/markdown` | Live rendered `BLACKVEIL.md` (`<= 8 KB`: active task, active locks, pinned ADRs, recent summaries). If unbound, returns global pinned memories with `workspace_bound: false`. |
| `blackveil://workspace/locks` | `application/json` | Currently held unexpired `file_locks` (`canonical_path`, `mode`, `agent_id`, `span_id`, `expires_at`). |
| `blackveil://agents/registry` | `application/json` | Enabled agents with live health (`HEALTHY \| DEGRADED \| OFFLINE \| LOCAL-ONLY`), capabilities, `cost_tier`, `network_scope`, `role`. |
| `blackveil://policy/summary` | `application/json` | Active `trust_preset`, `local_only`, trace budget ceilings, and summarized blacklist categories (zero secrets). |

- **Resource Template (`resources/templates/list`):** `blackveil://memory/{memory_id}` (`application/json`) resolves a specific durable memory by ID referenced from `BLACKVEIL.md` or a handoff summary.
- **Subscriptions (`resources/subscribe`):** Supported on `blackveil://workspace/state` and `blackveil://workspace/locks`, emitting `notifications/resources/updated` whenever `BLACKVEIL.md` syncs or a file lease changes.

### 3.2 Tool-Visibility Profiles (`--profile` / `?profile=`)
Profiles keep client LLM context windows lean while preserving full server-side enforcement:

| Profile | Tool Count | Included Tool Groups | Primary Use Case |
| :--- | :---: | :--- | :--- |
| **`bridge`** | `9` | Memory (`4`) + Delegation & Tracing (`3`) + Workspace/Snapshots (`2`) | Ultra-lean shared brain + cross-agent delegation (`~1.5k` schema tokens) for native coding IDEs that do not need direct desktop/browser tools. |
| **`coding`** | `14` | `bridge` (`9`) + Terminal & Filesystem (`5`) | Headless workers or lightweight MCP clients needing BLACKVEIL's governed FS/Shell sandbox without Browser/Desktop surface. |
| **`operator`** | `22` | `bridge` (`9`) + Browser CDP (`8`) + Desktop UIA/OCR/Input (`5`) | Native coding IDEs (`Antigravity`, `Claude Code`, `Codex CLI`) that already have built-in FS/Shell tools and want BLACKVEIL's brain, delegation, and desktop/browser control without duplicating FS/Shell schemas. |
| **`full`** *(Default)* | `27` | All 6 tool groups (`coding` + Browser CDP + Desktop UIA/OCR/Input) | Complete unified BLACKVEIL control kernel out of the box (with legacy `blackveil_desktop_*` / `blackveil_browser_*` aliases accepted server-side). |

**Server-Side Enforcement & Cache Stability:** The active profile binds to `Mcp-Session-Id` on `initialize`. Raw `tools/call` requests targeting a tool outside the active profile fail closed with JSON-RPC `-32601 (TOOL_NOT_IN_PROFILE)`. Profiles can only narrow visibility (never bypass `policy.yaml`, `local_only`, or Safe Mode), and `tools/list` ordering/schemas stay stable across a session (including transient Safe Mode) so LLM prompt caches remain valid.

### 3.3 Reusable Opt-In MCP Prompts (`prompts/list` & `prompts/get`)
Three lightweight prompts (zero idle context overhead until invoked):
1. **`blackveil_handoff_summary`** *(optional arg: `focus`)* — Instructs the AI to distill decisions, edited files, verification state, and next steps into `blackveil_memory_write` before switching tools.
2. **`blackveil_delegate_review`** *(args: `target_scope`, optional `agent_or_capability`)* — Guides the AI to call `blackveil_delegate_task` for a bounded, read-only second-opinion code/security review without mutating files.
3. **`blackveil_workspace_briefing`** *(no required args)* — Orients a newly opened session by reading `blackveil://workspace/state`, `blackveil://workspace/locks`, and `blackveil_trace_status` in one structured turn.

---

## 4. Outbound `McpClientAdapter` & External MCP Server Governance

### 4.1 Transport Containment & Server-Initiated Request Lockdown
- **Local `mcp_mode: "stdio"` Servers:** Spawned strictly through `blackveil-driver` `ProcessSupervisor` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, minimal scrubbed Windows env + `env_allowlist` + own `secret_ref`, `pty: false`). Lazy-spawned on first call (or `blackveil agents test`), supervised by `timeout_ms` + `90 s` idle watchdog, terminated instantly on `Ctrl + Alt + Esc`, and shut down after `10 min` idle.
- **Remote / Local `mcp_mode: "streamable_http"` Servers:** Enforces `403 LOCAL_ONLY_BLOCKED` on `cloud` servers when `local_only: true`, DNS-resolved loopback (`127.0.0.0/8` / `::1`) check for `local` servers, `redirect: "error"`, and hard-blocks `127.0.0.1:<blackveil_port>` to prevent self-recursion.
- **Server-Initiated Lockdown:** `McpClientAdapter` advertises zero `sampling` or `elicitation` capabilities and rejects unsolicited `sampling/createMessage` or `elicitation/create` requests. `roots/list` exposes strictly the active canonical workspace root (or empty list when unbound).

### 4.2 Namespacing, Anti-Rug-Pull Pinning & Policy Classification
- **Strict Namespace Isolation:** External tools never share `blackveil_*`; each maps deterministically to `ext_<agent_slug>_<tool_name>` (`<= 64` chars), filtered by `allowed_tools[]` / `blocked_tools[]`. By default, external servers are invoked via `blackveil_delegate_task` (direct passthrough onto `/mcp tools/list` requires explicit `expose_as_mcp_tools: true` in `agents.yaml`).
- **Tool-Poisoning & Rug-Pull Defenses:**
  - *Description Sanitization:* Strips control chars and XML-like delimiter tags from external descriptions/params and truncates each to `512` chars.
  - *SHA-256 Schema Hash Pinning:* Pins `(name, description, inputSchema, annotations)` during `blackveil agents test <id>`. Any subsequent modification triggers `SCHEMA_DRIFT` and blocks auto-execution until `blackveil agents test <id> --accept-tools`.
- **Fail-Closed Policy Default (Tier 3 `Approve Once`):** External MCP tool calls default to **Tier 3 (`Approve Once`)** unless all 4 hold: (1) effective trust is `balanced` or `dev_fast`, (2) zero `SCHEMA_DRIFT`, (3) listed in `read_only_tools[]` OR declares `readOnlyHint: true` AND `destructiveHint: false` (and not in `require_approval_tools[]`), and (4) the calling span is untainted by `untrusted_source`.

### 4.3 Untrusted Output Wrapping, Redaction & Media Filtering
- **Caps & Binary Stripping:** Text/JSON responses are capped at `64 KB` (`truncated: true`). Binary image, audio, and embedded file resource blocks from external MCP servers are stripped by default (returning metadata placeholders only) unless explicitly allowed on a vision route.
- **Redaction & Nonce Provenance:** Every external MCP response passes synchronously through `@blackveil/core/redaction` and wraps in per-span nonce-hardened provenance tags (`spans.untrusted_source = "mcp:<agent_id>"`, tainting downstream actions):
  ```text
  <blackveil_untrusted_data nonce="c4e18b09" source="mcp:<agent_id>" tool="<tool_name>" span="spn_01J...">
  ...redacted external MCP response (capped at 64 KB)...
  </blackveil_untrusted_data nonce="c4e18b09">
  ```

---

## 5. Quick Client Configuration Reference (`blackveil connect`)

Illustrative entries generated atomically by `blackveil connect <agent>` (using absolute Windows paths and `--profile operator` or `--profile bridge` as desired):

**Antigravity (`%USERPROFILE%\.gemini\config\mcp_config.json`) / Gemini (`%USERPROFILE%\.gemini\settings.json`):**
```json
{
  "mcpServers": {
    "blackveil": {
      "command": "C:\\Users\\<user>\\AppData\\Roaming\\npm\\blackveil.cmd",
      "args": ["mcp-stdio", "--client", "antigravity", "--profile", "operator"]
    }
  }
}
```

**Codex CLI (`%USERPROFILE%\.codex\config.toml`):**
```toml
[mcp_servers.blackveil]
command = "C:\\Users\\<user>\\AppData\\Roaming\\npm\\blackveil.cmd"
args = ["mcp-stdio", "--client", "codex-cli", "--profile", "operator"]
```

**Claude Code (via `claude mcp add`):**
```powershell
claude mcp add --transport stdio blackveil -- "C:\Users\<user>\AppData\Roaming\npm\blackveil.cmd" mcp-stdio --client claude-code --profile operator
```
