# BLACKVEIL (`blackveil-os`) — Integrations & Adapters Specification

| Field | Value |
| :--- | :--- |
| **Document Version** | `v1.0-draft` |
| **Status** | Pre-Alpha — Active Architecture |
| **Config File** | `~/.blackveil/agents.yaml` (`version: 1`, Zod v4 fail-closed) |
| **Core Package** | `@blackveil/adapters` (`cli-runner/`, `openai-http/`, `mcp/`, `browser-cdp/`) |
| **License** | Apache-2.0 |
| **Related Docs** | [Readme.md](./Readme.md) · [PRD.md](./PRD.md) · [ARCHITECTURE.md](./ARCHITECTURE.md) · [API.md](./API.md) · [AUTHENTICATION_AND_SECURITY.md](./AUTHENTICATION_AND_SECURITY.md) · [MCP_CONNECTION.md](./MCP_CONNECTION.md) |

---

## 1. `agents.yaml` Schema & Canonical Preset Matrix

### 1.1 `defaults:` Block (Global Orchestration & Budget Guardrails)
Schema version **`version: 1`** is strictly validated by Zod v4 on startup and reload (malformed YAML fails closed without replacing the active config):

- `max_trace_tokens: 200000` & `max_trace_usd: 1.00` — hard trace-level ceiling enforced across parent + all delegated child spans.
- `max_depth: 3` — user-tunable up to the immutable kernel hard ceiling of `5`.
- `max_concurrent_children: 3` — fan-out semaphore per trace.
- `max_trace_spans: 15` — maximum total spans per root trace.
- `timeout_ms: 300000` — 5-minute per-task default deadline (hard ceiling `900000 ms` / 15 minutes).
- `idle_timeout_ms: 90000` — 90-second no-output watchdog on CLI/streaming spans.
- `max_revisits: 0` — default `0`; `1` allowed only for explicit review/fix cycles before deterministic `LOOP_BLOCKED`.
- `fallback_policy`: `{ on_offline: true, on_degraded: false, on_local_only_block: true, respect_cost_ceiling: true, max_fallback_hops: 2 }` — governs deterministic capability-chain failover.

### 1.2 `agents:` Map Schema (Discriminated by `transport`)
Every entry under `agents.<canonical_id>` combines a shared envelope with a Zod discriminated union for its transport:

- **Common Fields:**
  - `tier`: `"tier1" | "tier2" | "custom"`
  - `role`: `"client" | "worker" | "bidirectional"` *(prevents delegating outbound subtasks to client-only IDEs or registering HTTP-only workers as MCP clients)*
  - `enabled`: `boolean`
  - `network_scope`: `"local" | "cloud"` *(Local-Only Mode deterministically blocks all `cloud` entries; `openai_http` entries marked `local` must resolve strictly to `127.0.0.1` / `::1`)*
  - `transport`: `"mcp" | "cli" | "openai_http"`
  - `capabilities`: `string[]` *(canonical vocabulary: `deep-code`, `architecture`, `fast-edit`, `local-fast`, `vision`, `cheap-summary`, `web-research`, `long-context`)*
  - `priority`: `number` *(lower = higher routing preference within a capability match)*
  - `cost_tier`: `"free_local" | "low" | "medium" | "high"`
  - `trust_level`: `"strict" | "balanced" | "dev_fast"` *(monotonic rule: effective trust is always `stricter(workspace.trust_preset, agent.trust_level)`)*
  - `timeout_ms?`: `number`, `max_revisits?`: `0 | 1`, `health_check`: `{ mode: "version_cmd" | "http_models" | "mcp_ping", timeout_ms: 3000, min_version?: string }`
- **Transport-Specific Discriminated Fields:**
  - `transport: "cli"` → `command`, `args[]`, `pty: boolean`, `output_mode: "text" | "stream_json"`, `env_allowlist[]`, `secret_ref?`.
  - `transport: "mcp"` → `mcp_mode: "stdio" | "streamable_http"`, `command + args[]` *(stdio)* or `server_url` *(Streamable HTTP)*, `env_allowlist[]`, `secret_ref?`.
  - `transport: "openai_http"` → `base_url`, `api_style: "chat_completions" | "responses"`, `model`, `secret_ref?` *(omitted for local Ollama)*, `max_context_tokens`, `pricing: { input_per_1m, output_per_1m, cached_input_per_1m? }`.
- **Zero-Plaintext `secret_ref` Rule:** Zod enforces `^cred://blackveil/[a-zA-Z0-9._-]+$` or `^\$\{[A-Z0-9_]+\}$`—any literal API key fails validation immediately with an actionable `blackveil secret set` prompt.

### 1.3 Canonical Preset Matrix (9 Launch AIs + Custom)
| Canonical ID | Tier | Role | Default Transport | Network | Default Capabilities & Notes |
| :--- | :---: | :---: | :--- | :---: | :--- |
| `antigravity` | `tier1` | `bidirectional` | `mcp` + `cli` (`agy`) | `cloud` | `architecture`, `deep-code`, `long-context` (auto-wires `mcp_config.json`) |
| `claude-code` | `tier1` | `bidirectional` | `cli` (`claude -p`) + `mcp` | `cloud` | `deep-code`, `architecture`, `fast-edit` (`claude mcp add`) |
| `codex-cli` | `tier1` | `bidirectional` | `cli` (`codex exec`) + `mcp` | `cloud` | `deep-code`, `fast-edit` (`codex mcp add`, reads `AGENTS.md` natively) |
| `gemini` | `tier1` | `bidirectional` | `cli` (`gemini -p`) + `mcp` | `cloud` | `long-context`, `deep-code`, `vision` (atomic JSON merge into `%USERPROFILE%\.gemini\settings.json`) |
| `ollama` | `tier1` | `worker` | `openai_http` (`http://127.0.0.1:11434/v1`, `chat_completions`) | `local` | `local-fast`, `cheap-summary` (`free_local`; always online in Local-Only Mode) |
| `opencode` | `tier2` | `bidirectional` | `cli` + `mcp` (`opencode mcp add`) | `cloud` *(or `local`)* | `deep-code`, `fast-edit` (provider-agnostic open-source coding CLI) |
| `meta-muse` | `tier2` | `worker` | `openai_http` (`responses`, e.g., `muse-ember-1.0` / `muse-spark`) | `cloud` | `cheap-summary`, `fast-edit`, `long-context` (`$0.10/$0.50` per 1M ref on `muse-ember-1.0`) |
| `xai-grok` | `tier2` | `worker` | `openai_http` (`https://api.x.ai/v1`, `responses`, e.g., `grok-4.7`) | `cloud` | `deep-code`, `web-research` (`$2.00/$6.00` per 1M ref on `grok-4.7`) |
| `nvidia-nim` | `tier2` | `worker` | `openai_http` (`https://integrate.api.nvidia.com/v1`, `chat_completions`) | `cloud` *(or `local`)* | `cheap-summary`, `deep-code`, `vision` (`cred://blackveil/nvidia_nim_key`) |
| `custom/*` | `custom` | User-defined | `mcp` \| `cli` \| `openai_http` | User-defined | Inherits all `defaults:` guardrails |

```yaml
# Example ~/.blackveil/agents.yaml excerpt
version: 1
defaults:
  max_trace_tokens: 200000
  max_trace_usd: 1.00
  max_depth: 3
  max_concurrent_children: 3
  timeout_ms: 300000
  idle_timeout_ms: 90000
  max_revisits: 0
  fallback_policy:
    on_offline: true
    on_degraded: false
    on_local_only_block: true
    respect_cost_ceiling: true
    max_fallback_hops: 2
agents:
  ollama:
    tier: tier1
    role: worker
    enabled: true
    network_scope: local
    transport: openai_http
    base_url: http://127.0.0.1:11434/v1
    api_style: chat_completions
    model: qwen2.5-coder:14b
    capabilities: [local-fast, cheap-summary]
    priority: 10
    cost_tier: free_local
    trust_level: balanced
    max_context_tokens: 32768
    pricing: { input_per_1m: 0, output_per_1m: 0 }
    health_check: { mode: http_models, timeout_ms: 3000 }
```

---

## 2. Headless CLI Adapter (`@blackveil/adapters/cli-runner`)

### 2.1 Process Execution & Atomic `stdin` EOF Delivery
Every headless CLI runs inside `blackveil-driver`'s `ProcessSupervisor` (`CREATE_SUSPENDED` → Windows Job Object `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` → `ResumeThread`), defaulting to clean redirected `stdin`/`stdout`/`stderr` pipes (`pty: false`; ConPTY allocated only if `pty: true`). Prompts are sent over UTF-8 `stdin` (avoiding Windows' 32 KB `CreateProcessW` argv ceiling and escaping bugs) followed immediately by `proc.write_stdin(..., { close_stdin: true })` so non-TTY readers begin immediately without hanging. Prompts exceeding `128 KB` fall back to an owner-ACL temp file inside the scoped worktree/`tmp/` deleted on span exit.

| Agent ID | Base Invocation Flags | Prompt Delivery | Structured Stream Notes |
| :--- | :--- | :--- | :--- |
| `claude-code` | `claude -p --output-format stream-json --verbose --include-partial-messages` | Raw UTF-8 prompt on `stdin` + EOF | `--verbose` required with `stream-json`; emits token deltas, tool calls, usage, and result |
| `codex-cli` | `codex exec --json --ephemeral` | Raw UTF-8 prompt on `stdin` + EOF | `--ephemeral` avoids cluttering interactive history; immediate EOF prevents pipe hang |
| `gemini` | `gemini -p "" --output-format stream-json` | Piped UTF-8 prompt on `stdin` + EOF | Streams NDJSON events cleanly to `stdout`; diagnostics stay on `stderr` |
| `antigravity` | `agy --input-format stream-json --output-format stream-json` | Single NDJSON line `{"event":"user","message":{"content":"..."}}` + EOF | Emits `init → step_update → result`; never combine `-p` with `--input-format stream-json` |
| `opencode` | `opencode run --format json --archived` | Raw UTF-8 prompt on `stdin` + EOF | `--archived` keeps runs out of inbox; accepts exit-0 accumulated text if final event is omitted |

**Normalized `CliStreamEvent` Parser:** Reads `stdout` line-by-line via a bounded `256 KB` line buffer into canonical events (`assistant_delta`, `tool_call`, `usage`, `final_result`, `error`), safely skipping unknown discriminators and capturing non-JSON startup notices as diagnostic text. All text deltas and errors pass synchronously through `@blackveil/core/redaction`.

### 2.2 Environment Scrubbing & Tamper-Resistant Call-Tree Stitching
- **Sanitized Windows Base Env:** Constructed from scratch (never inheriting `process.env` wholesale), passing only `PATH`, `PATHEXT`, `SYSTEMROOT`, `WINDIR`, `COMSPEC`, `TEMP`, `TMP`, `USERPROFILE`, `HOME`, `HOMEDRIVE`, `HOMEPATH`, `APPDATA`, `LOCALAPPDATA`, `TERM=dumb`, `NO_COLOR=1`, `CI=1`. Appends only `agents.<id>.env_allowlist` plus that agent's own resolved `secret_ref`—unrelated keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `XAI_API_KEY`, `NVIDIA_API_KEY`, `BLACKVEIL_AUTH_TOKEN`) never leak across agents.
- **Call-Tree Context Stitching:** Injects `BLACKVEIL_TRACE_ID`, `BLACKVEIL_SPAN_ID`, `BLACKVEIL_DEPTH`, `BLACKVEIL_PARENT_AGENT`, and an ephemeral per-span HMAC (`BLACKVEIL_CALL_SIG`). When a delegated CLI calls BLACKVEIL's MCP tools, `blackveild` verifies `BLACKVEIL_CALL_SIG` against the active running parent span and computes `child_depth = parent.depth + 1` server-side, preventing ancestry spoofing or `depth <= 5` bypasses.

### 2.3 Health Checks & Watchdogs
- **`healthCheck()` (`3 s` timeout):** Runs `<cmd> --version` via `ProcessSupervisor` (sanitized env, `pty: false`): missing/timeout/non-zero → `OFFLINE`; semver `< min_version` or unparseable → `DEGRADED`; passing → `HEALTHY` (records version + latency ms).
- **Watchdogs:** `90 s` idle watchdog resets on every `stdout`/`stderr` chunk (on expiry: `proc.kill_job(job_id, "idle_timeout")` → `408 IDLE_TIMEOUT`); `timeout_ms` (`300 s` default) enforces a hard ceiling regardless of ongoing output.

---

## 3. OpenAI-Compatible HTTP Adapter & Local Embeddings (`@blackveil/adapters/openai-http`)

### 3.1 `OpenAiHttpAdapter`
- **Transport & Cancellation:** Uses native Node 22+ `fetch` with `redirect: "error"` and a combined `AbortSignal` (`timeout_ms`, `90 s` SSE idle watchdog, and `Ctrl + Alt + Esc` cancellation).
- **Dual API Dialect Support:**
  - `chat_completions` → `POST <base_url>/chat/completions` (`stream: true`, `stream_options: { include_usage: true }`, optional `supports_stream_usage: false` override).
  - `responses` → `POST <base_url>/responses` (`stream: true` SSE normalizing `response.output_text.delta` and `response.completed.usage`).
- **Pre-Flight Local-Only & Loopback Guard:** If `local_only: true` and `network_scope === "cloud"`, aborts immediately with `403 LOCAL_ONLY_BLOCKED` (zero socket opened). If `network_scope === "local"`, validates hostname and DNS-resolved IP against `127.0.0.0/8` or `::1`.
- **Bounded Pre-First-Byte Retries:** Max `2` retries with jittered exponential backoff (honoring `Retry-After` capped at `15 s`) strictly on `429`, `5xx`, and connection resets *before* the first SSE payload byte. Never retries `400`, `401`, `403`, `404`, `AbortError`, or mid-stream drops.
- **Token & USD Accounting:** Uses server-reported prompt/completion/cached usage or falls back to `Math.ceil(chars / 4)` (`usage_estimated: true`), calculates `usd_cost` from `pricing`, and enforces `max_trace_tokens` / `max_trace_usd`.

### 3.2 Local Embeddings Provider (Optional `sqlite-vec` Hybrid)
- **Ollama Default (`config.yaml` `embeddings:`):** `provider: "ollama"`, `base_url: "http://127.0.0.1:11434"`, `model: "nomic-embed-text"` (or `mxbai-embed-large`), calling `POST /api/embed` in batches up to `16` items per `embedding_jobs` tick, with a `120 ms` hard query-time cap during `/memory` search.
- **Zero-Ollama Fallback (`provider: "onnx"`):** Loads a quantized local model inside a lazy-spawned Node `worker_threads` worker that exits after `5 minutes` of idle time.
- **Model/Dimension Safety:** `VectorIndexManager` checks returned embedding dimensions against `brain_meta` (`embed_provider`, `embed_model`, `embed_dim`); on change, it rebuilds `vec_memories` and re-enqueues durable memories while FTS5 search stays online uninterrupted.

---

## 4. Tier-1 Auto-Wiring (`blackveil connect` & `blackveil disconnect`)

`blackveil connect <agent>` defaults to wiring the absolute Windows path of `blackveil mcp-stdio` so rotating `~/.blackveil/auth.token` secrets are never copied into external IDE configs (`--transport http` targeting `http://127.0.0.1:4242/mcp` remains available when explicitly requested).

| Agent ID | Auto-Wiring Mechanism & Exact Config Target | Notes |
| :--- | :--- | :--- |
| `antigravity` | Atomic JSON merge into `%USERPROFILE%\.gemini\config\mcp_config.json` *(or `.agents\mcp_config.json` with `--scope project`)* | Injects `mcpServers.blackveil`; preserves all existing servers & keys |
| `claude-code` | Runs `claude mcp add --transport stdio blackveil -- <abs_blackveil_bin> mcp-stdio` *(or atomic JSON merge into `~/.claude.json` / `.mcp.json` fallback)* | `disconnect` runs `claude mcp remove blackveil` |
| `codex-cli` | Runs `codex mcp add blackveil -- <abs_blackveil_bin> mcp-stdio` *(or comment-preserving TOML merge of `[mcp_servers.blackveil]` in `%USERPROFILE%\.codex\config.toml`)* | Shared across Codex CLI, IDE extension, and desktop app |
| `gemini` | Atomic JSON merge into `%USERPROFILE%\.gemini\settings.json` (`mcpServers.blackveil`) | Preserves existing `mcp.allowed` / `mcp.excluded` rules |
| `ollama` | Verifies `GET http://127.0.0.1:11434/api/tags`, detects chat + embedding models, enables `ollama` in `agents.yaml` | Prints `ollama pull nomic-embed-text` hint if no embed model found |

**Non-Destructive Safety Guarantees:** Creates a timestamped `<config>.blackveil.<ts>.bak` before every edit; commits via same-directory `.tmp` + atomic rename (with Windows retry backoff); supports `--dry-run` unified diff preview; verifies post-connect MCP handshake; and cleanly reverses via `blackveil disconnect <agent>` (creating a `.bak` first).

---

## 5. Browser Integration (`@blackveil/adapters/browser-cdp` via `playwright-core`)

- **Zero Bundled Browser Download:** Auto-discovers Windows browsers in order: (1) explicit `browser.executable_path` in `config.yaml`, (2) system Microsoft Edge (`msedge.exe`), (3) system Google Chrome (`chrome.exe`).
- **Default Isolated Mode:** Removes stale `DevToolsActivePort` inside `~/.blackveil/browser-profile/`, spawns Edge/Chrome inside `blackveil-driver`'s Job Object (`--user-data-dir=<BLACKVEIL_HOME>/browser-profile --remote-debugging-address=127.0.0.1 --remote-debugging-port=0 --no-first-run --no-default-browser-check --disable-background-networking --disable-extensions`), discovers the loopback port from `DevToolsActivePort` (polling up to `5 s`), connects via `playwright-core`, and closes cleanly after `10 min` idle (`browser.idle_timeout_ms: 600000`).
- **Opt-In Live Attach:** Connects via `chromium.connectOverCDP("http://127.0.0.1:<port>")` only after explicit Tier-3 approval (`LIVE_BROWSER_ATTACH`, `Approve Once` only). Rejects non-loopback CDP URLs and notes Chromium 136+ requires launching the live browser with a dedicated non-default `--user-data-dir` + `--remote-debugging-address=127.0.0.1 --remote-debugging-port=<port>`.
- **Mandatory Browser Security Middleware (Isolated & Live Attach):**
  - Pre-navigation & sub-resource guard (`context.route("**/*")`, `context.on("page")`, `frame-navigated`) intercepts all navigations, redirects, XHR/fetch, and popups before page load.
  - Hard-blocks `file://`, `chrome://`, `edge://`, `devtools://`, `view-source:`, `http://127.0.0.1:<blackveil_port>` (preventing self-UI control), plus all kernel/custom blacklisted domains.
  - When `local_only: true`, permits loopback dev targets (`127.0.0.1:*` / `localhost:*`, excluding `blackveild`'s port) and aborts external hosts with `403 LOCAL_ONLY_BLOCKED`.
  - Sets `acceptDownloads: false` unless explicitly approved, caps ARIA/DOM snapshots at `32 KB`, runs `@blackveil/core/redaction`, and wraps payloads in nonce-hardened `<blackveil_untrusted_data>` tags (`spans.untrusted_source = "cdp:<origin>"`).

---

## 6. Adding Custom Agents (`custom/*` — Zero Code Changes)

- **Declarative Registration:** Add any future CLI, local server (LM Studio `http://127.0.0.1:1234/v1`, `llama.cpp` `http://127.0.0.1:8080/v1`, vLLM, SGLang), external MCP server, or cloud OpenAI-compatible API directly under `agents:` in `~/.blackveil/agents.yaml`, store keys with `blackveil secret set <key>`, and verify via `blackveil agents test <id>`.
- **ID & Inheritance Rules:** IDs must match `^[a-z0-9][a-z0-9/_-]{1,40}$` (rejecting reserved `kernel`, `user`, `system`) and inherit all `defaults:` guardrails (`max_trace_tokens`, `max_trace_usd`, `max_depth`, `timeout_ms`, `idle_timeout_ms`, `env_allowlist` scrubbing, `local_only`, Secret Redaction Filter, Call-Tree tracing).
- **Zero-Code Transports:** `openai_http` handles any `/chat/completions` or `/responses` server; `cli` defaults to `output_mode: "text"` (UTF-8 `stdin` + EOF or `{{prompt_file}}` in `args[]`, bounded `stdout` capture); `mcp` connects to any external stdio/HTTP MCP server via `@modelcontextprotocol/client` v2.
- **4-Step Verification (`blackveil agents test <id> [--ping-prompt]`):** (1) Validate `agents.yaml` Zod v4 schema & zero plaintext keys, (2) verify `SecretStoreBackend`/env availability without printing values, (3) verify `network_scope` (loopback / Local-Only check), (4) execute live `adapter.healthCheck()` (and optional `--ping-prompt` through the Policy Kernel).
