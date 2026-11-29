# BLACKVEIL (`blackveil-os`) — Authentication & Security Specification

| Field | Value |
| :--- | :--- |
| **Document Version** | `v1.0-draft` |
| **Status** | Pre-Alpha — Active Architecture |
| **Security Model** | Fail-Closed Local Governance Kernel |
| **Privilege Level** | Standard User Integrity — Never Administrator / Never Session-0 |
| **License** | Apache-2.0 |
| **Related Docs** | [Readme.md](./Readme.md) · [PRD.md](./PRD.md) · [ARCHITECTURE.md](./ARCHITECTURE.md) · [DESIGN.md](./DESIGN.md) · [DATABASE.md](./DATABASE.md) · [API.md](./API.md) |

---

## 1. Threat Model & Explicit Trust Boundaries

### 1.1 Explicit Trust Boundaries
1. **Untrusted External Content → Agent Context:** Web DOMs, OCR text, external/outside-root files, and arbitrary shell outputs are treated strictly as untrusted data (never trusted instructions) and tagged with `untrusted_source` provenance.
2. **Connected Agents → `blackveild` Policy Kernel:** All connected AI tools (Tier-1 and Tier-2) are treated as untrusted, fallible callers. Every MCP or delegated invocation must pass through the deterministic 10-stage fail-closed Policy Kernel.
3. **Browser / Local Network → `127.0.0.1:4242`:** Any browser tab or unauthenticated local process is treated as untrusted until it passes loopback `Host`/`Origin` validation and `crypto.timingSafeEqual` Bearer or session-cookie verification.
4. **`blackveild` (Node.js) → `blackveil-driver` (Rust) → Windows OS:** OS-level operations cross an anonymous `stdin`/`stdout` NDJSON pipe with `expected_pid` TOCTOU verification, Windows Job Object containment, and Windows UIPI enforcement.

### 1.2 Threats Explicitly In Scope (Mitigated in v1)
- **Prompt-Injected / Hallucinating Agents:** Attempting to read `.env`, `~/.ssh`, or browser/credential stores; escape workspace roots via NTFS junctions, symlinks, or case-insensitive path tricks; run destructive or networked shell commands; hijack foreground input; or tamper with `~/.blackveil/policy.yaml` / `agents.yaml`.
- **Human Approval Fatigue & Deceptive Tier-3 Requests:** Bursty or misleading Tier-3 prompts attempting to trigger accidental keyboard rubber-stamping or piggyback repeated dangerous actions onto a single grant (mitigated by zero bare-key Approve, `350 ms` arming delay, Burnt Ochre `UNTRUSTED` banners, and restricting `CURSOR_HANDOFF`, `CLOUD_VLM_UPLOAD`, and irreversible actions strictly to `Approve Once`).
- **Cross-Agent Collisions & Runaway Loops:** Concurrent file corruption across parallel agents, infinite `A → B → A` delegation cycles, depth explosions (`> 5`), or runaway cloud token/USD burn.
- **Browser-Based Localhost Attacks & Local Multi-User Exposure:** Malicious browser tabs attempting DNS rebinding, CSRF, open redirects on `/auth/callback`, or unauthorized WebSocket attachment against `127.0.0.1:4242`; and other non-admin Windows accounts on the same machine attempting to read `~/.blackveil/` files (mitigated by owner-only NTFS ACLs + Windows Credential Manager).
- **Accidental Secret Exfiltration & Persistence:** API keys, bearer tokens, JWTs, or private keys echoed by tools leaking into `brain.db`, `BLACKVEIL.md`, JSONL logs, Windows Toasts, IPC logs, or WebSocket streams.
- **Orphaned / Unresponsive Child Processes & Stuck Input:** Hung CLIs, detached child process trees surviving a daemon crash, or stuck `Ctrl`/`Alt`/`Shift`/`Win` keys after an aborted `SendInput` handoff.

### 1.3 Threats Explicitly Out of Scope for v1
- **Already-Compromised Windows User Account or Local Administrator Malware:** Any malicious code already running under the user's own Windows session (or as `SYSTEM`/Administrator) can read user-owned files and memory directly.
- **Kernel Rootkits, Physical / Evil-Maid Attacks & Full VM Containment:** BLACKVEIL is a local developer governance kernel, not a Hyper-V/VM sandbox designed to contain intentionally malicious compiled binaries.
- **Elevated (Administrator / UAC) Desktop Automation:** Intentionally blocked by Windows UIPI (`403 UIPI_ELEVATED_WINDOW`); `blackveild` and `blackveil-driver` run strictly at standard user integrity level.
- **Unmediated External Tool Execution:** Direct shell or filesystem mutations run by external IDEs or terminals outside BLACKVEIL's MCP/CLI/Driver boundary cannot be intercepted or rolled back by `blackveild`.

---

## 2. OS Filesystem Hardening (`BLACKVEIL_HOME`) & Session Cryptography

### 2.1 Owner-Only NTFS ACL Hardening
- **Protected Scope:** Enforced on `BLACKVEIL_HOME` (`~/.blackveil/`), `auth.token`, `brain.db` (+ `-wal`/`-shm`), `tmp/`, `backups/`, `snapshots/`, and `logs/`.
- **Exact Windows DACL Policy:**
  - Applied natively via Win32 `SetNamedSecurityInfoW` in `blackveil-driver` (with a locale-safe `icacls` fallback during `blackveil init` using raw SIDs—never English group names).
  - Sets `PROTECTED_DACL_SECURITY_INFORMATION` (disabling inheritance from `%USERPROFILE%`), strips `Everyone` (`S-1-1-0`), `Users` (`S-1-5-32-545`), and `Authenticated Users` (`S-1-5-11`), and grants Full Control (`F`, `OI;CI` on directories) strictly to:
    1. Current user's resolved SID (`S-1-5-21-...`)
    2. `NT AUTHORITY\SYSTEM` (`*S-1-5-18`, required for Windows OS, Defender, and Volume Shadow Copy stability)
- **Zero-Race Creation & Boot Verification:** `BLACKVEIL_HOME` is hardened before any child or `.tmp` file is created. On every `blackveild` startup, the daemon verifies effective DACLs on `BLACKVEIL_HOME`, `auth.token`, and `tmp/`—auto-remediating or failing closed if remediation fails (or if placed on a non-NTFS volume without ACL support).
- **Future macOS / Linux Parity:** Enforce `0700` on `BLACKVEIL_HOME` and subdirectories, and `0600` on `auth.token`, `brain.db`, and `tmp/*`.

### 2.2 Session Token, Launch Ticket & Cookie Cryptography (`node:crypto` CSPRNG)
- **`auth.token` (CLI & Local Service Bearer Token):**
  - `32` bytes (`256-bit`) from `crypto.randomBytes(32)`, base64url-encoded (`43` chars).
  - Rotated fresh on every `blackveild` boot, written atomically inside ACL-hardened `BLACKVEIL_HOME`, and **deleted on graceful `blackveil down`**.
  - Validated strictly via `crypto.timingSafeEqual` against the in-memory buffer.
- **Single-Use Browser Launch Tickets (`POST /api/v1/auth/ticket` & Windows Toast):**
  - `32` bytes (`256-bit` base64url), stored strictly in `blackveild` RAM (never written to disk, `brain.db`, or Toast XML) with a **`30 s` TTL** and a hard cap of **`64` active tickets** (evicting oldest on overflow).
  - Atomically deleted on first lookup in `GET /auth/callback` (replay or expiry returns `401 TICKET_INVALID`).
- **Browser Session Cookie (`bv_session`):**
  - Attributes: `HttpOnly; SameSite=Strict; Path=/; Max-Age=86400` (`Secure` omitted for plain-HTTP `127.0.0.1` loopback; compensated by strict `Host`/`Origin`/`Sec-Fetch-Site` + session-bound `X-Blackveil-Csrf` checks on all state-changing mutations).
  - Format: `v1.<payload_b64url>.<hmac_sha256_b64url>` where payload is `{ "instance_id": "<ulid>", "session_id": "<16-byte-b64url>", "iat": <epoch_s>, "exp": <epoch_s> }` (`24 h` max TTL).
  - Signed by an ephemeral 32-byte (`256-bit`) in-memory HMAC-SHA256 key generated at `blackveild` boot (restarting the daemon automatically invalidates all browser sessions). Verified via `crypto.timingSafeEqual`, `instance_id` equality, `exp` check, and an in-memory logout revocation set populated by `POST /api/v1/auth/logout`.

### 2.3 Perimeter & CSRF Defense-in-Depth
Loopback binding (`127.0.0.1`), exact `Host: 127.0.0.1:<port>` verification (`403 INVALID_ORIGIN`), zero CORS headers, `Content-Type: application/json` requirement on JSON mutations, strict internal single-slash relative `next` validation on `/auth/callback` (blocking open redirects), and auth rate limits (`5/min` on `/api/v1/auth/session`, `20/min` on `/auth/callback`). *(See [API.md](./API.md#12-authentication-hostorigin-binding--csrf-hardening) for full wire details.)*

---

## 3. Policy Engine (`policy.yaml`), Trust Presets & Deterministic Shell Classifier

### 3.1 Workspace Trust Presets (`strict` · `balanced` [Default] · `dev_fast`)
| Preset | Tier 1 *(Auto-Run)* | Tier 2 *(Snapshot + Auto-Run)* | Tier 3 *(Fail-Closed Human Approval)* |
| :--- | :--- | :--- | :--- |
| **`strict`** | Read-only FS (inside root), `brain.db` read, UIA inspect, local OCR, CDP read | None | Every file edit, local test/linter, shell command, git write, UIA invoke, and all standard Tier-3 triggers |
| **`balanced`** *(Default)* | Read-only FS, `brain.db` read/write, local OCR, allowlisted read-only CLI (`git status/diff/log`, `rg`, `tsc --noEmit`) | Workspace file edits, local tests/linters/formatters (`pnpm test`, `vitest`, `eslint`, `cargo check`), local `git add/commit`, allowlisted dev-app UIA | Deletes, outside-root edits, installs/networked/arbitrary shell, `git push`, `CURSOR_HANDOFF`, live browser attach, `CLOUD_VLM_UPLOAD` |
| **`dev_fast`** | Same as `balanced` | Same as `balanced`, plus workspace-scoped `npm`/`pnpm install` (non-global only; UI warns lifecycle scripts run), `cargo build`, `git checkout -b`, and deleting canonicalized build/cache dirs (`dist/`, `build/`, `.next/`, `target/`, `node_modules/`) inside workspace root | **Unchanged hard floors:** outside-root writes, arbitrary deletes, `git push` / `--force`, global installs (`-g`), `CURSOR_HANDOFF`, `CLOUD_VLM_UPLOAD`, unknown/chained shell |

### 3.2 Deterministic Shell Command Classifier (Token / AST Parser)
1. **Pre-Execution Parsing:** Every shell invocation is parsed into an explicit token list / AST before classification—rejecting null bytes, unclosed quotes, and control characters.
2. **Automatic Tier-3 Escalation Triggers:**
   - Any shell metacharacter, chaining, redirection, or subshell syntax: `|`, `&&`, `||`, `;`, `&`, `` ` ``, `$(...)`, `>`, `>>`, `<`, `2>&1`, or Windows `cmd.exe` `%VAR%` / `!VAR!` / `^` escape sequences.
   - Any shell/script interpreter wrapper: `powershell`, `pwsh`, `cmd`, `bash`, `sh`, `wsl`, `Invoke-Expression` (`iex`), `-EncodedCommand` (`-enc`), `/c`, `-c`, `-e`.
   - Any executable absent from the explicit Tier-1/Tier-2 allowlist (matched against canonical executable name without path-spoofing).
3. **Direct-Argv Execution & Flag Denylist for Tier 1/2:**
   - Qualifying Tier-1/Tier-2 commands are spawned by `blackveil-driver` directly via `CreateProcessW` argv (**zero intermediate shell**).
   - Allowlisted binaries enforce per-tool subcommand + flag checks to block hidden code-execution flags (e.g., `git -c`, `git --config-env`, `git --upload-pack`, `rg --pre`, `npm`/`pnpm -g`/`--global`), escalating matches immediately to Tier 3.
   - All path arguments are canonicalized (`realpath` + NTFS junction resolution) against workspace roots and blacklists prior to clearance.

### 3.3 `policy.yaml` Schema & Immutable Kernel Invariants
`policy.yaml` is versioned (`version: 1`) and strictly validated by Zod v4 on startup and `PUT /api/v1/policy/blacklists` (malformed schemas fail closed). Three kernel invariants cannot be overridden by `policy.yaml` or any agent:
1. **Monotonic Restriction Only:** User-custom blacklists (paths, windows/processes, domains) are strictly additive—`policy.yaml` can never remove or weaken default hard blacklists (`BLACKVEIL_HOME`, `.env`, `~/.ssh`, browser/OS credential stores, `C:\Windows\**`, password managers, banking domains — see [PRD.md](./PRD.md#344-default-hard-blacklists-read-write-uia--capture-blocked)).
2. **No Auto-Approve for High-Risk Triggers:** Irreversible actions, `CURSOR_HANDOFF`, `CLOUD_VLM_UPLOAD`, and `UNTRUSTED`-tainted mutations can never be downgraded to Tier 1/2 or granted `Approve for This Trace`.
3. **Zero Agent Write Access to `BLACKVEIL_HOME`:** No MCP tool or agent span may read or modify `policy.yaml`, `agents.yaml`, `config.yaml`, `auth.token`, or raw `brain.db` on disk.

---

## 4. Secret Redaction Filter & Untrusted-Data Provenance Tainting

### 4.1 Synchronous Secret Redaction Filter (`@blackveil/core/redaction`)
Runs synchronously before **every** sink write (`brain.db`, `~/.blackveil/logs/`, `BLACKVEIL.md` / `AGENTS.md`, `/ws` frames, and REST error payloads), replacing matches deterministically with `[REDACTED:<category>]`:
1. **Dynamic Exact-Match Vault (`[REDACTED:VAULT_SECRET]`):** Registers every live resolved BYOK secret (`SecretStoreBackend` / `${ENV_VAR}`), `auth.token`, and the ephemeral `bv_session` HMAC key—plus base64 and `encodeURIComponent` variants—for `100%` deterministic masking. Enforces a `>= 8` char minimum, executes via a single compiled linear-time matcher, and wipes on graceful shutdown.
2. **Non-Backtracking Provider & Format Regexes (Zero ReDoS):** Matches OpenAI (`sk-`, `sk-proj-`), Anthropic (`sk-ant-`), Google (`AIza`), GitHub (`ghp_`, `gho_`, `github_pat_`), AWS (`AKIA`, `ASIA`), NVIDIA (`nvapi-`), xAI (`xai-`), PEM private keys (`-----BEGIN ... PRIVATE KEY-----`), JWTs (`eyJ...`), `Authorization: Bearer ...`, and `password=` / `api_key=` / `secret=` / `token=` pairs using strictly bounded quantifiers.
3. **Bounded High-Entropy Detector:** Flags tokens with `length >= 32` and Shannon entropy `>= 4.5` **only** inside secret-adjacent contexts (`key`, `token`, `secret`, `auth`, `bearer`, `cred`, `pass`, `dsn`), while allowlisting hex SHA-256 hashes, ULIDs, UUIDs, and Git commit SHAs.
4. **Recursive JSON Traversal:** Walks nested objects/arrays in-place before serialization so redacting inside `input_json` or `output_json` never breaks JSON validity.

### 4.2 Untrusted-Data Provenance & Taint Propagation
- **Ingress Boundary:** External web DOM/network responses (CDP), window OCR (`Windows.Media.Ocr`), outside-root files, and arbitrary/networked Tier-3 shell outputs **always taint**. Allowlisted local read-only workspace tools (`git status/diff/log`, `rg`, `tsc --noEmit`) and trusted `brain.db` reads **do not taint** (preventing approval fatigue).
- **Nonce-Hardened Wrapper:** Untrusted payloads returned to agents are wrapped with a per-span random 8-char hex nonce (escaping any matching string inside the payload so malicious text cannot spoof a closing tag) and recorded in `spans.untrusted_source`:
  ```text
  <blackveil_untrusted_data nonce="a9f3c1e2" source="cdp:example.com" span="spn_01J...">
  ...untrusted content...
  </blackveil_untrusted_data nonce="a9f3c1e2">
  ```
- **Downstream Branch Tainting & Policy Escalation:** Any child delegation or subsequent action within the same `trace_id` descending from a tainted span inherits `untrusted_source` taint via `CallContext`:
  1. Escalates affected Tier-2 mutations (shell execution, UIA invoke, git writes) to Tier-3 human approval.
  2. Pins the Burnt Ochre (`#F97316`) `1px` dashed `UNTRUSTED INPUT CONTEXT` banner above the Tier-3 approval payload.
  3. Enforces `Approve Once` strictly—server-side policy rejects `approve_for_trace` (`422 POLICY_DENIED`) on tainted approvals.

---

## 5. Security Audit Trail, `blackveil doctor --security` & Incident Response

### 5.1 Dual-Sink Atomic Audit Logging
Every security-relevant event passes through `@blackveil/core/redaction` and writes atomically to `brain.db` (`action_logs`) and owner-ACL rotating JSONL files (`~/.blackveil/logs/security.jsonl`, `10 MB × 5` archives = `50 MB` cap):
- **Policy & Access:** `BLACKLIST_DENIED`, `LOCAL_ONLY_BLOCKED`, `UIPI_ELEVATED_WINDOW`, `LOOP_BLOCKED`, `DEPTH_CAP`, `BUDGET_CAP`
- **Auth & Perimeter:** `AUTH_FAILED`, `INVALID_ORIGIN`, `RATE_LIMITED`, `SESSION_CREATED`, `SESSION_LOGOUT`
- **Approvals & Input:** `APPROVAL_CREATED`, `APPROVED_ONCE`, `APPROVED_FOR_TRACE`, `DENIED`, `EXPIRED`, `CURSOR_HANDOFF_STARTED`, `CURSOR_HANDOFF_USER_ABORT`
- **Emergency & Lifecycle:** `PANIC_HALT_ACTIVE`, `PANIC_RESUMED`, `DRIVER_RESTART`, `SAFE_MODE_ENTERED`
- **Data & Config:** `MEMORY_DELETED` *(metadata-only)*, `SECRET_REDACTED` *(category + count only, never value)*, `POLICY_UPDATED`, `LOCAL_ONLY_TOGGLED`, `SNAPSHOT_RESTORED`, `WORKTREE_DISCARDED`

### 5.2 `blackveil doctor --security` Automated Self-Audit
Supports table output and `--json`, returning deterministic exit codes (`0` pass, `1` warnings, `2` critical security failure):
1. **NTFS ACL Hardening:** Verifies `PROTECTED_DACL` owner-only DACLs (zero `Users`/`Everyone`/`Authenticated Users` ACEs) on `BLACKVEIL_HOME`, `auth.token`, `brain.db`, `tmp/`, `backups/`, and `logs/`.
2. **Secret Hygiene:** Scans `agents.yaml` and `config.yaml` confirming zero plaintext API keys (`cred://blackveil/...` or `${ENV_VAR}` only).
3. **Policy & Blacklist Integrity:** Validates `policy.yaml` via Zod v4, confirms kernel defaults are intact, and verifies `BLACKVEIL_HOME` write protection.
4. **Loopback & Perimeter Binding:** Confirms `127.0.0.1`-only binding (never `0.0.0.0`), active `Host`/`Origin` middleware, and zero CORS headers.
5. **Sidecar & Kill-Switch Self-Test:** Verifies `protocol_version: 1`, global `Ctrl + Alt + Esc` hotkey registration, and a live Windows Job Object spawn-and-terminate self-test.
6. **Integrity Level & Hygiene:** Verifies standard user integrity level (warns loudly if running elevated as Admin) and flags orphaned `~/.blackveil/tmp/*.png` files.

### 5.3 Incident Response Runbook & Private Vulnerability Disclosure
**5-Step Incident Recovery Runbook (Suspected Prompt Injection or Rogue Action):**
1. **Halt Immediately:** Press `Ctrl + Alt + Esc` (or click `KILL` in the Top Bar) to terminate all Job Objects, abort input handoff, revoke pending approvals, and latch `PANIC HALT ACTIVE`.
2. **Inspect Provenance:** Open `/traces` to inspect the Call-Tree, `UNTRUSTED` provenance badges, and redacted span I/O.
3. **Revert State:** Open `/safety` to execute `Restore Span` / `Restore Full Trace` (with pre-restore safety snapshot) and `Discard` any `retained_dirty` Git worktrees.
4. **Purge Poisoned Memory & Rotate Secrets:** Hard-delete any untrusted `/memory` entries created during the trace and rotate potentially exposed BYOK keys via `blackveil secret set <key>`.
5. **Verify & Resume:** Run `blackveil doctor --security` to confirm clean state, then click `Resume Operations`.

**Private Vulnerability Disclosure (`SECURITY.md`):** Report suspected vulnerabilities privately via **GitHub Security Advisories** once the repository is public (never open public GitHub Issues for unpatched security bugs). Include reproduction steps, `blackveil --version` / OS build, and impact; maintainers target acknowledgment within **72 hours** and coordinated disclosure upon releasing a fix.
