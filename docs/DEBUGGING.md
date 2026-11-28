# BLACKVEIL (`blackveil-os`) — Debugging, Observability & Troubleshooting

| Field | Value |
| :--- | :--- |
| **Document Version** | `v1.0-draft` |
| **Status** | Pre-Alpha — Active Architecture |
| **Log Directory** | `~/.blackveil/logs/` (`14 days` / `100 MB` total cap, owner-only NTFS ACL) |
| **License** | Apache-2.0 |
| **Related Docs** | [ARCHITECTURE.md](./ARCHITECTURE.md) · [DATABASE.md](./DATABASE.md) · [API.md](./API.md) · [AUTHENTICATION_AND_SECURITY.md](./AUTHENTICATION_AND_SECURITY.md) · [SETUP.md](./SETUP.md) · [TESTING_AND_QA.md](./TESTING_AND_QA.md) |

---

## 1. Fast 3-Command Triage (Run First)

```powershell
blackveil status
blackveil doctor --security
blackveil logs --level warn --tail 50
```

---

## 2. Three Rotating Redacted JSONL Streams (`~/.blackveil/logs/`)

All log files reside inside `BLACKVEIL_HOME\logs\` under owner-only NTFS ACLs (`PROTECTED_DACL`), bounded strictly at **14 days / 100 MB** total across three streams:

| Stream File | Producer | Per-Stream Cap | Contents & Redaction Invariant |
| :--- | :--- | :---: | :--- |
| **`daemon.jsonl`** | `blackveild` (`pino` + `pino-roll`) | `10 MB × 3` (`30 MB`) | HTTP/WS/MCP lifecycle, Policy Kernel decisions, delegation orchestration, DB/sync warnings. Redacted synchronously in `pino` `hooks.logMethod` before hitting the worker-thread transport. |
| **`driver.jsonl`** | Rust `blackveil-driver` (`tracing-subscriber` JSON on `stderr`, ingested by `blackveild`) | `10 MB × 2` (`20 MB`) | Sidecar boot/capabilities, Job Object spawns/kills, UIA/WGC/OCR/SendInput timings, hotkey events. Every line capped at `16 KB` and redacted synchronously before disk write. |
| **`security.jsonl`** | `blackveild` dedicated audit sink | `10 MB × 5` (`50 MB`) | Authoritative audit mirror of `action_logs` (`BLACKLIST_DENIED`, `APPROVAL_*`, `AUTH_FAILED`, `INVALID_ORIGIN`, `PANIC_HALT_ACTIVE`, `CURSOR_HANDOFF_*`, `MEMORY_DELETED`, `SECRET_REDACTED`). |

- **Windows Rotation Safety:** `blackveil logs --follow` opens files with non-exclusive shared handles and detects truncation/rename cleanly—so live tailing never blocks `pino-roll` with Windows `EBUSY` / `EPERM` lock errors.

---

## 3. End-to-End Correlation Schema

Every structured JSONL line across all 3 streams emits both `ts` (ISO-8601 UTC) and `ts_ms` (Unix epoch milliseconds for exact `brain.db` alignment):
- **Core Fields:** `ts`, `ts_ms`, `level`, `component` *(e.g., `policy`, `mcp`, `cli_runner`, `driver.uia`)*, `instance_id` (`inst_<ulid>`), `msg`
- **Cross-Layer Traceability:** `request_id` (`req_<ulid>`, generated server-side and echoed in `X-Request-Id` on every `/api/v1/*` and `/mcp` response), `rpc_id` *(links Node↔Rust sidecar calls between `daemon.jsonl` and `driver.jsonl`)*, `trace_id` (`trc_<ulid>`), `span_id` (`spn_<ulid>`), `agent_id`, `error_code` *(canonical enum from [API.md](./API.md))*
- **Zero Raw Secret Guarantee:** Request bodies, `Authorization` headers, cookies, `auth.token`, and raw tool `stdout` are never logged unfiltered—every string passes `@blackveil/core/redaction` first.

---

## 4. CLI Inspection & Privacy-Hardened Support Bundle

### 4.1 `blackveil logs`
```powershell
blackveil logs [--follow | -f] [--source daemon|driver|security|all] [--level trace|debug|info|warn|error] [--trace <trc_id>] [--request <req_id>] [--since <15m|2h|1d>] [--tail <n>] [--json]
```
Default mode renders compact color-coded single-line output (`ts level [component] trace_id msg`); `--json` streams raw NDJSON for scripting.

### 4.2 `blackveil doctor [--security] [--json]`
Verifies runtime versions, `daemon.json` / `blackveil-driver` handshake (`protocol_version: 1`), NTFS ACLs, SQLite `PRAGMA integrity_check` + WAL size, active feature flags, deprecated config keys, orphaned `tmp/*.png`, and Task Scheduler autostart health. Returns deterministic exit codes: `0` (pass), `1` (warnings), `2` (critical failure).

### 4.3 `blackveil debug bundle [--out <path.zip>] [--dry-run] [--no-scrub-paths]`
Generates a redacted diagnostic archive (capped at `5 MB` compressed) safe to attach to GitHub Issues:
- **Included:**
  - `doctor.json` *(redacted `blackveil doctor --security --json` output + OS build, Node/Rust versions, package version)*
  - Recent tail of `daemon.jsonl`, `driver.jsonl`, and `security.jsonl` *(last `2,000` lines each)*
  - Sanitized `config.yaml` and `agents.yaml` *(strictly `cred://` / `${ENV_VAR}` refs—re-passed through `@blackveil/core/redaction`)*
  - `policy_summary.json` *(active preset, schema validity, and custom blacklist **counts only**—omitting personal blacklisted domains and paths)*
  - `brain_meta.json` *(schema version, row counts, WAL/DB sizes, embed provider/model/dim, integrity check result)*
- **Strictly Excluded (Hard Denylist):** `auth.token`, `brain.db` (and `-wal`/`-shm`), `backups/`, `snapshots/`, `browser-profile/`, `tmp/`, Windows Credential Manager values, workspace source files, and `BLACKVEIL.md`.
- **Automatic PII Scrubbing & Transparency:** Replaces `%USERPROFILE%` (`C:\Users\<user>`) with `<USERPROFILE>` and registered workspace roots with `<WORKSPACE_N>` by default, supports `--dry-run` to inspect the exact file manifest before writing, and prints archived file paths + final zip size on completion.

---

## 5. Windows Troubleshooting Playbook

| # | Symptom / Error Code | Root Cause | Resolution |
| :---: | :--- | :--- | :--- |
| **1** | Port `4242` in use / `blackveil up` fails to bind (`EADDRINUSE`) | Another `blackveild` instance or local service already owns `127.0.0.1:4242` (or stale lock check). | Run `blackveil status` and `Get-NetTCPConnection -LocalPort 4242`; stop the stale process (`blackveil down`), or boot on an alternate loopback port via `BLACKVEIL_PORT=4245` *(dev uses `4243`)*. |
| **2** | `blackveil-driver.exe` missing, quarantined, or `PROTOCOL_MISMATCH` | Blocked by Windows Defender/SmartScreen, stripped by `npm i --no-optional`, or stale local build out of sync with `protocol_version: 1`. | Verify `SHA256SUMS.txt`; boot temporarily with `BLACKVEIL_SAFE_MODE=1` for memory-only access; reinstall without `--no-optional` (or rebuild locally via `pnpm driver:build:release` and add repo `target/` to Defender exclusions in dev). |
| **3** | Global `Ctrl + Alt + Esc` conflict (`-32050 HOTKEY_CONFLICT`) | Another Windows app already registered `Ctrl + Alt + Esc` via `RegisterHotKey`. | Set an alternate fallback chord (e.g., `hotkey.panic_chord: "Ctrl+Alt+Pause"`) in `~/.blackveil/config.yaml` and restart `blackveild`; `blackveil kill` and the Top Bar `KILL` button remain active anytime. |
| **4** | `403 UIPI_ELEVATED_WINDOW` during UIA, OCR, or Foreground Input | Target app is running as Administrator; BLACKVEIL intentionally runs at standard-user integrity (`LeastPrivilege`) to prevent privilege escalation. | Relaunch the target app non-elevated if automation is desired. **Never** run `blackveild` as Administrator. |
| **5** | `AGENTS.md` sync skipped (`marker_status: malformed`) | Missing, duplicated, or broken `<!-- BLACKVEIL:START --> ... <!-- BLACKVEIL:END -->` marker pair in the repo's `AGENTS.md`. | Restore the exact `<!-- BLACKVEIL:START -->` / `<!-- BLACKVEIL:END -->` marker pair (preserving surrounding user content) or re-run `blackveil init`, then trigger `POST /api/v1/workspaces/:id/sync`. |
| **6** | `brain.db` corruption quarantine (`backups/corrupt.<ts>/`) | Unexpected power loss, antivirus file interference, or damaged SQLite page detected by `PRAGMA quick_check` / `integrity_check`. | Never overwrite the quarantine folder. Restore the latest healthy snapshot via `blackveil db restore <backup_path>`, or run `blackveil db rebuild-index` if only `memories_fts` / `vec_memories` drifted. |
| **7** | Hung headless CLI (`408 IDLE_TIMEOUT`) or version drift (`DEGRADED`) | CLI stalled waiting on interactive auth/prompt, exceeded `90 s` no-output watchdog, needed `pty: true`, or dropped below `min_version`. | Run `blackveil agents test <id>`, verify the CLI's own login/version (`<cmd> --version`), inspect `blackveil logs --trace <id>`, and confirm `pty` / `stdin` EOF settings in `agents.yaml`. |
| **8** | Browser CDP launch or live-attach failure | Neither Edge nor Chrome found, stale `DevToolsActivePort` lock, `features.live_browser_attach: false`, or Chromium 136+ rejecting default profile remote debugging. | Check `browser.executable_path` in `config.yaml`, verify `~/.blackveil/browser-profile/DevToolsActivePort` cleared, enable `features.live_browser_attach: true` (for live attach), and launch live Chromium 136+ with a dedicated non-default `--user-data-dir --remote-debugging-address=127.0.0.1 --remote-debugging-port=<port>`. |
| **9** | `401 UNAUTHORIZED` / `403 INVALID_ORIGIN` in Control Center or HTTP MCP | `blackveild` restarted (rotating `auth.token` & `instance_id`), ticket expired (`> 30 s`), bookmark used `localhost` instead of `127.0.0.1`, or `pnpm dev` missing `BLACKVEIL_DEV_ORIGIN`. | Run `blackveil ui` to mint a fresh `30 s` ticket on `http://127.0.0.1:<port>`, prefer `blackveil mcp-stdio` over static HTTP Bearer tokens, and verify `BLACKVEIL_DEV_ORIGIN=http://127.0.0.1:5173` in dev. |
| **10** | `403 ACL_TAMPERED` on boot (`BLACKVEIL_HOME` or `auth.token`) | Inherited `Users`/`Everyone` NTFS ACEs (common if `BLACKVEIL_HOME` was placed inside a OneDrive-synced directory or edited manually). | Move `BLACKVEIL_HOME` outside OneDrive (default `%USERPROFILE%\.blackveil`), inspect with `blackveil doctor --security`, and run `blackveil init --repair-acl` to restore owner-only `PROTECTED_DACL`. |
| **11** | `403 LOCAL_ONLY_BLOCKED` or external MCP `SCHEMA_DRIFT` | `local_only` toggle is active (or monotonically locked by `BLACKVEIL_LOCAL_ONLY=1`), or an external MCP server changed a pinned tool's schema/description/annotations. | Check `blackveil status` and unset `BLACKVEIL_LOCAL_ONLY` if cloud traffic is intended; for external MCP drift, audit the changed tool and re-pin explicitly via `blackveil agents test <id> --accept-tools`. |
| **12** | Windows `EPERM`/`EBUSY` on `pnpm driver:build` or `retained_dirty` worktrees | An active daemon is locking `blackveil-driver.exe` inside the same checkout, or a delegated agent exited with uncommitted changes in a Git worktree. | Isolate stable dogfooding (`4242`) from your dev checkout (`4243`) and run `blackveil down` before rebuilding; inspect or discard dirty worktrees via `/traces` or `POST /api/v1/worktrees/:id/discard`. |
