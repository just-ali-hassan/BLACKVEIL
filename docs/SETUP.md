# BLACKVEIL (`blackveil-os`) — Local Setup & Developer Workflow

| Field | Value |
| :--- | :--- |
| **Document Version** | `v1.0-draft` |
| **Status** | Pre-Alpha — Active Architecture |
| **Primary OS** | Windows 11 (64-bit) CI-verified; Windows 10 22H2 (build 19045+) legacy best-effort |
| **Node.js & Package Manager** | Node.js `>= 22.23.0` (`22.x` / `24.x` / `26.x` LTS) · `pnpm 10.x+` |
| **Native Toolchain** | Rust `stable` (`x86_64-pc-windows-msvc`) + Visual Studio 2022/2026 Build Tools |
| **License** | Apache-2.0 |
| **Related Docs** | [Readme.md](./Readme.md) · [ARCHITECTURE.md](./ARCHITECTURE.md) · [API.md](./API.md) · [AUTHENTICATION_AND_SECURITY.md](./AUTHENTICATION_AND_SECURITY.md) · [TESTING_AND_QA.md](./TESTING_AND_QA.md) · [DEBUGGING.md](./DEBUGGING.md) |

---

## 1. Prerequisites (Building From Source on Windows)

### 1.1 Required Toolchains & OS
- **Operating System:** Windows 11 (64-bit) primary and CI-verified; Windows 10 64-bit `22H2` (`build 19045+`) supported on a legacy best-effort basis.
- **Node.js (`>= 22.23.0`):** Supports Node.js `22.x` (Maintenance LTS), `24.x` (Maintenance LTS), and `26.x` (Active LTS, recommended) (`>= 22.23.5` / `>= 24.22.3` / `>= 26.13.1` for latest security patches). Enforced via `"engines": { "node": ">=22.23.0" }`.
- **`pnpm` (`10.x+`):** Compatible across Node 22, 24, and 26. Install directly via `winget install -e --id pnpm.pnpm` or `npm install -g pnpm`—**do not rely on `corepack enable`**, as Node.js `25+` / `26` LTS no longer bundles Corepack. Exact workspace version is pinned via `"packageManager"` in root `package.json`.
- **Rust Toolchain:** Install via `rustup` using the `stable` channel (`1.100.x`; MSRV pinned in `Cargo.toml`) and `x86_64-pc-windows-msvc` target. A committed `rust-toolchain.toml` pulls `rustfmt` and `clippy` automatically.
- **C++ & Windows SDK:** Visual Studio 2022/2026 Build Tools with the **"Desktop development with C++"** workload and **Windows 11 SDK (`10.0.22621+`)**—required for `windows-rs` linking (`blackveil-driver`) and compiling `better-sqlite3` if a Node ABI prebuild is unavailable.
- **Git (`2.40+`):** Install via `winget install Git.Git` and enable long paths for `worktrees/` and `node_modules`:
  ```powershell
  git config --global core.longpaths true
  ```

**One-Time Windows Shell Hygiene:**
- Allow `pnpm` PowerShell shims: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`
- Repo ships `.gitattributes` enforcing `LF` for code/SQL/fixtures (`git config --global core.autocrlf input` recommended).
- *(Performance tip)* Optionally add the `pnpm` store and repo `target/` folder to Microsoft Defender exclusions to prevent slow Windows builds.

### 1.2 Optional Prerequisites (Feature & Live-Suite Specific)
- **System Browser:** Microsoft Edge (preinstalled on Windows 11) or Google Chrome for `@blackveil/adapters/browser-cdp` integration tests (zero Playwright browser downloads).
- **Ollama:** Local LLM + embedding server (`ollama pull nomic-embed-text`) for live `ollama` adapter and optional `sqlite-vec` hybrid RRF tests.
- **Windows Developer Mode:** Recommended for contributors running the NTFS symlink/junction traversal security test suite without Administrator elevation *(never run `blackveild` itself as Administrator)*.
- **Windows OCR Language Pack:** At least one installed OS OCR language capability (e.g., `en-US`) for live `Windows.Media.Ocr` tests.
- **Tier-1 AI CLIs (`claude`, `codex`, `gemini`, `agy`):** Only needed for opt-in live multi-agent integration suites (all default unit/CI suites run 100% offline with mock harnesses).

---

## 2. Quick-Start From Source

```powershell
git clone https://github.com/<your-handle-or-org>/blackveil-os.git
cd blackveil-os
pnpm install
pnpm driver:build
pnpm check
pnpm dev
```

---

## 3. Root `package.json` Scripts & Isolated Dev Loop

### 3.1 Standard Root Scripts
All scripts run from the repository root via `pnpm` (orchestrating `packages/*`, `web/`, and Cargo `drivers/`):

| Script | Action | Notes |
| :--- | :--- | :--- |
| `pnpm install` | Installs all workspace dependencies | Enforces `"engines"` & `"packageManager"` |
| `pnpm driver:build` | `cargo build --manifest-path drivers/Cargo.toml` | Fast debug build of `blackveil-driver.exe` |
| `pnpm driver:build:release` | `cargo build --release --manifest-path drivers/Cargo.toml` | Optimized release binary for packaging & perf checks |
| `pnpm build` | Builds `blackveil-driver` (release) → `packages/*` (`tsdown`) → `web/` (`vite build`) | Produces self-contained ESM `dist/` bundles + `web/dist` |
| `pnpm dev` | Starts `blackveild` (`BLACKVEIL_HOME=.blackveil-dev`, `BLACKVEIL_PORT=4243`) + `web/` Vite HMR (`127.0.0.1:5173`) concurrently | Isolated from any everyday daemon on `4242`; auto-prints dev unlock URL/ticket |
| `pnpm dev:daemon` / `pnpm dev:web` | Starts either `blackveild` or Vite HMR independently | Restart one process without interrupting the other |
| `pnpm typecheck` | `tsc -b` (solution-style TS project references) | Full cross-package type verification |
| `pnpm lint` | `biome check .` + `cargo fmt --check` + `cargo clippy --workspace --all-targets -- -D warnings` | Root `biome.json` sets `css.parser.tailwindDirectives: true` for Tailwind v4; CI runs `biome ci .` |
| `pnpm format` | `biome format --write .` + `cargo fmt --all` | Auto-formats TS, TSX, JSON, CSS, and Rust |
| `pnpm test` | `vitest run` + `cargo test --workspace` | 100% offline deterministic unit + integration suite (zero cloud keys required) |
| `pnpm test:security` | Runs all 7 offline red-team suites (`tests/security/`) | Path escape/NTFS ACL, shell AST/flags, ReDoS, HTTP/WS perimeter, Local-Only/CDP, taint/rug-pull, `taskkill /F` resilience |
| `pnpm test:e2e` | Runs headless system Edge/Chrome Playwright E2E suite | Tests all 5 Control Center views, ticket auth, `/ws`, Tier-3 `350 ms` arming, rollback drawer, and Kill-Switch |
| `pnpm test:desktop` | `cargo test -- --ignored` + targeted Vitest | Opt-in local Windows 11 interactive desktop suite (`RegisterHotKey`, WGC/OCR, real UIA apps, `CURSOR_HANDOFF` abort) |
| `pnpm test:live-agents` | Runs opt-in live Tier-1 CLI / Ollama smoke tests | Requires locally installed Tier-1 CLIs and/or Ollama |
| `pnpm bench:fts5` | Benchmarks FTS5 + keyset pagination across 50,000 memories | Fails non-zero if `p95 > 50 ms` |
| `pnpm soak:idle` | Runs steady-state idle RAM (`<= 180 MB`) & CPU (`<= 1%`) soak against live `blackveild` + driver | Defaults to `600 s` (`--duration-sec=15` for quick verification) |
| `pnpm release:smoke` | Packs `blackveil-os` + `@blackveil/driver-win32-x64` tarballs and runs clean-room install smoke test | Executes `init -> up -> status -> doctor --security --json -> ui --no-open -> kill -> down` outside the repo |
| `pnpm check` | Runs `typecheck` → `lint` → `test` sequentially | Single pre-PR verification gate |

### 3.2 Isolated Local Dev Loop (`pnpm dev`)
- **Isolated State Directory:** `pnpm dev` sets `BLACKVEIL_HOME=<repo>/.blackveil-dev` (listed in `.gitignore` and hardened with owner-only NTFS ACLs) and `BLACKVEIL_PORT=4243` so everyday BLACKVEIL installs on `4242` remain undisturbed.
- **Vite HMR Proxy (`web/vite.config.ts`):** Binds strictly to `host: "127.0.0.1"`, `port: 5173`, `strictPort: true` (never `0.0.0.0`), proxying `/api/v1`, `/auth`, `/healthz`, and `/ws` (`ws: true`, `changeOrigin: true`) to `http://127.0.0.1:${BLACKVEIL_PORT:-4243}`.
- **Dual-Gated Dev Origin Check:** `blackveild` relaxes its exact-port `Origin` check for Vite HMR **only** when both `NODE_ENV=development` and an explicit loopback `BLACKVEIL_DEV_ORIGIN=http://127.0.0.1:5173` are set (rejecting non-loopback values and logging `[DEV ORIGIN ACTIVE]`). Production builds ignore `BLACKVEIL_DEV_ORIGIN` completely.
- **Fast Auth Ergonomics:** `pnpm dev` prints a one-click dev launch link (`http://127.0.0.1:5173/auth/callback?ticket=...`) and `pnpm dev:ui` mints a fresh `30 s` ticket against `.blackveil-dev/auth.token`.

---

## 4. `blackveil-driver` Binary Resolution Order

The executable resolves (`blackveil-driver.exe` on Windows; `blackveil-driver` on future macOS/Linux) in strict priority order:

1. **Explicit Override (`BLACKVEIL_DRIVER_PATH`):** If set, validated as an existing regular file—fails closed if missing or unexecutable (never silently falls back).
2. **Monorepo Dev Resolution (Workspace Checkout Only):**
   - If `BLACKVEIL_DRIVER_PROFILE=debug|release` is set, resolves that exact target under `drivers/target/<profile>/` (or `drivers/windows/target/<profile>/`).
   - Otherwise checks both `debug` and `release` targets and picks the **most recently modified (`mtime`)** binary so a fresh `pnpm driver:build:release` is never shadowed by an older debug build.
3. **Packaged Production Binary:** `@blackveil/driver-${process.platform}-${process.arch}/bin/blackveil-driver.exe` resolved via `createRequire(import.meta.url).resolve(...)` (sole fallback in packaged installs; never scans arbitrary `target/` folders).

On every spawn, `blackveild` logs the resolved absolute path and build profile (`debug` / `release`) and verifies `driver.capabilities` returns exact `protocol_version: 1` and matching `driver_version` (failing closed on mismatch).

---

## 5. Environment Variables Reference

*(Intentionally omitted: `BLACKVEIL_HOST` — `blackveild` binds strictly to `127.0.0.1` and never accepts a bind-address override.)*

| Variable | Default | Valid Values & Behavior |
| :--- | :--- | :--- |
| `BLACKVEIL_HOME` | `%USERPROFILE%\.blackveil` | Canonical state directory (`brain.db`, `auth.token`, `config.yaml`, `logs/`, `tmp/`, `backups/`). Hardened with owner-only NTFS ACLs on boot. |
| `BLACKVEIL_PORT` | `4242` *(dev: `4243`)* | Integer `1024..65535` on `127.0.0.1` only. |
| `BLACKVEIL_LOG_LEVEL` | `info` | `trace \| debug \| info \| warn \| error` (controls redacted JSONL log verbosity; never logs raw secrets). |
| `BLACKVEIL_DRIVER_PATH` | *(auto-resolved)* | Explicit absolute path to `blackveil-driver.exe`; fails closed if missing or version-mismatched. |
| `BLACKVEIL_DRIVER_PROFILE` | *(newest `mtime`)* | `debug \| release` — monorepo dev override for selecting Cargo target profile. |
| `BLACKVEIL_LOCAL_ONLY` | *(unset)* | `1 \| true` — forces Local-Only Mode `ON` monotonically at boot (superseding `config.yaml` and locking `PATCH /api/v1/policy/local-only` until unset). |
| `BLACKVEIL_SAFE_MODE` | *(unset)* | `1 \| true` — boots `blackveild` directly into Safe / Memory-Only Mode without spawning `blackveil-driver`. |
| `BLACKVEIL_DEV_ORIGIN` | *(unset)* | Exact loopback HMR origin (e.g., `http://127.0.0.1:5173`); honored only when `NODE_ENV=development` and ignored in production builds. |

---

## 6. Windows Login Autostart (`blackveil up --autostart`)

Registers a standard-user (non-Administrator) Windows **Task Scheduler** logon task at `\BlackveilOS\BlackveilDaemon` running inside the user's interactive desktop session (never a Session-0 Windows Service, which breaks UIA, `Windows.Graphics.Capture`, and global `RegisterHotKey`).

- **Mandatory Task Scheduler Properties:**
  - **Trigger:** `AtLogon` scoped strictly to current user's SID (`UserId = <current_user_sid>`).
  - **Principal:** `RunLevel = LeastPrivilege`, `LogonType = InteractiveToken`.
  - **Settings:** `DisallowStartIfOnBatteries = false`, `StopIfGoingOnBatteries = false` (keeps daemon alive on laptops), `ExecutionTimeLimit = PT0S` (disables Windows' default 72-hour auto-kill), `MultipleInstances = IgnoreNew` (pairs with `daemon.lock`).
  - **Action:** Absolute paths to `node.exe` and `blackveild` resolved at registration time (immune to minimal login `PATH`), launched hidden (`CREATE_NO_WINDOW`).
- **CLI Controls:**
  - `blackveil up --autostart` / `blackveil autostart on` — registers or updates `\BlackveilOS\BlackveilDaemon`.
  - `blackveil autostart status` — displays registration state, resolved binary paths, and last run result.
  - `blackveil down --disable-autostart` / `blackveil autostart off` — stops the daemon and deletes `\BlackveilOS\BlackveilDaemon`.

---

## 7. Clean Reset & Uninstall Procedure

1. **Optional Backup (Before Wiping State):**
   ```powershell
   blackveil db backup
   ```
2. **Stop Daemon & Remove Windows Autostart:**
   ```powershell
   blackveil down --disable-autostart
   ```
3. **Unwire External AI Clients (Non-Destructive):**
   ```powershell
   blackveil disconnect --all
   ```
   *(Supports `--dry-run`; creates `.bak` backups and removes strictly the `blackveil` MCP entry from Antigravity, Claude Code, Codex CLI, and Gemini CLI.)*
4. **Optional Workspace Context Cleanup:** Remove gitignored `BLACKVEIL.md` files and strip only the `<!-- BLACKVEIL:START --> ... <!-- BLACKVEIL:END -->` managed block from `AGENTS.md` across registered repos (`blackveil workspace clean --all` or manually; user-authored `AGENTS.md` text stays untouched).
5. **Optional Credential Purge:**
   ```powershell
   blackveil secret purge
   ```
   *(Interactive confirmation required, or `--yes`; removes all `blackveil/*` entries from Windows Credential Manager.)*
6. **Remove Local State & Global Package:** Delete `%USERPROFILE%\.blackveil\` (plus `.blackveil-dev\` inside any contributor checkout) and uninstall:
   ```powershell
   npm uninstall -g blackveil-os
   ```
