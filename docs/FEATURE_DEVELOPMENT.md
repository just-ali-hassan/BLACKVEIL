# BLACKVEIL (`blackveil-os`) — Feature Development & Extension Playbooks

| Field | Value |
| :--- | :--- |
| **Document Version** | `v1.0-draft` |
| **Status** | Pre-Alpha — Active Architecture |
| **Workflow** | Contract-First Vertical Slices + Conventional Commits |
| **License** | Apache-2.0 |
| **Related Docs** | [ARCHITECTURE.md](./ARCHITECTURE.md) · [DESIGN.md](./DESIGN.md) · [DATABASE.md](./DATABASE.md) · [API.md](./API.md) · [INTEGRATIONS.md](./INTEGRATIONS.md) · [MCP_CONNECTION.md](./MCP_CONNECTION.md) · [PROJECT_IMPLEMENTATION.md](./PROJECT_IMPLEMENTATION.md) · [TESTING_AND_QA.md](./TESTING_AND_QA.md) |

---

## 1. Git Branching, Conventional Commits & PR Discipline

### 1.1 Branching Model
Cut short-lived branches off `main` using strict prefixes:
- `feat/<slug>` · `fix/<slug>` · `sec/<slug>` · `refactor/<slug>` · `docs/<slug>` · `chore/<slug>`

### 1.2 Conventional Commits (Scoped by Subsystem)
- **Allowed Types:** `feat`, `fix`, `sec` *(security hardening/mitigations)*, `refactor`, `perf`, `test`, `docs`, `build`, `ci`, `chore`
- **Canonical Scopes:** `shared`, `policy`, `redaction`, `memory`, `delegation`, `mcp`, `adapters`, `daemon`, `driver`, `cli`, `web`, `docs`, `release`
- **Examples:**
  - `feat(policy): add dev_fast canonical build-dir rules`
  - `fix(driver): flush stdin EOF before idle timer`
  - `sec(redaction): cap high-entropy lookahead window`
  - `feat(web): add call-tree span filter bar`

### 1.3 Merge & Verification Gate
- **One Vertical Slice per PR:** Squash-merged so `main` stays linear and `CHANGELOG.md` remains readable.
- **Automated Checks:** `pnpm check` must pass 100% locally and on `windows-latest` CI; also run `pnpm build` whenever modifying `package.json` `exports`, `tsdown` entry points, `web/`, or `drivers/`.
- **Sensitive-Path Human Review:** Any PR touching `packages/core/src/policy/`, `packages/core/src/redaction/`, `packages/daemon/src/auth/`, `drivers/windows/`, or `web/` Design System tokens requires explicit line-by-line human review before merge.
- **Database Schema Changes:** Any `brain.db` change requires a forward-only numbered migration (`000N_<name>.sql`), `PRAGMA foreign_keys = ON` verification, `EXPLAIN QUERY PLAN` validation on new query paths, and a same-PR update to [DATABASE.md](./DATABASE.md).

---

## 2. Four Step-by-Step Feature-Extension Playbooks

### Playbook A — Adding a New `blackveil_*` MCP Tool
1. **Contract (`@blackveil/shared`):** Define strict Zod v4 `inputSchema` and `outputSchema`, accurate MCP annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), and an explicit max response byte cap.
2. **Policy & Provenance (`@blackveil/core/policy`):** Register base risk tier (`Tier 1 | 2 | 3`), `strict`/`balanced`/`dev_fast` overrides, tainted-span escalation behavior, `Approve Once`-only lock (if irreversible/external), and Safe / Memory-Only Mode availability (online vs. `SAFE_MODE_ACTIVE`).
3. **Executor & Redaction (`@blackveil/daemon` / `@blackveil/core`):** Execute strictly inside the 10-stage Policy Kernel; pass all inputs/outputs through `@blackveil/core/redaction`; wrap any untrusted ingress in nonce-hardened `<blackveil_untrusted_data>` tags with `spans.untrusted_source`; emit structured `action_logs` events.
4. **Profile Registration (`@blackveil/daemon/mcp`):** Assign the tool to the appropriate visibility profiles (`bridge`, `coding`, `operator`, `full`) without destabilizing existing `tools/list` ordering.
5. **Tests & Doc Sync:** Add unit, policy-escalation, redaction, and Safe-Mode tests under `tests/`; update the tool matrix and annotations in [MCP_CONNECTION.md](./MCP_CONNECTION.md) in the same PR.

### Playbook B — Adding a New AI Preset or Adapter
1. **Schema & Preset (`@blackveil/core/agents`):** Add the preset in `presets/` (declaring `tier`, `role`, `network_scope`, `transport`, `api_style` if HTTP, `capabilities`, `cost_tier`, `pricing`, `env_allowlist`, and `cred://` / `${ENV_VAR}` `secret_ref`—never plaintext keys) and update Zod v4 `agents.yaml` schemas if new fields are added.
2. **Adapter Wiring (`@blackveil/adapters`):** Reuse or extend `HeadlessCliAdapter` (verified non-interactive flags, `stdin` + immediate EOF, `BLACKVEIL_CALL_SIG` stitching, normalized `CliStreamEvent` parser), `OpenAiHttpAdapter` (`chat_completions` / `responses`, pre-first-byte retry, loopback/Local-Only guards), or `McpClientAdapter` (schema pinning).
3. **Auto-Wiring (`@blackveil/cli`):** For Tier-1 or interactive MCP clients, implement non-destructive `blackveil connect` / `disconnect` with `--dry-run`, mandatory `.bak` backup, and atomic temp-file + rename.
4. **Offline Tests & Doc Sync:** Add 100% offline mock CLI/HTTP/MCP tests (covering `403 LOCAL_ONLY_BLOCKED`, `90 s` idle timeout, and `blackveil agents test <id>`); update the preset matrix and config paths in [INTEGRATIONS.md](./INTEGRATIONS.md).

### Playbook C — Adding a New Rust Sidecar JSON-RPC Method
1. **OS-Neutral Trait & DTO (`drivers/common`):** Add the method to the matching OS abstraction trait and serde request/response DTOs using strictly platform-neutral types (`hwnd` hex string, `expected_pid`, structured error codes—never Win32 types like `HWND` or `HRESULT`).
2. **Lane & Protocol Versioning:** Assign the method explicitly to the standard lane or emergency priority lane (never allowing slow I/O or UIA calls to block `kill_job` / `reset_modifiers`). Additive methods/optional fields keep `protocol_version: 1`; breaking wire changes bump `protocol_version` in lockstep across Rust and Node.
3. **Windows Implementation (`drivers/windows`):** Dispatch onto the proper dedicated worker (`ProcessSupervisor`, COM MTA UIA worker, WGC/OCR worker, or Win32 hotkey/input thread); enforce `expected_pid` TOCTOU & UIPI checks where applicable; document every `unsafe` block with an explicit `// SAFETY:` invariant comment.
4. **Typed Node Client (`@blackveil/adapters/rust-driver-rpc`):** Add the Zod-validated TypeScript wrapper with explicit timeout and `AbortSignal` propagation.
5. **Tests & Doc Sync:** Add Rust unit/integration tests (`cargo test`) + Node↔Rust IPC round-trip and error-path tests (`vitest`); update the sidecar RPC table in [API.md](./API.md).

### Playbook D — Adding a New Control Center Component (`web/`)
1. **Typed Contract (`@blackveil/shared`):** Consume existing or newly added Zod-validated REST/WS DTOs—never invent ad-hoc untyped fetches.
2. **State & Render Discipline (`web/src/`):** Use `TanStack Query` for REST reads/mutations and `Zustand` (`rAF`-batched updates) for `/ws` streams so high-frequency events never trigger per-frame React thrash.
3. **Tactical Obsidian Design System Compliance:** Use semantic OKLCH CSS tokens exclusively (`#090B0E`–`#1D232E` matte surfaces, `1px` hairlines, 5 strict semantic risk colors, offline `Geist` + `JetBrains Mono` with `tabular-nums`, zero neon gradients, glassmorphism, or external CDNs).
4. **Accessibility & Safety UX:** Build on Base UI (`shadcn/ui`) primitives with full WCAG 2.1 AA keyboard navigation, focus restoration, `>= 24px` WCAG 2.2 AA minimum interactive hit targets (`32px–36px` dense table/log rows; `44px` height for primary shell controls like Top Bar & `KILL`), and `<MotionConfig reducedMotion="user">`. Any Tier-3 or destructive surface must enforce the `350 ms` chord-arming guard (zero bare-key Approve) and Burnt Ochre (`#F97316`) `1px` dashed border for `UNTRUSTED` provenance.
5. **Verification & Doc Sync:** Add component/interaction tests (including keyboard and reduced-motion checks) and sync new tokens or UI patterns into [DESIGN.md](./DESIGN.md).

---

## 3. Feature Flags (`features:` in `~/.blackveil/config.yaml`)

Validated strictly by **Zod v4 (`.strict()`)** so unknown or misspelled flag names fail closed with an actionable diagnostic rather than silently defaulting to `false`. Agents have zero write access to `config.yaml` and can never toggle feature flags via MCP.

| Flag Key | Default | Flag Class | Activation | Additional Kernel Gates |
| :--- | :---: | :--- | :--- | :--- |
| `hybrid_vector_search` | `false` | Optional capability | Daemon restart *(initializes `sqlite-vec` + `VectorIndexManager`)* | Requires configured local `embeddings:` provider; falls back cleanly to FTS5-only on error or `120 ms` query cap |
| `git_worktree_isolation` | `true` | Core capability toggle | Hot-reload safe | Requires Git repo + `GitMutex` serialization; `retained_dirty` cleanup remains human-only |
| `live_browser_attach` | `false` | Permanent opt-in risk gate | Hot-reload safe | Still requires Tier-3 `Approve Once` (`LIVE_BROWSER_ATTACH`), loopback-only CDP URL, and browser blacklist middleware |
| `cloud_vlm_ocr` | `false` | Permanent opt-in risk gate | Hot-reload safe | Still requires Tier-3 `Approve Once` (`CLOUD_VLM_UPLOAD`), `finally` temp PNG purge, and is monotonically blocked by Local-Only Mode (`403 LOCAL_ONLY_BLOCKED`) |

### Flag Discipline & Lifecycle Hygiene
- **Fail-Closed Disabled Response:** Calling a gated capability while `false` returns deterministic `403 FEATURE_DISABLED` (with `config_key: "features.<flag>"`) without dynamically removing tools from `tools/list` mid-session (protecting client LLM prompt caches).
- **Immutable Security Floor:** Flags can only gate optional capabilities or add restrictions—never weaken default blacklists, bypass Tier-3 approval, override `local_only: true` / `BLACKVEIL_LOCAL_ONLY=1`, or relax NTFS ACLs.
- **Visibility & Cleanup:** Active flags and non-default overrides appear in `blackveil status` and `blackveil doctor`. Every experimental v1.1+ flag defaults to `false` and is classified as either a permanent opt-in risk gate or a temporary rollout flag (graduated or removed within 2 minor releases).

---

## 4. Contract-First Deprecation & Versioning Policy

- **Zero Silent Breaking Changes Within `v1.x`:** Never remove, rename, narrow accepted inputs of, or alter the semantics of an existing `blackveil_*` MCP tool, `/api/v1/*` route, `/ws` event payload, `drivers/common` trait/RPC method, or `config.yaml`/`policy.yaml`/`agents.yaml` `version: 1` field within `v1.x`.
- **Additive-Only Evolution:** Within `v1.x`, evolve contracts strictly via backward-compatible additive optional fields (with safe defaults) and new enum values handled forward-compatibly.

### 4-Step Formal Deprecation Window
1. **Annotate & Document:** Mark the symbol/field `@deprecated` in `@blackveil/shared` (with exact replacement pointer), update the matching `docs/*.md`, and log it in `CHANGELOG.md` under `Deprecated`.
2. **Minimum Notice Window:** Keep the deprecated contract fully functional for at least **1 full minor release** (`1.x → 1.(x+1)`).
3. **Local Non-Breaking Signals:** Surface warnings in `blackveil doctor`, emit a once-per-boot warning in `blackveild` logs for deprecated YAML keys, and attach `Deprecation: true` response headers on deprecated `/api/v1/*` routes (zero JSON-RPC or UI breakage).
4. **Intentional Major Removal Only:** Remove deprecated contracts solely on an explicit major boundary—`/api/v2/*`, Rust sidecar `protocol_version: 2`, YAML `version: 2`, or `v2.0.0`—with a documented upgrade path (and automated config migration where practical).
