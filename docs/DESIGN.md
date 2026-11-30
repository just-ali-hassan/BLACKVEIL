# BLACKVEIL (`blackveil-os`) — UI/UX & Component Design

| Field | Value |
| :--- | :--- |
| **Document Version** | `v1.0-draft` |
| **Status** | Pre-Alpha — Active Architecture |
| **Frontend Stack** | React + TypeScript + Vite + Tailwind CSS v4 + `shadcn/ui` (Base UI) |
| **Control Surfaces** | `http://127.0.0.1:4242` Control Center + CLI & WinRT Toast parity |
| **License** | Apache-2.0 |
| **Related Docs** | [Readme.md](./Readme.md) · [PRD.md](./PRD.md) · [ARCHITECTURE.md](./ARCHITECTURE.md) · [API.md](./API.md) · [AUTHENTICATION_AND_SECURITY.md](./AUTHENTICATION_AND_SECURITY.md) |

---

## 1. Visual Identity, Theme & Anti-AI-Slop Design Contract

### 1.1 Aesthetic Direction
BLACKVEIL's local Web Control Center (`http://127.0.0.1:4242`) is designed as a **precision local developer instrument**—tactile, calm, high-signal, and immediately legible under pressure. It is **Dark-Only in v1**, with `@theme inline` semantic role mapping so an optional Light theme can drop into v1.1 without component rewrites.

**Hard Visual Bans:**
- No purple/cyan neon gradients or decorative glow effects.
- No frosted glassmorphism blur stacks (`backdrop-filter: blur(...)` soup).
- No ambient glowing `box-shadow`s—depth comes strictly from stepped luminance contrast and 1px hairlines.
- No emojis in chrome, navigation, headers, badges, or buttons.
- No oversized `rounded-2xl` bento card soup or decorative accent colors.

### 1.2 Stepped Matte Obsidian Surface Hierarchy & Text Tokens
All surfaces, borders, and text roles are declared in CSS-first Tailwind CSS v4 `@theme` blocks using OKLCH values, clearing default Tailwind rainbow palettes (`--color-*: initial;`) so components can only consume semantic tokens.

| Role | Token | Hex | Contrast / Usage Rule |
| :--- | :--- | :--- | :--- |
| **App Shell / Canvas** | `--surface-canvas` | `#090B0E` | Outer shell, top panic bar, monospace payload insets |
| **Primary Panels / Tables** | `--surface-base` | `#101318` | Left rail, tables, split panes, main content panels |
| **Elevated Drawers / Cards** | `--surface-elevated` | `#161A22` | Slide-over inspector drawers, active Tier-3 cards, popovers |
| **Hover / Pressed** | `--surface-hover` | `#1D232E` | Table row hover, button pressed states |
| **Border Subtle** | `--border-subtle` | `#1F2530` | Crisp 1px structural dividers and panel hairlines |
| **Border Strong** | `--border-strong` | `#2E3747` | Interactive input borders, card boundaries, drawer edges |
| **Text Primary** | `--text-primary` | `#EDF0F5` | Primary headings, labels, commands, active values |
| **Text Secondary** | `--text-secondary` | `#8E98AB` | Supporting descriptions, sub-labels |
| **Text Muted** | `--text-muted` | `#828C9F` | Timestamps, secondary metadata (`>= 4.5:1` contrast even on `#1D232E`) |
| **Text Disabled / Separators** | `--text-disabled` | `#5B6578` | Strictly reserved for disabled controls and non-text separators |

### 1.3 Semantic State & Risk Colors
Color strictly communicates operational state—never decoration:

| Semantic Role | Primary Token | Surface / Border Treatment | Usage Rule |
| :--- | :--- | :--- | :--- |
| **Tier 1 / Safe / Healthy** | `#22C58B` *(Muted Emerald)* | `10%` tint bg, `25%` border | Online daemon/agent dots, Tier-1 auto-run badges, clean health checks |
| **Tier 2 / Snapshot / Warning** | `#E5A93B` *(Crisp Amber)* | `10%` tint bg, `25%` border | Tier-2 reversible mutations, snapshot badges, 80% budget warnings |
| **Tier 3 / Approval & Kill-Switch** | `#EF4444` *(Signal Crimson)* | `12%` tint bg (queue card); `#DC2626` solid (Kill-Switch only) | Pending Tier-3 approvals, blacklist blocks, loop halts, persistent `KILL` button |
| **Active Lock / Delegation** | `#5E9BFF` *(Steel Cobalt)* | `10%` tint bg, `25%` border | Running spans, cross-agent delegations, active file lease locks, focus outlines |
| **Untrusted Data Provenance** | `#F97316` *(Burnt Ochre)* | `1px` dashed border + `UNTRUSTED` mono badge | External DOM, OCR, shell, and untrusted file payloads (distinct shape + hue from Tier-2 Amber) |

### 1.4 Typography, Density & Motion Tokens
- **100% Offline Self-Hosted Fonts (Zero External CDN Requests):** Variable fonts bundled directly into `web/` via Fontsource:
  - **UI Sans (`--font-sans`):** `Geist Variable` (fallback `"Segoe UI", system-ui, sans-serif`) — `13px` base body, `11px` uppercase (`tracking-[0.06em]`) micro-headers, `15px–18px` restrained view titles.
  - **Monospace (`--font-mono`):** `JetBrains Mono Variable` (fallback `"Cascadia Mono", Consolas, monospace`) — `12px` for shell commands, paths, trace/span IDs, unified diffs, and JSON payloads.
  - **Strict `tabular-nums`:** Required on all live timers, countdowns, token counts, latencies, and USD gauges so WebSocket ticks never cause horizontal jitter.
- **High-Density Layout Grid:** `4px` spacing unit, `32px–36px` data/log row height, sharp restrained radii (`4px` controls/badges, `6px` panels/drawers), favoring split panes, structured tables, and slide-over drawers over loose cards.
- **Restrained Tactile Motion:**
  - Standardized tokens: `--duration-fast: 120ms`, `--duration-normal: 200ms`, critically damped ease-out `[0.2, 0, 0, 1]` (zero bounce).
  - Strictly GPU-composited properties (`transform`, `opacity` only).
  - Globally wrapped in `<MotionConfig reducedMotion="user">` so OS reduced-motion preferences swap transform slides for instant/opacity transitions automatically.

---

## 2. Frontend Stack & Architecture (`web/`)

| Concern | Choice | Implementation Discipline |
| :--- | :--- | :--- |
| **Styling & Components** | `Tailwind CSS v4` + `shadcn/ui` (Base UI) + `lucide-react` | CSS-first `@theme` OKLCH tokens; Base UI headless primitives for keyboard/ARIA parity (Radix fallback if needed); `lucide-react` strictly `1.5px` stroke monochrome/semantic |
| **Motion** | `motion` (`motion/react`) | Sliding active-nav indicator, Tier-3 card enter/exit, drawer glides, collapsible tree branches |
| **Server State** | `TanStack Query` | All REST reads and mutations against `127.0.0.1:4242/api/v1/*` (`brain.db` search/CRUD, `agents.yaml` health/toggles, Tier-2 rollbacks, blacklists) |
| **Live Stream State** | `Zustand` | Owns `/ws` live state: daemon/driver heartbeat, pending Tier-3 approval queue, active file lease locks, session token/USD meter, bounded `1,000`-event activity ring buffer |
| **120 fps Stream Discipline** | `rAF` / `50 ms` micro-batcher + atomic selectors | Coalesces high-frequency WebSocket frames before committing to Zustand so rapid CLI output ticks never re-render the approval queue or navigation chrome |
| **Routing** | `TanStack Router` (code-based route tree) | 5 flat routes (`/`, `/traces`, `/memory`, `/agents`, `/safety`) with Zod-validated `validateSearch` params (`/?approval=<id>`, `/traces?trace=<id>&span=<id>`, `/memory?scope=workspace&q=...`, `/safety?tab=snapshots\|policy`) |
| **Virtualization** | `@tanstack/react-virtual` (`useFlushSync: false`) | Smooth React 19 batching across the live activity stream, `brain.db` table, and large unified diffs |
| **Call-Tree & Diffs** | Custom Widgets (No `@xyflow/react`, No `diff2html`) | Keyboard-navigable collapsible hierarchical Call-Tree + horizontal timing waterfall; custom monospace unified diff viewer (dual line-number gutters, `+/-` tint bars, collapsible unchanged hunks, copy-hunk button) |

---

## 3. App Shell Geometry, Narrow-Window Responsiveness & Keyboard Ergonomics

### 3.1 App Shell (`100vh`, Zero Outer Page Scroll)
1. **Sticky Top Status & Panic Bar (`44px` height, `#090B0E`, `1px` bottom `#1F2530` hairline):**
   - **Left:** Crisp monospace `BLACKVEIL` wordmark + unified Daemon/Driver health dot (hover/click popover splits `blackveild` PID/uptime, `blackveil-driver` IPC status, and WebSocket state) + compact Workspace Switcher dropdown.
   - **Center-Right:** Scannable interactive status pills: Active File Locks count (links to active locks/spans), live Session Token / USD Meter (`tabular-nums`, amber warning tint at `80%` budget), `LOCAL ONLY` badge (rendered only when active), and Pending Tier-3 Counter (muted when `0`, Signal Crimson when `> 0`; clicking focuses the Approval Queue).
   - **Far-Right:** Solid Signal Crimson `KILL` button (`#DC2626`, `4px` radius, `Ctrl+Alt+Esc` keycap hint on wide viewports). Fires immediately with zero confirmation modal.
2. **Collapsible Left Navigation Rail (`200px` expanded / `52px` icon-only, `#101318`, `1px` right hairline):**
   - 5 flat routes: `Command Deck (1)`, `Traces (2)`, `Memory (3)`, `Agents (4)`, `Safety (5)`.
   - Active route uses a `2px` left vertical bar + subtle `#161A22` surface highlight animated via `motion/react` `layoutId="nav-active-indicator"` (`160 ms`, zero bounce).
   - Bottom utility anchor: `[` collapse toggle persisted to `localStorage`, live WebSocket status dot, `?` shortcuts trigger, and zero-delay tooltips with keycap hints in `52px` mode.
3. **Main Content Area + Slide-Over Detail Drawer (`420px–520px`, default `480px`):**
   - Used uniformly across `Traces`, `Memory`, and `Safety`.
   - **Wide (`>= 1280px`):** Non-modal docked right pane (`#161A22`, `1px` left `#2E3747` border) so `↑`/`↓` navigation updates the inspector live without closing it.
   - **Medium/Narrow (`< 1280px`):** GPU-composited slide-over overlay (`translateX` + `opacity`, `180 ms`, `[0.2, 0, 0, 1]`) with a subtle `40%` obsidian scrim.

### 3.2 Narrow Side-by-Side Window Behavior (`600px–900px` Docked Beside IDE)
- **Single-Row Non-Wrapping Top Bar:** Never wraps onto two rows. Progressive compaction below `820px`:
  1. Drop the `Ctrl+Alt+Esc` keycap hint inside `KILL` (keeping icon + `KILL`).
  2. Collapse token count into tooltip/popover while keeping the `tabular-nums` USD gauge visible.
  3. Compact `BLACKVEIL` wordmark to `BV` below `700px` and truncate long workspace names with CSS ellipsis.
  4. Always visible at every width: Health dot, Workspace selector, Pending Tier-3 badge (when `> 0`), and solid Crimson `KILL` button.
- **Responsive Stacking:** Below `1024px`, the Left Navigation Rail auto-collapses to `52px` icons, and two-column split views stack vertically—strictly pinning the Tier-3 Approval Queue **above** the Live Activity Stream on Command Deck so pending approvals are never buried below the fold.
- **Drawer Cap:** Caps cleanly at `min(480px, calc(100vw - 52px))`.

### 3.3 Keyboard-First Ergonomics & Approval Safety Rules
- **Input-Focus Guard:** All single-key shortcuts (`1`–`5`, `/`, `[`, `j`/`k`, `D`, `?`) are strictly suppressed inside `<input>`, `<textarea>`, `[contenteditable]`, or open modals.
- **Navigation Shortcuts:**
  - `1`–`5`: Switch between the 5 top-level views.
  - `Ctrl + K` (and `/` outside inputs): Open `cmdk`-backed `CommandDialog` to search `brain.db`, jump to a trace/span ID, switch workspaces, inspect an agent, or toggle Local-Only Mode. *(Safety invariant: never execute Tier-3 approvals or destructive rollbacks directly from the palette—selecting navigates to inspect first.)*
  - `↑` / `↓` (and `j` / `k`): Move selection across lists/trees (live-syncing the Detail Drawer).
  - `[`: Toggle Left Navigation Rail width (`200px` ↔ `52px`).
  - `Esc`: Layered dismissal (`Command Palette` → `Popover/Modal` → `Detail Drawer` → `Active search filter`).
  - `?`: Toggle compact keyboard shortcut legend.
- **Tier-3 Approval Safety Rule (Zero Accidental Rubber-Stamping):**
  - **Forbidden Bindings:** Never bind bare `Enter`, `Space`, or `A` to Approve.
  - **Deliberate Approval Only:** Requires clicking `Approve Once` / `Approve for This Trace`, or pressing `Ctrl + Shift + Enter` while the inspected card holds focus—guarded by a **350 ms post-mount arming delay** so newly arriving cards cannot intercept a mid-flight keystroke.
  - **Frictionless Fail-Safe Deny:** Pressing `D` on a focused card denies immediately; `Shift + D` opens and focuses the optional `"Deny with feedback note"` input.

---

## 4. High-Stakes Interaction Flows

### 4.1 Tier-3 Approval Card Anatomy
- **Surface:** `#161A22` surface, `1px` `#2E3747` border, and a **`3px` solid left risk rail** (Signal Crimson `#EF4444` for Irreversible or Untrusted-tainted calls; Crisp Amber `#E5A93B` for Reversible Tier-3 calls—avoiding full-red alarm blindness).
- **Header Row:** Calling agent pill + monospace call-chain breadcrumb (`Claude Code -> Codex CLI`), monospace Risk Trigger badge (`SHELL_INSTALL`, `DELETE_OUTSIDE_ROOT`, `CURSOR_HANDOFF`, `CLOUD_VLM_UPLOAD`), Reversibility tag (`Reversible (Snapshot)` vs. `Irreversible`), and live `tabular-nums` fail-closed countdown (`04:52`) paired with a `2px` bottom GPU `scaleX` progress hairline (neutral `#2E3747`, turning Signal Crimson in the final `30 s`).
- **Payload Preview (`#090B0E` inset, JetBrains Mono `12px`):** Exact canonicalized command + cwd, normalized URL/domain, target `HWND` (`process.exe — Window Title`), or inline unified diff preview (auto-collapsed past 20 lines with `Expand full diff (+N lines)` opening the virtualized Detail Drawer).
- **Untrusted Data Provenance Banner:** Whenever the calling span immediately follows untrusted DOM, OCR, or external file ingestion, pins a Burnt Ochre (`#F97316`) `1px` dashed banner directly above the payload: `UNTRUSTED INPUT CONTEXT — Triggered after reading <source>. Verify arguments before approving.`
- **Action Bar:**
  - Left: `Deny` (`D`) + `Deny with note` (`Shift+D`, expands inline single-line feedback input sent back to the agent).
  - Right: `Approve Once` (`Ctrl+Shift+Enter`, 350 ms arming delay) + `Approve for This Trace` with immutable scope pill (`trace_8f2a · npm install · workspace`).
  - **Scope Safety Invariant:** `Approve for This Trace` is hidden/disabled on **Irreversible** actions, `CURSOR_HANDOFF`, `CLOUD_VLM_UPLOAD`, `LIVE_BROWSER_ATTACH`, and `UNTRUSTED`-tainted spans (strictly `Approve Once` only).
- **Motion & Toast Deep-Link (`/?approval=<id>`):** Cards animate via `AnimatePresence` (`opacity` + `translateY(-4px)`, `160 ms`), resolving into a 1-line outcome receipt in the Live Activity Stream. Deep-linking from a Windows Toast scrolls the target card into view, focuses it, and flashes its `1px` border once (`#5E9BFF` → `#2E3747`, `200 ms`). If already timed out or resolved, shows a dismissible notice (`"Approval <id> expired <time> ago — auto-denied fail-closed"`) with a direct `Inspect Trace` link.

### 4.2 Cursor Handoff Lock State (Gated Tier-3 Foreground `SendInput`)
1. **Pre-Handoff 500 ms Hands-Off Beat:** Immediately after approving a `CURSOR_HANDOFF` card, shows a `500 ms` arming beat (`"Starting input handoff — release mouse"`) so residual mouse motion from clicking `Approve Once` does not cause a false-positive self-abort.
2. **Active Handoff Banner (Pinned Below Top Bar):** `#161A22` surface, `3px` Steel Cobalt left accent, `1px` Amber top hairline (zero strobing). Displays `AGENT CONTROLLING INPUT · <agent> · <process.exe — Window Title>`, live `tabular-nums` elapsed duration, physical abort instruction (`Move mouse or press Ctrl + Alt + Esc to abort`), and an inline `Abort Input` button.
3. Clears on completion (`140 ms` slide-up) or logs `CURSOR_HANDOFF_USER_ABORT` if overridden by physical mouse input.

### 4.3 Emergency Kill-Switch & Post-Kill Recovery Banner
- Clicking `KILL` or pressing `Ctrl + Alt + Esc` fires immediately with **zero confirmation modal**.
- Top Bar health dot switches to Crimson `HALTED`; open Tier-3 approval cards transition to disabled `REVOKED BY KILL-SWITCH` and clear.
- **Persistent `PANIC HALT ACTIVE` Banner (Below Top Bar, `#2A1215`, `1px` `#EF4444` bottom border):** Displays halt timestamp, terminated Job Object count, revoked Tier-3 approval count, released file lease locks, and conditional `retained_dirty` Git worktrees count (`> 0`).
- **Recovery Actions:** `Inspect Last Trace & Rollback` (deep-links to `/traces` or `/safety`) and `Resume Operations` (explicit user click clearing the daemon panic latch, with helper copy: `"Clears halt lock; terminated jobs will not auto-restart."`).

---

## 5. Detailed Anatomy of the 5 Core Views & Global States

### 5.1 View 1 — Command Deck (`/`)
- **Layout:** Stable `42%` left / `58%` right split (`1px` `#1F2530` vertical divider); stacks vertically below `1024px` with Approvals pinned on top.
- **Left Pane:**
  - *Tier-3 Approval Queue (Top):* Priority-ordered (oldest / shortest remaining countdown first); collapses to a compact 1-line healthy bar (`0 pending approvals · Fail-closed gate armed`) when empty.
  - *Active File Locks & Running Spans (Bottom):* Live monospace list of active read/write lease locks (`path`, `mode`, holder agent, `TTL` remaining in `tabular-nums`) and running spans linking to `/traces?span=<id>`.
- **Right Pane (Live Activity Stream):** Header strip with filter chips (`Agent`, `Tier 1/2/3`, `Status: All / Blocked / Errors`), text filter, and `Pause Stream` toggle. Virtualized via `@tanstack/react-virtual` (1,000-event ring buffer, newest-at-top). Scrolling past row 0 triggers **Freeze-on-Scroll** with a floating Cobalt pill (`Paused · N new events · Jump to latest`).

### 5.2 View 2 — Delegation Call-Tree & Trace Inspector (`/traces`)
- **Layout:** Left Root Traces list (`260px`, collapsible, filterable by workspace/status/time) + central Call-Tree & Timing Waterfall + `480px` Span Detail Drawer.
- **Call-Tree & Waterfall:** Keyboard-navigable (`↑`/`↓` select, `←`/`→` collapse/expand) hierarchical tree showing Agent Pill, Tool/Task Name, Status Dot, and guard badges (`LOOP_BLOCKED`, `DEPTH_CAP`, `BUDGET_CAP`, `IDLE_TIMEOUT`, `LOCK_CONFLICT`, `BLACKLIST_DENIED`), aligned with horizontal execution + lock-wait waterfall bars, token counts, and USD spend (`tabular-nums`).
- **Span Detail Drawer (4 Sub-Tabs):** `Overview` (metadata, `CallContext` ancestry, timing, `Jump to Snapshot`), `I/O & Diff` (monospace I/O + unified diff + Burnt Ochre `UNTRUSTED` banner when tainted), `Memory & Locks` (`brain.db` reads/writes + locks held/contended), `Errors & Raw` (error code, retries, copyable redacted JSON envelope).

### 5.3 View 3 — Shared Memory & Sync Preview (`/memory`)
- **Top Control Bar:** Search input with live engine/latency pill (`FTS5 · 9 ms` or `Hybrid RRF · 42 ms`, plus `Indexing N vectors` indicator while `embedding_jobs` drains), `Workspace` / `Global` segmented toggle, filter chips (`ADR`, `Task`, `Summary`, `Preference`, `Pinned`, `Agent`), and `+ New Memory` button.
- **Split Pane (`~60%` Virtualized Table / `~40%` Live Sync Preview):**
  - *Memory Table (`36px` rows):* Pin toggle, Type badge, Title/Snippet, Source Agent, Scope, Updated timestamp (`tabular-nums`). Clicking opens the Detail Drawer for inline create/edit/pin/delete (with unsaved-changes guard).
  - *Live Sync Preview (Read-Only):* Tabbed `BLACKVEIL.md` (with `X.X / 8.0 KB` budget gauge turning Amber `> 85%`) and `AGENTS.md` Managed Block (`<!-- BLACKVEIL:START --> ... <!-- BLACKVEIL:END -->`), showing last sync timestamp, short SHA-256 hash, `Sync Now` button, and an inline Amber warning if `AGENTS.md` markers are missing/malformed.

### 5.4 View 4 — Connected Agents & Health (`/agents`)
- **High-Density Sectioned Table:** Cleanly sectioned into `Tier-1 First-Class` and `Tier-2 Presets` (zero bento card soup), with toolbar actions (`Test All Health`, `View agents.yaml`).
- **Columns:** `Agent & Version`, `Status` (Emerald `HEALTHY` + ms, Amber `DEGRADED` / drift warning, Muted Red `OFFLINE`, Neutral Slate `LOCAL-ONLY`), `Transport` (`MCP stdio`, `MCP HTTP`, `CLI`, `OpenAI HTTP`), `Capabilities`, `Active` (`tabular-nums`), and `Controls` (Enable/Disable + `Test Health`).
- **`agents.yaml` Read-Only Drawer Viewer:** Renders config structure showing secret references (`cred://blackveil/...`, `${ENV_VAR}`) with `Configured` / `Missing` badges—never exposing plaintext secrets.

### 5.5 View 5 — Snapshots, Rollback & Safety Policy (`/safety?tab=snapshots|policy`)
- **Sub-Tab A — Snapshots & Rollback:** Top storage meter (`X MB / 2.0 GB` FIFO) + `Purge Unpinned Expired`; conditional `Retained Dirty Worktrees` strip (when `> 0`, with `Inspect Diff` and `Discard Worktree`); chronological Trace → Span snapshot list with pin toggle and `Restore Span` / `Restore Full Trace`. Opening the **Rollback Confirmation Drawer** renders the virtualized unified diff and runs a live disk SHA-256 check—if a file mutated post-snapshot, displays an Amber `MODIFIED SINCE SNAPSHOT` drift warning and defaults to `"Capture pre-restore safety snapshot"` (checked by default).
- **Sub-Tab B — Policy & Blacklists:** Workspace Trust Preset selector (`Strict` / `Balanced` / `Dev-Fast`), `Local-Only Mode` toggle, inline add/remove CRUD for user-custom Path/Window/Domain blacklists with Zod validation, and a collapsed-by-default read-only `LOCKED BY KERNEL` section displaying immutable 3-tier invariants and default hard blacklists.

### 5.6 Global Loading, Empty & Degraded States
- **150 ms Anti-Flicker Gate:** Never show loading skeletons unless a local query exceeds `150 ms`; when shown, use quiet static matte bars (`#161A22`, zero shimmer animations).
- **Empty States:** Compact monospace status + copyable CLI command or single primary button (zero decorative illustrations).
- **Deterministic Top-Banner Priority Stack (Below `44px` Top Bar):**
  1. `PANIC HALT ACTIVE` *(Crimson `#2A1215`)*
  2. `WEBSOCKET RECONNECTING` *(Amber — `Reconnecting to blackveild... retry in 3s`, disables mutations while preserving read-only inspection; auto-rehydrates on reconnect)*
  3. `SAFE / MEMORY-ONLY MODE` *(Amber — when `blackveil-driver` exceeds 3 restarts in 60s; shows `Restart Driver` button)*
  4. `AGENT CONTROLLING INPUT` *(Steel Cobalt / Amber — active Tier-3 Cursor Handoff Lock)*

---

## 6. Accessibility (WCAG 2.1 AA), Local Browser Auth & Shared Vocabulary

### 6.1 Accessibility Standard (WCAG 2.1 AA)
- **Contrast:** All readable text enforces `>= 4.5:1` across all 4 obsidian surfaces (`--text-muted` set to `#828C9F` for `>= 4.5:1` on `#1D232E`); UI borders, icons, and focus rings enforce `>= 3:1`.
- **Zero Color-Only Meaning (WCAG 1.4.1):** Every semantic hue pairs with an explicit monospace text label, distinct icon, or border pattern (e.g., `1px` dashed border + `UNTRUSTED`, `TIER 1/2/3`, `HEALTHY/DEGRADED/OFFLINE/LOCAL-ONLY`).
- **Focus Visibility & Restoration:** `2px` solid Steel Cobalt (`#5E9BFF`) `:focus-visible` outline with `2px` offset everywhere. Closing drawers/palettes restores focus to the triggering control; resolving a Tier-3 card moves focus to the next pending card or queue header.
- **ARIA Live Region Discipline:**
  - `role="alert"` / `aria-live="assertive"`: Strictly reserved for incoming Tier-3 approvals, `PANIC HALT ACTIVE`, and `AGENT CONTROLLING INPUT`.
  - `aria-live="polite"`: Used for WebSocket reconnecting/reconnected, `SAFE / MEMORY-ONLY MODE`, rollback receipts, and `Sync Now` confirmations.
  - **Never** attach `aria-live` to the high-frequency Live Activity Stream.

### 6.2 Seamless Local Browser Auth Handshake (`blackveil ui` & WinRT Toast → `127.0.0.1:4242`)
- **Zero Token Leakage:** `~/.blackveil/auth.token` never appears in browser URLs, browser history, `Referer` headers, Toast XML, or `localStorage`.
- **Two 30-Second Single-Use Cryptographic Ticket Flows:**
  1. **`blackveil ui`:** CLI reads `auth.token`, calls `POST http://127.0.0.1:<port>/api/v1/auth/ticket` to mint a 256-bit single-use ticket (`30 s` TTL in `blackveild` memory), and opens `http://127.0.0.1:<port>/auth/callback?ticket=<ticket>&next=/`.
  2. **Windows Toast (`Inspect & Approve`):** Toast XML holds only the opaque `approval_id`. Clicking triggers `driver.toast_action`, prompting `blackveild` to mint a fresh 30-second ticket at click time and open `/auth/callback?ticket=<fresh_ticket>&next=/?approval=<id>`.
- **`/auth/callback` Hardening:** Atomically consumes/deletes the ticket on first use (replay → `401`); validates `next` as a single-slash internal relative path (rejecting `//`, schemes, backslashes); sets `HttpOnly; SameSite=Strict; Path=/` session cookie bound to `instance_id` (invalidated on daemon restart); sends `Cache-Control: no-store` and `Referrer-Policy: no-referrer`; `302` redirects to clean `next`. All `/api/v1/*` requests enforce `Host` + `Origin` (`http://127.0.0.1:<port>`) + `Sec-Fetch-Site`, and all state-changing `/api/v1/*` mutations enforce session-bound `X-Blackveil-Csrf`.
- **Manual Browser Visit Fallback:** Navigating directly to `http://127.0.0.1:4242` without a valid cookie renders a minimal `#090B0E` unlock screen (zero daemon data exposed) with a one-click copyable `blackveil ui` command and a masked `auth.token` paste input exchanged via `POST /api/v1/auth/session`.

### 6.3 Cross-Surface Canonical Vocabulary (`@blackveil/shared`)
Imported verbatim by `@blackveil/cli`, `blackveild` (WinRT Toast copy), and `web/` to prevent synonym drift:

| Domain | Canonical Shared Labels (CLI · Toast · Web UI) |
| :--- | :--- |
| **Risk Tiers** | `TIER 1` · `TIER 2` · `TIER 3` |
| **Daemon & Safety Modes** | `ACTIVE` · `SAFE / MEMORY-ONLY` · `AGENT CONTROLLING INPUT` · `PANIC HALT ACTIVE` |
| **Agent Health States** | `HEALTHY` · `DEGRADED` · `OFFLINE` · `LOCAL-ONLY` |
| **Approval Outcomes** | `PENDING` · `APPROVED ONCE` · `APPROVED FOR TRACE` · `DENIED` · `EXPIRED` · `REVOKED BY KILL-SWITCH` |
| **Guard / Block Codes** | `BLACKLIST_DENIED` · `LOCAL_ONLY_BLOCKED` · `FEATURE_DISABLED` · `SCHEMA_DRIFT` · `LOOP_BLOCKED` · `DEPTH_CAP` · `BUDGET_CAP` · `IDLE_TIMEOUT` · `LOCK_CONFLICT` · `UIPI_ELEVATED_WINDOW` |
| **Worktree & Diff Flags** | `UNTRUSTED` · `MODIFIED SINCE SNAPSHOT` · `RETAINED DIRTY` |
