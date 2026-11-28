# BLACKVEIL (`blackveil-os`)

> **BLACKVEIL is a local-first AI operating layer that gives every AI model, CLI, and coding tool one shared memory, cross-agent delegation, and safe, background-first control over your entire desktop.**

[![Status](https://img.shields.io/badge/Status-Pre--Alpha%20%7C%20Active%20Architecture-orange?style=flat-square)](#project-status)
[![Platform](https://img.shields.io/badge/Platform-Windows%2011%20%7C%2010%20(macOS%20%26%20Linux%20Planned)-0078D6?style=flat-square)](#system-requirements)
[![Protocol](https://img.shields.io/badge/Protocol-MCP%20%7C%20CLI%20%7C%20OpenAI--Compatible-6E40C9?style=flat-square)](#supported-ais)
[![Local-First](https://img.shields.io/badge/Local--First-100%25%20On--Device%20Memory-2EA043?style=flat-square)](#core-capabilities)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue?style=flat-square)](#license--disclaimer)

<a id="project-status"></a>
**Project Status:** **Pre-Alpha — Active Architecture** (tracking toward `v0.1.0-dev` once Phase 1 implementation begins). Architecture and specifications are actively being finalized, and breaking changes are expected before the first alpha release.

> [!CAUTION]
> **Pre-Alpha Safety Notice:** BLACKVEIL can execute shell commands, edit local files, and control native desktop and browser applications. Tier-3 human approval gates and the global `Ctrl + Alt + Esc` hardware kill-switch are enabled by default, but during Pre-Alpha you should only test BLACKVEIL inside a non-critical workspace or virtual machine.

---

## Why BLACKVEIL?

Existing MCP routers only forward and aggregate tool calls without shared state, and single-agent computer-use tools lock you into one model while hijacking your mouse and keyboard.

**BLACKVEIL (`blackveil-os`)** unifies both worlds into a single local-first OS layer with zero vendor lock-in:

- **One live brain across every tool:** Every connected AI—whether an MCP client, headless CLI, local Ollama model, or cloud API—reads and writes to the same persistent local memory (`brain.db` + auto-synced `BLACKVEIL.md` / `AGENTS.md`).
- **Coordinated multi-AI teamwork:** Any connected AI can hand off subtasks to a better-suited teammate (for example, `Claude Code` delegating to `Codex CLI` or a local `Ollama` worker) with built-in file-conflict locking and infinite-loop protection.
- **Background-first desktop control under one safety plane:** Agents act across terminal, native Windows apps, and browsers without hijacking your cursor, governed by a unified 3-tier risk gate and an instant kill-switch.

---

## Target Users & v1 Scope

- **Primary (Core v1 Users):** Solo AI-native developers and Windows power users juggling multiple AI CLIs, IDEs, and local/cloud models daily (`Antigravity`, `Claude Code`, `Codex CLI`, `Gemini`, `OpenCode`, `Ollama`) who want shared persistent memory, seamless cross-agent delegation, and safe desktop control without manual copy-pasting or context loss.
- **Secondary (Early Adopters):** Indie builders and local automation engineers building multi-agent workflows across terminals, browsers, and native desktop apps with local-first privacy, strict risk gates, and zero cloud lock-in.
- **Explicitly Out of Scope for v1:** Multi-user teams, enterprise RBAC, and cloud-hosted shared workspaces. v1 is strictly single-user, single-machine, and local-first.

---

## Core Capabilities

1. **Unified Shared Memory:** A local SQLite knowledge store (`brain.db`) paired with auto-synced project context files (`BLACKVEIL.md` / `AGENTS.md`) so every connected AI shares live project state, action history, and architectural decisions.
2. **Universal AI Plug-In & Cross-Delegation:** Protocol-agnostic adapters (MCP server/client, headless CLI wrappers, OpenAI-compatible HTTP workers, and declarative `agents.yaml` presets) enabling safe cross-agent invocation with file-conflict locks and loop/depth guards.
3. **Full Desktop Control Kernel:** Lets connected AIs observe and act across terminals/files, native desktop apps via Windows UI Automation (UIA), browsers via Chrome DevTools Protocol (CDP / Playwright), and screen Vision/OCR fallback—prioritizing background execution so your cursor stays free.
4. **Local Web Control Center (`localhost:4242`):** Real-time React control center showing live shared memory, cross-agent call trees, pending Tier-3 approval prompts, rollback history, and usage telemetry.

---

## Supported AIs

| Tier | Support Level | Included Tools & Models |
| :--- | :--- | :--- |
| **Tier-1 (v1 Launch)** | First-class `blackveil connect`, auto-config, & full test coverage | **Antigravity** (App + `agy` CLI via MCP & CLI), **Claude Code** (MCP + headless CLI), **OpenAI Codex CLI** (MCP + headless CLI), **Gemini** (Google AI / Gemini API worker + Antigravity bridge), **Ollama** (local OpenAI-compatible worker & local embeddings) |
| **Tier-2 (v1 Ready)** | Built-in `agents.yaml` templates (bring your own API key / CLI) | **OpenCode** (headless CLI/server adapter), **Meta Muse** (Muse Spark / Ember via OpenAI-compatible Meta Model API), **xAI Grok** (OpenAI-compatible HTTP adapter), **NVIDIA NIM** (OpenAI-compatible HTTP adapter) |
| **v1.1+ Roadmap** | Deep native installers & ecosystem plugins | First-class `blackveil connect` installers & optimizations for OpenCode, Muse Code, Grok, and NVIDIA NIM; rich Antigravity MCP Apps inline UI widgets; community adapter plugin registry |

---

## Architecture & Tech Stack

BLACKVEIL uses a hybrid architecture with a strict JSON-RPC/stdio boundary between the platform-agnostic orchestrator and the OS-native driver:

- **Core Daemon & Orchestrator (`packages/` — TypeScript / Node.js):** Hosts the MCP server/client, `brain.db` (SQLite) memory engine, `agents.yaml` delegation bus, Playwright/CDP browser driver, and the `localhost:4242` REST/WebSocket backend.
- **Native OS Driver & Watchdog (`drivers/windows/` — Rust `blackveil-driver`):** A lightweight native sidecar handling Windows UI Automation (UIA), `Windows.Graphics.Capture`, Windows Job Object process-tree isolation, and the hardware-level `Ctrl + Alt + Esc` global kill-switch. Designed as a swappable boundary for future macOS and Linux drivers.
- **Local Web Control Center (`web/` — React + TypeScript + Vite):** Shares strongly typed contracts with the core daemon.

### Execution Model

BLACKVEIL runs as a **User-Session Background Daemon** (auto-started on login via Windows Task Scheduler / Startup rather than a Session-0 Windows Service) so it retains direct access to interactive UI Automation trees, screen capture, and the global `Ctrl + Alt + Esc` hotkey.

---

## Safety & Sandboxing

Because BLACKVEIL bridges autonomous agents to real OS capabilities, safety is enforced at the kernel boundary rather than left to model prompts:

- **3-Tier Risk Approval Gate:**
  - **Tier 1 (Safe / Read-Only):** Auto-runs low-risk inspection and read actions.
  - **Tier 2 (Reversible State Changes):** Creates lightweight pre-action snapshots so file edits and reversible operations can be rolled back.
  - **Tier 3 (High-Risk / Destructive):** Pauses execution and requires explicit human approval in the Control Center or CLI before running.
- **Sensitive Path & Window Blacklists:** Built-in rules block agents from reading sensitive paths (such as `.env` files, SSH keys, and credential stores) or interacting with protected windows (such as password managers and banking sessions).
- **Instant Emergency Kill-Switch:** Pressing `Ctrl + Alt + Esc` globally—or running `blackveil kill`—immediately terminates all active agent Windows Job Object process trees.
- **Explicit Sandboxing Limits:** BLACKVEIL enforces policy guardrails, path/window blacklists, and Windows Job Object process-tree isolation; it does **not** provide full OS or VM virtualization. See [AUTHENTICATION_AND_SECURITY.md](./AUTHENTICATION_AND_SECURITY.md) for the full threat model and policy specification.

---

## System Requirements

- **Operating System:** **Windows 11 (64-bit)** primary; **Windows 10 64-bit (22H2 / build 19045+)** supported on a best-effort basis *(standard Microsoft Windows 10 support ended in October 2025, though `Windows.Graphics.Capture` and UI Automation still run on 22H2)*. macOS and Linux support are planned post-v1.

| Tier | Workload | Minimum Specs |
| :--- | :--- | :--- |
| **Base Tier** | Cloud APIs + CLI Agents + UIA/CDP + Lightweight OCR | 4-core CPU, 8 GB RAM, 500 MB free disk space, Node.js 22+ LTS (`>= 22.23.0`, for v1 `npm` install), no GPU required |
| **Local AI Tier** | Ollama + Local Embeddings / Vision Models | 16 GB+ RAM (32 GB recommended for 14B–32B models), NVIDIA/AMD GPU with 8 GB+ VRAM *(optional; CPU inference works slowly for small models)* |

---

## Installation & CLI Vision (Preview)

> [!NOTE]
> The commands below reflect the planned v1 CLI surface currently being specified in `docs/`.

### Installation

- **v1 (Developer-First):**
  ```powershell
  npm i -g blackveil-os
  ```
  Installs the platform-matched optional dependency (`@blackveil/driver-win32-x64`) automatically with zero custom `postinstall` scripts or runtime downloads.
- **Post-v1 (Broad Windows Release):** Native self-contained distribution via `winget install Blackveil.OS` and Scoop, with an optional system tray indicator.

### Core CLI Commands

```powershell
blackveil init              # Initialize brain.db, agents.yaml, and sync project context files
blackveil up                # Start the background daemon (--autostart for Windows login)
blackveil down              # Gracefully stop the background daemon
blackveil status            # Show live daemon, memory, and connected agent status
blackveil doctor            # Run environment, driver, and dependency diagnostics
blackveil connect <agent>   # Auto-wire MCP/CLI configs (e.g. antigravity, claude-code, codex-cli, gemini, ollama)
blackveil ui                # Open the local Web Control Center (http://127.0.0.1:4242)
blackveil kill              # Immediate kill-switch terminating all active agent job trees
```

---

## Repository Structure

```text
blackveil-os/
├── packages/             # Platform-agnostic 5-package DAG (shared, core, adapters, daemon, cli)
├── drivers/              # OS-specific desktop kernels & kill-switch watchdogs
│   ├── common/           # Shared NDJSON JSON-RPC 2.0 dispatcher & 8 OS abstraction traits
│   └── windows/          # Rust sidecar: UIA, Windows.Graphics.Capture, Job Objects, Ctrl+Alt+Esc
├── web/                  # Local Control Center UI (localhost:4242 — React + Vite)
├── presets/              # Default agents.yaml templates & built-in safety blacklists
├── tests/                # Cross-package integration, safety-gate & kill-switch E2E tests
├── scripts/              # Dev bootstrap, cross-build, and Windows packaging scripts
├── docs/                 # 15-file architecture, PRD, API, MCP & security specs
├── AGENTS.md             # AI coding instructions (dogfooding BLACKVEIL's own convention)
├── README.md
└── LICENSE
```

---

## Documentation Map

| Document | Purpose |
| :--- | :--- |
| [Readme.md](./Readme.md) | Project overview, positioning, stack, and repository map |
| [PRD.md](./PRD.md) | Product requirements, user journeys, scope, and success criteria |
| [ARCHITECTURE.md](./ARCHITECTURE.md) | System architecture, sidecar boundary, and component design |
| [DESIGN.md](./DESIGN.md) | Control Center UI/UX, interaction flows, and component specs |
| [DATABASE.md](./DATABASE.md) | `brain.db` SQLite schema, memory indexing, and migrations |
| [API.md](./API.md) | Local daemon HTTP/WebSocket API and JSON-RPC driver contracts |
| [AUTHENTICATION_AND_SECURITY.md](./AUTHENTICATION_AND_SECURITY.md) | Threat model, 3-tier risk gates, blacklists, and kill-switch guarantees |
| [INTEGRATIONS.md](./INTEGRATIONS.md) | CLI wrappers, OpenAI-compatible workers, and `agents.yaml` presets |
| [MCP_CONNECTION.md](./MCP_CONNECTION.md) | MCP server/client topology, tool schemas, and client wiring |
| [SETUP.md](./SETUP.md) | Local development setup, Rust/Node toolchains, and run commands |
| [PROJECT_IMPLEMENTATION.md](./PROJECT_IMPLEMENTATION.md) | Phased build roadmap, milestones, and deliverables |
| [FEATURE_DEVELOPMENT.md](./FEATURE_DEVELOPMENT.md) | Feature implementation specs and engineering workflows |
| [TESTING_AND_QA.md](./TESTING_AND_QA.md) | Unit, integration, safety-gate, and kill-switch E2E verification |
| [DEBUGGING.md](./DEBUGGING.md) | Telemetry, structured logs, diagnostics, and troubleshooting |
| [AGENTS.md](../AGENTS.md) | Repository coding conventions and agent operating rules |

---

## Community & Feedback

- **Repository:** `https://github.com/<your-handle-or-org>/blackveil-os` *(placeholder until public repository creation)*
- **Feedback & Proposals:** Use **GitHub Discussions** for architecture ideas and **GitHub Issues** for bug reports and feature requests.

---

## License & Disclaimer

Licensed under the **Apache License, Version 2.0** — see [LICENSE](../LICENSE) for full terms.

**Disclaimer:** This software is provided **"AS IS"**, without warranty of any kind, express or implied. You remain solely responsible for all shell commands, file modifications, API calls, and desktop or browser actions automated, delegated, or approved through BLACKVEIL and any connected AI models or tools—use at your own risk.
