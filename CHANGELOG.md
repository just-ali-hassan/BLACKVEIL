# Changelog

All notable changes to **BLACKVEIL (`blackveil-os`)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-02

### Added
- **Loopback Governance Daemon (`blackveild`) & Auth Perimeter:**
  - Strictly binds to `127.0.0.1` (`4242` default) with zero CORS headers, non-loopback `Host`/`Origin` rejection, percent-encoded path auth gating, 1 MB request body caps, and owner-only Windows NTFS `PROTECTED_DACL` + symlink/junction containment across `BLACKVEIL_HOME`.
  - 256-bit CSPRNG `auth.token`, single-use 30s browser bootstrap tickets (`POST /api/v1/auth/ticket`), `httpOnly` `SameSite=Strict` session cookies, `X-Blackveil-Csrf` enforcement, and strict Content Security Policy (`script-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`, zero `'unsafe-inline'`).
- **Shared Memory (`brain.db`), Hybrid Search & Context Sync:**
  - Single-writer SQLite WAL (`BEGIN IMMEDIATE`) with forward-only numbered migrations, crash recovery, FTS5 + keyset pagination (zero `OFFSET`), and optional `sqlite-vec` hybrid RRF search with Ollama/ONNX embeddings.
  - Atomic `ContextSyncer` updates to `BLACKVEIL.md` and `AGENTS.md` managed blocks (`<!-- BLACKVEIL:START -->` / `<!-- BLACKVEIL:END -->`).
- **Policy Kernel, Taint Escalation & Redaction:**
  - Monotonic `policy.yaml` blacklists (ADS, UNC/device paths, NTFS junction escapes, sensitive paths/windows/domains, IDN homoglyph banking URLs, forbidden browser schemes), AST shell evaluation, session taint escalation (`Tier 2` → `Tier 3`, rejecting `approve_for_trace`), and 3-layer synchronous `SecretRedactionFilter`.
- **Cross-Agent Delegation & MCP Server (`/mcp`, `mcp-stdio`):**
  - 23 governed MCP tools, HMAC-signed Call-Tree tracing (`max_depth`, `max_revisits`, concurrency limits), git worktree isolation, file locks, and SQLite-backed SHA-256 anti-rug-pull schema pinning (`BrainMetaMcpSchemaPinStore`, `SCHEMA_DRIFT`).
- **Native Rust Windows Sidecar (`blackveil-driver.exe`):**
  - NDJSON JSON-RPC 2.0 over stdin/stdout with Windows Job Objects and zero-orphan `stdin` EOF teardown, global `Ctrl+Alt+Esc` panic chord, background UIA, WGC/WinRT OCR, gated `CURSOR_HANDOFF`, WinRT Toast approvals, Windows Credential Manager (`cred://blackveil/<key>`), and isolated Chromium CDP (`BrowserBackend`).
- **Web Control Center (`web/`) & CLI (`blackveil-os`):**
  - React 19 Tactical Obsidian Control Center (`/`, `/traces`, `/memory`, `/agents`, `/safety`) with offline Geist/JetBrains Mono fonts, `/ws` replay ring, `350 ms` chord-arming Tier-3 approvals, and `blackveil ui`.
  - `blackveil doctor [--security] [--json]` diagnostics, 50k FTS5 & idle RAM/CPU soak harnesses (`bench:fts5`, `soak:idle`), and `blackveil-os` + `@blackveil/driver-win32-x64` npm packaging with `SHA256SUMS.txt` verification (`release:smoke`).
