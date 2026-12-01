//! OS-neutral sidecar protocol DTOs, JSON-RPC 2.0 dispatcher, and 8 abstraction traits.

pub mod dispatcher;
pub mod error;
pub mod rpc;
pub mod traits;

/// Active sidecar wire protocol version (`docs/API.md` §4.2 & §5.3).
pub const PROTOCOL_VERSION: u32 = 1;

/// Maximum NDJSON line size (`1 MB`, `docs/API.md` §5.1).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Maximum `driver.proc_output` chunk size (`64 KB`, `docs/API.md` §4.1 & §5.1).
pub const MAX_PROC_OUTPUT_CHUNK_BYTES: usize = 64 * 1024;

/// Hard upper bound for UIA tree traversal depth (`docs/API.md` §4.2).
pub const MAX_UIA_DEPTH: u32 = 6;

/// Hard upper bound for UIA nodes returned by `uia.inspect_tree` (`docs/API.md` §4.2).
pub const MAX_UIA_NODES: u32 = 400;

/// Default UIA inspection timeout in milliseconds.
pub const DEFAULT_UIA_TIMEOUT_MS: u64 = 4_000;

/// Maximum allowed UIA inspection timeout in milliseconds.
pub const MAX_UIA_TIMEOUT_MS: u64 = 10_000;

/// Maximum inline PNG capture payload bytes (fits safely inside `MAX_FRAME_BYTES` base64-encoded).
pub const MAX_INLINE_CAPTURE_BYTES: usize = 512 * 1024;

/// Maximum ephemeral PNG capture file size (`8 MB`).
pub const MAX_TMP_CAPTURE_BYTES: u64 = 8 * 1024 * 1024;

/// Maximum capture width or height in pixels.
pub const MAX_CAPTURE_DIMENSION: u32 = 4096;

/// Maximum text payload length for UIA `ValuePattern` or `CURSOR_HANDOFF` typing.
pub const MAX_INPUT_TEXT_LEN: usize = 4096;

/// Mandatory minimum `CURSOR_HANDOFF` arming delay (`>= 500 ms`).
pub const MIN_HANDOFF_ARMING_DELAY_MS: u64 = 500;

/// Default `CURSOR_HANDOFF` execution timeout in milliseconds.
pub const DEFAULT_HANDOFF_TIMEOUT_MS: u64 = 10_000;

/// Maximum allowed `CURSOR_HANDOFF` execution timeout in milliseconds.
pub const MAX_HANDOFF_TIMEOUT_MS: u64 = 30_000;

/// Default physical mouse override threshold in pixels.
pub const DEFAULT_MOUSE_THRESHOLD_PX: u32 = 12;
