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
