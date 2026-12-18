pub mod client;
pub mod server;

pub use client::{build_wire_request, run_pipelined_load_mio, LoadStats, PipeConn};
pub use server::{
    AsyncBatchHandler, BatchHandler, CommitPermit, HeaderSlice, RequestView, Response, Server,
    ServerConfig, ServerHandle,
};

use hookguard_core::crypto::{Verifier, VerifyResult};

/// Cryptographically verifies a zero-copy `RequestView` against a precompiled
/// `Verifier` with zero heap allocations.
#[inline]
pub fn verify_request_fast(
    verifier: &Verifier,
    req: &RequestView<'_>,
    now_unix: i64,
) -> VerifyResult {
    if !verifier.has_secret() {
        return VerifyResult::ok("unconfigured", "No signing secret configured");
    }
    let raw_sig = req.header_str(verifier.provider().signature_header());
    let (ts_k, id_k) = verifier.provider().secondary_headers();
    let ts_raw = if ts_k.is_empty() {
        ""
    } else {
        req.header_str(ts_k)
    };
    let msg_id = if id_k.is_empty() {
        ""
    } else {
        req.header_str(id_k)
    };
    verifier.verify_fast(raw_sig, ts_raw, msg_id, req.body, now_unix)
}
