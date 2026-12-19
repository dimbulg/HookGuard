pub mod cluster;
pub mod crypto;
pub mod filter;
pub mod guard;
pub mod otel;
pub mod portal;
pub mod sinks;
pub mod ssrf;
pub mod transform;
pub mod wal;

use std::cell::RefCell;

thread_local! {
    static RAND_BUF: RefCell<([u8; 4096], usize)> = const { RefCell::new(([0u8; 4096], 4096)) };
}

/// Writes `n` cryptographically random bytes encoded as `2 * n` lowercase hex
/// ASCII bytes into `out` while amortizing `getrandom` syscalls across a 4 KiB
/// thread-local buffer (zero heap allocations).
pub fn fast_random_hex_into(out: &mut [u8], n: usize) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if n == 0 || n > 64 || out.len() < n * 2 {
        return 0;
    }
    let mut raw = [0u8; 64];
    RAND_BUF.with(|cell| {
        let mut guard = cell.borrow_mut();
        if guard.1 + n > guard.0.len() {
            let _ = getrandom::getrandom(&mut guard.0);
            guard.1 = 0;
        }
        let pos = guard.1;
        raw[..n].copy_from_slice(&guard.0[pos..pos + n]);
        guard.1 = pos + n;
    });
    for i in 0..n {
        let b = raw[i];
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    n * 2
}

/// Returns `n` cryptographically random bytes formatted as lowercase hex.
pub fn fast_random_hex(n: usize) -> String {
    if n == 0 {
        return String::new();
    }
    if n <= 64 {
        let mut buf = [0u8; 128];
        let written = fast_random_hex_into(&mut buf, n);
        return std::str::from_utf8(&buf[..written]).unwrap_or("").to_owned();
    }
    let mut raw = vec![0u8; n];
    let _ = getrandom::getrandom(&mut raw);
    hex::encode(raw)
}

pub fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn now_unix_nanos() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}
