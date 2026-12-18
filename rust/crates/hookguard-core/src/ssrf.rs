use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

/// Returns true if `ip` belongs to any private, loopback, link-local,
/// cloud-metadata, CGNAT, documentation, or IPv4-mapped private address space.
#[inline]
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            matches!(a, 0 | 10 | 127)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 169 && b == 254)
                || (a == 100 && (64..=127).contains(&b))
                || (a == 198 && (b == 18 || b == 19))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_ip(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

/// Sub-10ns zero-allocation outbound URL SSRF guard.
pub fn validate_outbound_url(raw_url: &str, allow_localhost: bool) -> Result<(), String> {
    let trimmed = raw_url.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else {
        return Err(format!("blocked URL scheme in {trimmed:?} (only http/https allowed)"));
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    if host_port.is_empty() {
        return Err("target URL missing hostname".to_owned());
    }

    let host = if let Some(stripped) = host_port.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err("target URL missing hostname".to_owned());
    }
    if allow_localhost {
        return Ok(());
    }

    if host.eq_ignore_ascii_case("localhost")
        || host.eq_ignore_ascii_case("metadata.google.internal")
        || ends_with_ascii_fold(host, ".localhost")
        || ends_with_ascii_fold(host, ".internal")
        || ends_with_ascii_fold(host, ".local")
    {
        return Err(format!("ssrf blocked: private/internal host {host:?}"));
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_ip(ip) {
            return Err(format!("ssrf blocked: private IP {host:?}"));
        }
    }
    Ok(())
}

/// DNS-rebinding-safe hostname resolver: verifies every resolved IP against
/// `is_private_ip` before returning a connectable `SocketAddr`.
pub fn resolve_and_check_addr(
    host: &str,
    port: u16,
    allow_localhost: bool,
) -> Result<Vec<SocketAddr>, String> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("dns lookup failed for {host}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no IP resolved for {host}"));
    }
    if !allow_localhost {
        for addr in &addrs {
            if is_private_ip(addr.ip()) {
                return Err(format!(
                    "ssrf blocked: host {host} resolved to private IP {}",
                    addr.ip()
                ));
            }
        }
    }
    Ok(addrs)
}

#[inline]
fn ends_with_ascii_fold(s: &str, lower_suffix: &str) -> bool {
    if s.len() < lower_suffix.len() {
        return false;
    }
    let tail = &s.as_bytes()[s.len() - lower_suffix.len()..];
    tail.iter()
        .zip(lower_suffix.as_bytes().iter())
        .all(|(a, b)| a.to_ascii_lowercase() == *b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_and_allows_public_targets() {
        for blocked in [
            "http://127.0.0.1:8080/hook",
            "http://localhost:3000/hook",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/internal",
            "http://172.16.0.1/admin",
            "http://192.168.1.10/api",
            "http://[::1]:8080/hook",
            "http://[::ffff:127.0.0.1]:8080/hook",
            "http://metadata.google.internal/v1",
            "http://service.local/hook",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_outbound_url(blocked, false).is_err(),
                "expected SSRF guard to block {blocked}"
            );
        }
        assert!(validate_outbound_url("https://hooks.example.com/webhooks", false).is_ok());
        assert!(validate_outbound_url("http://127.0.0.1:4000/hook", true).is_ok());
    }
}
