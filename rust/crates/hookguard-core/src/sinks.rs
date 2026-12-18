use chrono::{DateTime, Utc};
use ring::digest::{self, SHA256};
use ring::hmac;
use serde_json::json;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use crate::ssrf::resolve_and_check_addr;

/// Supported destination sink transports for HookGuard's Event Destinations
/// engine (matching and exceeding Hookdeck Outpost with zero heavy SDK bloat).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkKind {
    Http,
    RedisStream,
    Nats,
    AwsSqs,
    FileNdjson,
    Slack,
    Discord,
}

impl SinkKind {
    pub fn classify(target: &str) -> Self {
        let lower = target.trim().to_ascii_lowercase();
        if lower.starts_with("redis://") {
            Self::RedisStream
        } else if lower.starts_with("nats://") {
            Self::Nats
        } else if lower.starts_with("sqs+https://") || lower.starts_with("sqs+http://") {
            Self::AwsSqs
        } else if lower.starts_with("file://") {
            Self::FileNdjson
        } else if lower.starts_with("slack://") {
            Self::Slack
        } else if lower.starts_with("discord://") {
            Self::Discord
        } else {
            Self::Http
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::RedisStream => "redis_stream",
            Self::Nats => "nats",
            Self::AwsSqs => "aws_sqs",
            Self::FileNdjson => "file_ndjson",
            Self::Slack => "slack",
            Self::Discord => "discord",
        }
    }
}

/// Validates any supported destination URI against SSRF rules.
pub fn validate_sink_target(raw: &str, allow_private: bool) -> Result<SinkKind, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("destination target cannot be empty".to_owned());
    }
    let kind = SinkKind::classify(trimmed);
    match kind {
        SinkKind::FileNdjson => {
            if !allow_private {
                return Err(
                    "file:// sinks require --allow-localhost / allow_private mode".to_owned(),
                );
            }
            let path = trimmed.strip_prefix("file://").unwrap_or("");
            if path.is_empty() || path.contains("..") {
                return Err("invalid file:// sink path".to_owned());
            }
            Ok(kind)
        }
        SinkKind::RedisStream | SinkKind::Nats => {
            let (host, port, _) = parse_broker_uri(trimmed, if kind == SinkKind::RedisStream { 6379 } else { 4222 })?;
            let _ = resolve_and_check_addr(&host, port, allow_private)?;
            Ok(kind)
        }
        SinkKind::AwsSqs => {
            let http_url = trimmed.strip_prefix("sqs+").unwrap_or(trimmed);
            crate::ssrf::validate_outbound_url(http_url, allow_private)?;
            Ok(kind)
        }
        SinkKind::Slack => {
            let rest = trimmed.strip_prefix("slack://").unwrap_or("");
            let http_url = if rest.starts_with("http://") || rest.starts_with("https://") {
                rest.to_owned()
            } else {
                format!("https://{rest}")
            };
            crate::ssrf::validate_outbound_url(&http_url, allow_private)?;
            Ok(kind)
        }
        SinkKind::Discord => {
            let rest = trimmed.strip_prefix("discord://").unwrap_or("");
            let http_url = if rest.starts_with("http://") || rest.starts_with("https://") {
                rest.to_owned()
            } else {
                format!("https://{rest}")
            };
            crate::ssrf::validate_outbound_url(&http_url, allow_private)?;
            Ok(kind)
        }
        SinkKind::Http => {
            crate::ssrf::validate_outbound_url(trimmed, allow_private)?;
            Ok(kind)
        }
    }
}

/// Parses `scheme://[user:pass@]host[:port]/resource` into `(host, port, resource, auth)`.
fn parse_broker_uri_full(raw: &str, default_port: u16) -> Result<(String, u16, String, Option<String>), String> {
    let (_, rest) = raw
        .split_once("://")
        .ok_or_else(|| format!("invalid broker URI {raw:?}"))?;
    let (authority, resource) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx + 1..].trim_matches('/').to_owned()),
        None => (rest, String::new()),
    };
    let (auth, host_port) = match authority.rsplit_once('@') {
        Some((creds, hp)) => {
            let pass = match creds.split_once(':') {
                Some((_, p)) => p.to_owned(),
                None => creds.to_owned(),
            };
            (Some(pass), hp)
        }
        None => (None, authority),
    };
    let (host, port) = if let Some(stripped) = host_port.strip_prefix('[') {
        if let Some((h, tail)) = stripped.split_once(']') {
            let p = tail
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(default_port);
            (h.to_owned(), p)
        } else {
            return Err(format!("malformed IPv6 host in {raw:?}"));
        }
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port in {raw:?}"))?;
        (h.to_owned(), p)
    } else {
        (host_port.to_owned(), default_port)
    };
    if host.is_empty() {
        return Err(format!("missing host in {raw:?}"));
    }
    Ok((host, port, resource, auth))
}

fn parse_broker_uri(raw: &str, default_port: u16) -> Result<(String, u16, String), String> {
    let (h, p, r, _) = parse_broker_uri_full(raw, default_port)?;
    Ok((h, p, r))
}

fn write_resp_array(out: &mut Vec<u8>, parts: &[&[u8]]) {
    out.extend_from_slice(format!("*{}\r\n", parts.len()).as_bytes());
    for p in parts {
        out.extend_from_slice(format!("${}\r\n", p.len()).as_bytes());
        out.extend_from_slice(p);
        out.extend_from_slice(b"\r\n");
    }
}

/// Native zero-dependency RESP2 Redis Streams `XADD` sink (`redis://[pass@]host:port/stream`).
pub fn deliver_redis_stream(
    uri: &str,
    event_id: &str,
    slug: &str,
    event_type: &str,
    payload: &[u8],
    allow_private: bool,
    timeout: Duration,
) -> Result<String, String> {
    let (host, port, stream_raw, auth) = parse_broker_uri_full(uri, 6379)?;
    let stream_key = if stream_raw.is_empty() {
        "hookguard_events".to_owned()
    } else {
        stream_raw
    };
    let addrs = resolve_and_check_addr(&host, port, allow_private)?;
    let addr = addrs[0];
    let mut sock = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("redis connect {addr}: {e}"))?;
    let _ = sock.set_nodelay(true);
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));

    let mut reader = BufReader::new(sock.try_clone().map_err(|e| e.to_string())?);
    if let Some(pass) = auth {
        let mut cmd = Vec::with_capacity(64);
        write_resp_array(&mut cmd, &[b"AUTH", pass.as_bytes()]);
        sock.write_all(&cmd).map_err(|e| format!("redis AUTH write: {e}"))?;
        let mut line = String::new();
        reader.read_line(&mut line).map_err(|e| format!("redis AUTH read: {e}"))?;
        if !line.starts_with('+') {
            return Err(format!("redis AUTH failed: {}", line.trim()));
        }
    }

    let mut cmd = Vec::with_capacity(256 + payload.len());
    write_resp_array(
        &mut cmd,
        &[
            b"XADD",
            stream_key.as_bytes(),
            b"*",
            b"id",
            event_id.as_bytes(),
            b"slug",
            slug.as_bytes(),
            b"event_type",
            event_type.as_bytes(),
            b"payload",
            payload,
        ],
    );
    sock.write_all(&cmd).map_err(|e| format!("redis XADD write: {e}"))?;
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).map_err(|e| format!("redis XADD read: {e}"))?;
    if resp_line.starts_with('-') {
        return Err(format!("redis XADD error: {}", resp_line.trim()));
    }
    if resp_line.starts_with('$') {
        let len: usize = resp_line[1..].trim().parse().unwrap_or(0);
        let mut id_buf = vec![0u8; len + 2];
        let _ = reader.read_exact(&mut id_buf);
        let id_str = String::from_utf8_lossy(&id_buf[..len]).into_owned();
        return Ok(format!("redis XADD {stream_key} -> {id_str}"));
    }
    Ok(format!("redis XADD {stream_key} -> {}", resp_line.trim()))
}

/// Native zero-dependency NATS wire protocol `PUB` sink (`nats://host:port/subject`).
pub fn deliver_nats(
    uri: &str,
    slug: &str,
    payload: &[u8],
    allow_private: bool,
    timeout: Duration,
) -> Result<String, String> {
    let (host, port, subject_raw, auth) = parse_broker_uri_full(uri, 4222)?;
    let subject = if subject_raw.is_empty() {
        format!("hookguard.{slug}")
    } else {
        subject_raw
    };
    let addrs = resolve_and_check_addr(&host, port, allow_private)?;
    let addr = addrs[0];
    let mut sock = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("nats connect {addr}: {e}"))?;
    let _ = sock.set_nodelay(true);
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));

    let mut reader = BufReader::new(sock.try_clone().map_err(|e| e.to_string())?);
    let mut info_line = String::new();
    reader.read_line(&mut info_line).map_err(|e| format!("nats INFO read: {e}"))?;

    let connect_json = match auth {
        Some(tok) => json!({"verbose": false, "pedantic": false, "lang": "rust", "name": "hookguard", "auth_token": tok}).to_string(),
        None => json!({"verbose": false, "pedantic": false, "lang": "rust", "name": "hookguard"}).to_string(),
    };
    let mut wire = Vec::with_capacity(connect_json.len() + subject.len() + payload.len() + 64);
    wire.extend_from_slice(format!("CONNECT {connect_json}\r\n").as_bytes());
    wire.extend_from_slice(format!("PUB {subject} {}\r\n", payload.len()).as_bytes());
    wire.extend_from_slice(payload);
    wire.extend_from_slice(b"\r\nPING\r\n");
    sock.write_all(&wire).map_err(|e| format!("nats PUB write: {e}"))?;

    let mut pong = String::new();
    reader.read_line(&mut pong).map_err(|e| format!("nats PONG read: {e}"))?;
    if pong.starts_with("-ERR") {
        return Err(format!("nats error: {}", pong.trim()));
    }
    Ok(format!("nats PUB {subject} ({} B)", payload.len()))
}

/// Appends one atomic JSON-Lines event record to a local file sink (`file:///path/to/events.ndjson`).
pub fn deliver_file_ndjson(
    uri: &str,
    event_id: &str,
    slug: &str,
    event_type: &str,
    payload: &[u8],
    allow_private: bool,
) -> Result<String, String> {
    if !allow_private {
        return Err("file:// sinks require --allow-localhost / allow_private mode".to_owned());
    }
    let path_str = uri
        .strip_prefix("file://")
        .ok_or_else(|| "invalid file:// URI".to_owned())?;
    if path_str.is_empty() || path_str.contains("..") {
        return Err("invalid file:// sink path".to_owned());
    }
    let path = Path::new(path_str);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let parsed_payload = serde_json::from_slice::<serde_json::Value>(payload)
        .unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(payload).into_owned()));
    let mut line = serde_json::to_vec(&json!({
        "id": event_id,
        "slug": slug,
        "event_type": event_type,
        "delivered_at": Utc::now().to_rfc3339(),
        "payload": parsed_payload,
    }))
    .map_err(|e| e.to_string())?;
    line.push(b'\n');

    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("file sink open {}: {e}", path.display()))?;
    f.write_all(&line)
        .map_err(|e| format!("file sink write {}: {e}", path.display()))?;
    Ok(format!("file appended {} B -> {}", line.len(), path.display()))
}

/// Prepared AWS SigV4 signed SQS `SendMessage` HTTP request (zero AWS SDK bloat).
#[derive(Debug, Clone)]
pub struct SignedSqsRequest {
    pub url: String,
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
}

/// Computes an AWS Signature Version 4 (`AWS4-HMAC-SHA256`) SQS `SendMessage`
/// POST request using hardware-accelerated `ring` SHA-256 & HMAC-SHA256.
pub fn build_signed_sqs_request(
    sqs_uri: &str,
    payload: &[u8],
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    now_unix: i64,
) -> Result<SignedSqsRequest, String> {
    if access_key.trim().is_empty() || secret_key.trim().is_empty() {
        return Err(
            "AWS SQS sink requires AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY".to_owned(),
        );
    }
    let http_url = sqs_uri
        .trim()
        .strip_prefix("sqs+")
        .unwrap_or(sqs_uri.trim())
        .to_owned();
    let rest = http_url
        .strip_prefix("https://")
        .or_else(|| http_url.strip_prefix("http://"))
        .ok_or_else(|| format!("invalid sqs+https:// URI {sqs_uri:?}"))?;
    let (host, canonical_uri) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let region = extract_aws_region(host).unwrap_or_else(|| "us-east-1".to_owned());

    let encoded_msg = percent_encode_form(payload);
    let body = format!("Action=SendMessage&Version=2012-11-05&MessageBody={encoded_msg}").into_bytes();
    let payload_hash = hex::encode(digest::digest(&SHA256, &body).as_ref());

    let dt = DateTime::from_timestamp(now_unix, 0).unwrap_or_else(Utc::now);
    let amz_date = dt.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = dt.format("%Y%m%d").to_string();
    let content_type = "application/x-www-form-urlencoded; charset=utf-8";

    let (canonical_headers, signed_headers) = if let Some(tok) = session_token.filter(|s| !s.is_empty()) {
        (
            format!(
                "content-type:{content_type}\nhost:{host}\nx-amz-date:{amz_date}\nx-amz-security-token:{tok}\n"
            ),
            "content-type;host;x-amz-date;x-amz-security-token",
        )
    } else {
        (
            format!("content-type:{content_type}\nhost:{host}\nx-amz-date:{amz_date}\n"),
            "content-type;host;x-amz-date",
        )
    };

    let canonical_request = format!(
        "POST\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let cred_scope = format!("{date_stamp}/{region}/sqs/aws4_request");
    let canonical_hash = hex::encode(digest::digest(&SHA256, canonical_request.as_bytes()).as_ref());
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{cred_scope}\n{canonical_hash}");

    let k_date = hmac_sha256_raw(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256_raw(&k_date, region.as_bytes());
    let k_service = hmac_sha256_raw(&k_region, b"sqs");
    let k_signing = hmac_sha256_raw(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256_raw(&k_signing, string_to_sign.as_bytes()));

    let auth_header = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{cred_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    let mut headers = vec![
        ("Content-Type".to_owned(), content_type.to_owned()),
        ("Host".to_owned(), host.to_owned()),
        ("X-Amz-Date".to_owned(), amz_date),
        ("Authorization".to_owned(), auth_header),
    ];
    if let Some(tok) = session_token.filter(|s| !s.is_empty()) {
        headers.push(("X-Amz-Security-Token".to_owned(), tok.to_owned()));
    }

    Ok(SignedSqsRequest {
        url: http_url,
        body,
        headers,
    })
}

fn hmac_sha256_raw(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn extract_aws_region(host: &str) -> Option<String> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() >= 3 && parts[0] == "sqs" {
        Some(parts[1].to_owned())
    } else {
        None
    }
}

fn percent_encode_form(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Formats a verified webhook into a Slack Block Kit message body for `slack://` sinks.
pub fn format_slack_sink_body(slug: &str, event_id: &str, event_type: &str, payload: &[u8]) -> Vec<u8> {
    let preview: String = String::from_utf8_lossy(payload).chars().take(600).collect();
    serde_json::to_vec(&json!({
        "text": format!("HookGuard event [{slug}] {event_type} ({event_id})"),
        "blocks": [
            { "type": "header", "text": { "type": "plain_text", "text": format!("HookGuard · {slug}") } },
            { "type": "section", "text": { "type": "mrkdwn", "text": format!("*Event:* `{event_type}` · *ID:* `{event_id}`\n```{}```", preview) } }
        ]
    }))
    .unwrap_or_default()
}

/// Formats a verified webhook into a Discord Embed payload for `discord://` sinks.
pub fn format_discord_sink_body(slug: &str, event_id: &str, event_type: &str, payload: &[u8]) -> Vec<u8> {
    let preview: String = String::from_utf8_lossy(payload).chars().take(600).collect();
    serde_json::to_vec(&json!({
        "embeds": [{
            "title": format!("HookGuard Event · {slug}"),
            "color": 10741301,
            "description": format!("**Event:** `{event_type}`\n**ID:** `{event_id}`\n```json\n{}\n```", preview)
        }]
    }))
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn classifies_all_sink_schemes_and_signs_aws_sqs_sigv4() {
        assert_eq!(SinkKind::classify("https://api.acme.com/hook"), SinkKind::Http);
        assert_eq!(SinkKind::classify("redis://127.0.0.1:6379/events"), SinkKind::RedisStream);
        assert_eq!(SinkKind::classify("nats://127.0.0.1:4222/billing.paid"), SinkKind::Nats);
        assert_eq!(
            SinkKind::classify("sqs+https://sqs.eu-central-1.amazonaws.com/123456789012/webhooks"),
            SinkKind::AwsSqs
        );
        assert_eq!(SinkKind::classify("file:///tmp/events.ndjson"), SinkKind::FileNdjson);
        assert_eq!(SinkKind::classify("slack://hooks.slack.com/services/T0/B0/XX"), SinkKind::Slack);
        assert_eq!(SinkKind::classify("discord://discord.com/api/webhooks/1/2"), SinkKind::Discord);

        let sqs = build_signed_sqs_request(
            "sqs+https://sqs.eu-central-1.amazonaws.com/123456789012/webhooks",
            br#"{"id":"evt_1","ok":true}"#,
            "TEST_SIGV4_ACCESS_ID",
            "demo_sigv4_secret_material_unit_test",
            None,
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(sqs.url, "https://sqs.eu-central-1.amazonaws.com/123456789012/webhooks");
        let auth = sqs.headers.iter().find(|(k, _)| k == "Authorization").unwrap();
        assert!(auth.1.starts_with("AWS4-HMAC-SHA256 Credential=TEST_SIGV4_ACCESS_ID/20231114/eu-central-1/sqs/aws4_request"));
    }

    #[test]
    fn delivers_to_local_redis_stream_nats_and_ndjson_file_sinks() {
        // Mock Redis RESP2 listener
        let r_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let r_port = r_ln.local_addr().unwrap().port();
        let r_th = thread::spawn(move || {
            let (mut s, _) = r_ln.accept().unwrap();
            let mut buf = [0u8; 512];
            let n = s.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.contains("XADD") && req.contains("billing_stream"));
            let _ = s.write_all(b"$15\r\n1700000000000-0\r\n");
        });
        let r_res = deliver_redis_stream(
            &format!("redis://127.0.0.1:{r_port}/billing_stream"),
            "evt_1",
            "stripe",
            "invoice.paid",
            br#"{"amount":100}"#,
            true,
            Duration::from_secs(2),
        )
        .unwrap();
        assert!(r_res.contains("1700000000000-0"));
        r_th.join().unwrap();

        // Mock NATS listener
        let n_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let n_port = n_ln.local_addr().unwrap().port();
        let n_th = thread::spawn(move || {
            let (mut s, _) = n_ln.accept().unwrap();
            let _ = s.write_all(b"INFO {\"server_id\":\"test\"}\r\n");
            let mut buf = [0u8; 512];
            let n = s.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.contains("PUB orders.created"));
            let _ = s.write_all(b"PONG\r\n");
        });
        let n_res = deliver_nats(
            &format!("nats://127.0.0.1:{n_port}/orders.created"),
            "stripe",
            br#"{"order":42}"#,
            true,
            Duration::from_secs(2),
        )
        .unwrap();
        assert!(n_res.contains("orders.created"));
        n_th.join().unwrap();

        // NDJSON file sink
        let tmp = std::env::temp_dir().join(format!("hg-sink-test-{}.ndjson", crate::fast_random_hex(4)));
        let uri = format!("file://{}", tmp.display());
        deliver_file_ndjson(&uri, "evt_file_1", "stripe", "invoice.paid", br#"{"ok":true}"#, true).unwrap();
        let content = std::fs::read_to_string(&tmp).unwrap();
        assert!(content.contains("evt_file_1"));
        let _ = std::fs::remove_file(&tmp);
    }
}
