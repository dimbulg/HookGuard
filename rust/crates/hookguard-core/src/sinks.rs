use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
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
/// engine (12 native zero-SDK transports surpassing Hookdeck Outpost).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkKind {
    Http,
    RedisStream,
    Nats,
    Kafka,
    RabbitMq,
    AwsSqs,
    AwsEventBridge,
    GcpPubSub,
    AzureServiceBus,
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
        } else if lower.starts_with("kafka://") {
            Self::Kafka
        } else if lower.starts_with("amqp://") {
            Self::RabbitMq
        } else if lower.starts_with("sqs+https://") || lower.starts_with("sqs+http://") {
            Self::AwsSqs
        } else if lower.starts_with("eventbridge+https://")
            || lower.starts_with("eventbridge+http://")
        {
            Self::AwsEventBridge
        } else if lower.starts_with("pubsub+https://") || lower.starts_with("pubsub+http://") {
            Self::GcpPubSub
        } else if lower.starts_with("servicebus+https://")
            || lower.starts_with("servicebus+http://")
        {
            Self::AzureServiceBus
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
            Self::Kafka => "kafka",
            Self::RabbitMq => "rabbitmq",
            Self::AwsSqs => "aws_sqs",
            Self::AwsEventBridge => "aws_eventbridge",
            Self::GcpPubSub => "gcp_pubsub",
            Self::AzureServiceBus => "azure_servicebus",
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
        SinkKind::RedisStream | SinkKind::Nats | SinkKind::Kafka | SinkKind::RabbitMq => {
            let default_port = match kind {
                SinkKind::RedisStream => 6379,
                SinkKind::Nats => 4222,
                SinkKind::Kafka => 9092,
                SinkKind::RabbitMq => 5672,
                _ => 80,
            };
            let (host, port, _) = parse_broker_uri(trimmed, default_port)?;
            let _ = resolve_and_check_addr(&host, port, allow_private)?;
            Ok(kind)
        }
        SinkKind::AwsSqs => {
            let http_url = strip_scheme_prefix(trimmed, "sqs+");
            crate::ssrf::validate_outbound_url(&http_url, allow_private)?;
            Ok(kind)
        }
        SinkKind::AwsEventBridge => {
            let http_url = strip_scheme_prefix(trimmed, "eventbridge+");
            crate::ssrf::validate_outbound_url(&http_url, allow_private)?;
            Ok(kind)
        }
        SinkKind::GcpPubSub => {
            let http_url = strip_scheme_prefix(trimmed, "pubsub+");
            crate::ssrf::validate_outbound_url(&http_url, allow_private)?;
            Ok(kind)
        }
        SinkKind::AzureServiceBus => {
            let http_url = strip_scheme_prefix(trimmed, "servicebus+");
            crate::ssrf::validate_outbound_url(&http_url, allow_private)?;
            Ok(kind)
        }
        SinkKind::Slack => {
            let rest = strip_scheme_prefix(trimmed, "slack://");
            let http_url = if rest.starts_with("http://") || rest.starts_with("https://") {
                rest
            } else {
                format!("https://{rest}")
            };
            crate::ssrf::validate_outbound_url(&http_url, allow_private)?;
            Ok(kind)
        }
        SinkKind::Discord => {
            let rest = strip_scheme_prefix(trimmed, "discord://");
            let http_url = if rest.starts_with("http://") || rest.starts_with("https://") {
                rest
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

fn strip_scheme_prefix(raw: &str, prefix: &str) -> String {
    if raw.len() >= prefix.len() && raw[..prefix.len()].eq_ignore_ascii_case(prefix) {
        raw[prefix.len()..].to_owned()
    } else {
        raw.to_owned()
    }
}

/// Parses `scheme://[user:pass@]host[:port]/resource` into `(host, port, resource, user, pass)`.
fn parse_broker_uri_creds(
    raw: &str,
    default_port: u16,
) -> Result<(String, u16, String, Option<String>, Option<String>), String> {
    let (_, rest) = raw
        .split_once("://")
        .ok_or_else(|| format!("invalid broker URI {raw:?}"))?;
    let (authority, resource) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx + 1..].trim_matches('/').to_owned()),
        None => (rest, String::new()),
    };
    let (user, pass, host_port) = match authority.rsplit_once('@') {
        Some((creds, hp)) => match creds.split_once(':') {
            Some((u, p)) => (Some(u.to_owned()), Some(p.to_owned()), hp),
            None => (None, Some(creds.to_owned()), hp),
        },
        None => (None, None, authority),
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
    Ok((host, port, resource, user, pass))
}

fn parse_broker_uri_full(
    raw: &str,
    default_port: u16,
) -> Result<(String, u16, String, Option<String>), String> {
    let (h, p, r, _, pass) = parse_broker_uri_creds(raw, default_port)?;
    Ok((h, p, r, pass))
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

/// Prepared signed HTTP request for cloud sinks (AWS SQS, AWS EventBridge,
/// Google Cloud Pub/Sub, Azure Service Bus) with zero heavy SDK bloat.
#[derive(Debug, Clone)]
pub struct SignedHttpSinkRequest {
    pub url: String,
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
}

/// Backward-compatible alias for SQS callers.
pub type SignedSqsRequest = SignedHttpSinkRequest;

/// IEEE 802.3 CRC32 (used by Kafka MessageSet v0 frames).
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Native zero-dependency Apache Kafka / Redpanda ProduceRequest v1 wire-protocol sink
/// (`kafka://host:9092/topic` or `kafka://host:9092/topic/partition`).
pub fn deliver_kafka(
    uri: &str,
    event_id: &str,
    slug: &str,
    payload: &[u8],
    allow_private: bool,
    timeout: Duration,
) -> Result<String, String> {
    let (host, port, resource, _, _) = parse_broker_uri_creds(uri, 9092)?;
    let (topic, partition) = if resource.is_empty() {
        (format!("hookguard.{slug}"), 0i32)
    } else if let Some((t, p_str)) = resource.rsplit_once('/') {
        if let Ok(p) = p_str.parse::<i32>() {
            (t.to_owned(), p)
        } else {
            (resource, 0i32)
        }
    } else {
        (resource, 0i32)
    };

    let addrs = resolve_and_check_addr(&host, port, allow_private)?;
    let addr = addrs[0];
    let mut sock = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("kafka connect {addr}: {e}"))?;
    let _ = sock.set_nodelay(true);
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));

    // Build Kafka Message v0 (magic=0, attributes=0, key=event_id, value=payload)
    let key = event_id.as_bytes();
    let mut msg_body = Vec::with_capacity(2 + 4 + key.len() + 4 + payload.len());
    msg_body.push(0u8); // magic byte v0
    msg_body.push(0u8); // attributes (uncompressed)
    msg_body.extend_from_slice(&(key.len() as i32).to_be_bytes());
    msg_body.extend_from_slice(key);
    msg_body.extend_from_slice(&(payload.len() as i32).to_be_bytes());
    msg_body.extend_from_slice(payload);
    let crc = crc32_ieee(&msg_body);

    let msg_len = 4 + msg_body.len();
    let mut msg_set = Vec::with_capacity(8 + 4 + msg_len);
    msg_set.extend_from_slice(&0i64.to_be_bytes()); // offset 0
    msg_set.extend_from_slice(&(msg_len as i32).to_be_bytes());
    msg_set.extend_from_slice(&crc.to_be_bytes());
    msg_set.extend_from_slice(&msg_body);

    // Build ProduceRequest v1 (api_key=0, api_version=1, correlation_id=1)
    let client_id = b"hookguard";
    let topic_bytes = topic.as_bytes();
    let timeout_ms = (timeout.as_millis() as i32).clamp(1000, 30_000);
    let mut frame_body = Vec::with_capacity(64 + topic_bytes.len() + msg_set.len());
    frame_body.extend_from_slice(&0i16.to_be_bytes()); // api_key = Produce (0)
    frame_body.extend_from_slice(&1i16.to_be_bytes()); // api_version = 1
    frame_body.extend_from_slice(&1i32.to_be_bytes()); // correlation_id = 1
    frame_body.extend_from_slice(&(client_id.len() as i16).to_be_bytes());
    frame_body.extend_from_slice(client_id);
    frame_body.extend_from_slice(&1i16.to_be_bytes()); // required_acks = 1 (leader ack)
    frame_body.extend_from_slice(&timeout_ms.to_be_bytes());
    frame_body.extend_from_slice(&1i32.to_be_bytes()); // 1 topic
    frame_body.extend_from_slice(&(topic_bytes.len() as i16).to_be_bytes());
    frame_body.extend_from_slice(topic_bytes);
    frame_body.extend_from_slice(&1i32.to_be_bytes()); // 1 partition
    frame_body.extend_from_slice(&partition.to_be_bytes());
    frame_body.extend_from_slice(&(msg_set.len() as i32).to_be_bytes());
    frame_body.extend_from_slice(&msg_set);

    let mut wire = Vec::with_capacity(4 + frame_body.len());
    wire.extend_from_slice(&(frame_body.len() as i32).to_be_bytes());
    wire.extend_from_slice(&frame_body);
    sock.write_all(&wire)
        .map_err(|e| format!("kafka Produce write: {e}"))?;

    // Read 4-byte length prefix + ProduceResponse v1
    let mut len_buf = [0u8; 4];
    sock.read_exact(&mut len_buf)
        .map_err(|e| format!("kafka ProduceResponse len read: {e}"))?;
    let resp_len = i32::from_be_bytes(len_buf) as usize;
    if !(14..=1_048_576).contains(&resp_len) {
        return Err(format!("kafka invalid response length {resp_len}"));
    }
    let mut resp = vec![0u8; resp_len];
    sock.read_exact(&mut resp)
        .map_err(|e| format!("kafka ProduceResponse body read: {e}"))?;

    // Parse correlation_id(4) + topic_count(4) + topic_len(2) + topic + part_count(4) + part(4) + err(2) + offset(8)
    let mut off = 0usize;
    let corr_id = read_be_i32(&resp, &mut off)?;
    if corr_id != 1 {
        return Err(format!("kafka correlation_id mismatch: {corr_id}"));
    }
    let topic_count = read_be_i32(&resp, &mut off)?;
    if topic_count < 1 {
        return Err("kafka empty ProduceResponse topics".to_owned());
    }
    let tlen = read_be_i16(&resp, &mut off)? as usize;
    if off + tlen > resp.len() {
        return Err("kafka truncated topic in ProduceResponse".to_owned());
    }
    off += tlen;
    let part_count = read_be_i32(&resp, &mut off)?;
    if part_count < 1 {
        return Err("kafka empty ProduceResponse partitions".to_owned());
    }
    let resp_part = read_be_i32(&resp, &mut off)?;
    let err_code = read_be_i16(&resp, &mut off)?;
    let base_offset = read_be_i64(&resp, &mut off)?;
    if err_code != 0 {
        return Err(format!(
            "kafka Produce error_code={err_code} topic={topic} partition={resp_part}"
        ));
    }
    Ok(format!(
        "kafka PRODUCE {topic}[{resp_part}] offset={base_offset} ({} B)",
        payload.len()
    ))
}

fn read_be_i16(buf: &[u8], off: &mut usize) -> Result<i16, String> {
    if *off + 2 > buf.len() {
        return Err("kafka truncated i16".to_owned());
    }
    let v = i16::from_be_bytes([buf[*off], buf[*off + 1]]);
    *off += 2;
    Ok(v)
}

fn read_be_i32(buf: &[u8], off: &mut usize) -> Result<i32, String> {
    if *off + 4 > buf.len() {
        return Err("kafka truncated i32".to_owned());
    }
    let v = i32::from_be_bytes([buf[*off], buf[*off + 1], buf[*off + 2], buf[*off + 3]]);
    *off += 4;
    Ok(v)
}

fn read_be_i64(buf: &[u8], off: &mut usize) -> Result<i64, String> {
    if *off + 8 > buf.len() {
        return Err("kafka truncated i64".to_owned());
    }
    let v = i64::from_be_bytes([
        buf[*off],
        buf[*off + 1],
        buf[*off + 2],
        buf[*off + 3],
        buf[*off + 4],
        buf[*off + 5],
        buf[*off + 6],
        buf[*off + 7],
    ]);
    *off += 8;
    Ok(v)
}

fn amqp_write_shortstr(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len().min(255);
    out.push(len as u8);
    out.extend_from_slice(&bytes[..len]);
}

fn amqp_write_longstr(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

fn amqp_send_frame(sock: &mut TcpStream, frame_type: u8, channel: u16, payload: &[u8]) -> Result<(), String> {
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.push(frame_type);
    frame.extend_from_slice(&channel.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame.push(0xCE); // AMQP frame-end octet
    sock.write_all(&frame).map_err(|e| format!("amqp write: {e}"))
}

fn amqp_read_frame(sock: &mut TcpStream) -> Result<(u8, u16, Vec<u8>), String> {
    let mut hdr = [0u8; 7];
    sock.read_exact(&mut hdr)
        .map_err(|e| format!("amqp read header: {e}"))?;
    let ftype = hdr[0];
    let chan = u16::from_be_bytes([hdr[1], hdr[2]]);
    let size = u32::from_be_bytes([hdr[3], hdr[4], hdr[5], hdr[6]]) as usize;
    if size > 4 * 1024 * 1024 {
        return Err(format!("amqp frame too large: {size}"));
    }
    let mut payload = vec![0u8; size];
    sock.read_exact(&mut payload)
        .map_err(|e| format!("amqp read payload: {e}"))?;
    let mut end = [0u8; 1];
    sock.read_exact(&mut end)
        .map_err(|e| format!("amqp read frame-end: {e}"))?;
    if end[0] != 0xCE {
        return Err(format!("amqp invalid frame-end 0x{:02x}", end[0]));
    }
    Ok((ftype, chan, payload))
}

fn amqp_expect_method(sock: &mut TcpStream, expect_class: u16, expect_method: u16) -> Result<Vec<u8>, String> {
    for _ in 0..8 {
        let (ftype, _chan, payload) = amqp_read_frame(sock)?;
        if ftype == 8 {
            // heartbeat frame — ignore
            continue;
        }
        if ftype == 1 && payload.len() >= 4 {
            let class_id = u16::from_be_bytes([payload[0], payload[1]]);
            let method_id = u16::from_be_bytes([payload[2], payload[3]]);
            if class_id == expect_class && method_id == expect_method {
                return Ok(payload);
            }
            if (class_id == 10 && method_id == 50) || (class_id == 20 && method_id == 40) {
                let reply_code = if payload.len() >= 6 {
                    u16::from_be_bytes([payload[4], payload[5]])
                } else {
                    0
                };
                return Err(format!("amqp broker closed connection/channel (reply_code={reply_code})"));
            }
            return Err(format!(
                "amqp unexpected method {class_id}.{method_id} (expected {expect_class}.{expect_method})"
            ));
        }
    }
    Err(format!("amqp timeout waiting for method {expect_class}.{expect_method}"))
}

/// Parses `amqp://[user:pass@]host[:5672]/[vhost/]exchange[/routing_key]`
/// or `amqp://host:5672/queue_name` (publishes to default exchange `""`).
fn parse_amqp_target(resource: &str, slug: &str) -> (String, String, String) {
    let parts: Vec<&str> = resource.split('/').filter(|s| !s.is_empty()).collect();
    match parts.len() {
        0 => ("/".to_owned(), String::new(), format!("hookguard.{slug}")),
        1 => ("/".to_owned(), String::new(), parts[0].to_owned()),
        2 => ("/".to_owned(), parts[0].to_owned(), parts[1].to_owned()),
        _ => (parts[0].to_owned(), parts[1].to_owned(), parts[2..].join("/")),
    }
}

/// Native zero-dependency AMQP 0-9-1 (RabbitMQ / LavinMQ) wire-protocol sink.
pub fn deliver_rabbitmq(
    uri: &str,
    event_id: &str,
    slug: &str,
    payload: &[u8],
    allow_private: bool,
    timeout: Duration,
) -> Result<String, String> {
    let (host, port, resource, user_opt, pass_opt) = parse_broker_uri_creds(uri, 5672)?;
    let user = user_opt.unwrap_or_else(|| "guest".to_owned());
    let pass = pass_opt.unwrap_or_else(|| "guest".to_owned());
    let (vhost, exchange, routing_key) = parse_amqp_target(&resource, slug);

    let addrs = resolve_and_check_addr(&host, port, allow_private)?;
    let addr = addrs[0];
    let mut sock = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("amqp connect {addr}: {e}"))?;
    let _ = sock.set_nodelay(true);
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));

    // 1. AMQP 0-9-1 Protocol Header
    sock.write_all(b"AMQP\x00\x00\x09\x01")
        .map_err(|e| format!("amqp header write: {e}"))?;
    let _ = amqp_expect_method(&mut sock, 10, 10)?; // Connection.Start

    // 2. Connection.Start-Ok (PLAIN SASL)
    let mut start_ok = Vec::with_capacity(64 + user.len() + pass.len());
    start_ok.extend_from_slice(&10u16.to_be_bytes());
    start_ok.extend_from_slice(&11u16.to_be_bytes());
    start_ok.extend_from_slice(&0u32.to_be_bytes()); // empty client-properties table
    amqp_write_shortstr(&mut start_ok, "PLAIN");
    let mut sasl = Vec::with_capacity(2 + user.len() + pass.len());
    sasl.push(0);
    sasl.extend_from_slice(user.as_bytes());
    sasl.push(0);
    sasl.extend_from_slice(pass.as_bytes());
    amqp_write_longstr(&mut start_ok, &sasl);
    amqp_write_shortstr(&mut start_ok, "en_US");
    amqp_send_frame(&mut sock, 1, 0, &start_ok)?;

    // 3. Connection.Tune -> Connection.Tune-Ok
    let tune = amqp_expect_method(&mut sock, 10, 30)?;
    let frame_max = if tune.len() >= 10 {
        u32::from_be_bytes([tune[6], tune[7], tune[8], tune[9]]).clamp(4096, 131_072)
    } else {
        131_072
    };
    let mut tune_ok = Vec::with_capacity(12);
    tune_ok.extend_from_slice(&10u16.to_be_bytes());
    tune_ok.extend_from_slice(&31u16.to_be_bytes());
    tune_ok.extend_from_slice(&0u16.to_be_bytes()); // channel-max
    tune_ok.extend_from_slice(&frame_max.to_be_bytes());
    tune_ok.extend_from_slice(&0u16.to_be_bytes()); // heartbeat = 0 (short-lived publish)
    amqp_send_frame(&mut sock, 1, 0, &tune_ok)?;

    // 4. Connection.Open -> Connection.Open-Ok
    let mut open = Vec::with_capacity(8 + vhost.len());
    open.extend_from_slice(&10u16.to_be_bytes());
    open.extend_from_slice(&40u16.to_be_bytes());
    amqp_write_shortstr(&mut open, &vhost);
    open.push(0); // reserved-1 shortstr
    open.push(0); // reserved-2 bit
    amqp_send_frame(&mut sock, 1, 0, &open)?;
    let _ = amqp_expect_method(&mut sock, 10, 41)?;

    // 5. Channel.Open (ch=1) -> Channel.Open-Ok
    let mut ch_open = Vec::with_capacity(5);
    ch_open.extend_from_slice(&20u16.to_be_bytes());
    ch_open.extend_from_slice(&10u16.to_be_bytes());
    ch_open.push(0); // reserved-1 shortstr
    amqp_send_frame(&mut sock, 1, 1, &ch_open)?;
    let _ = amqp_expect_method(&mut sock, 20, 11)?;

    // 6. Basic.Publish (ch=1, class=60, method=40)
    let mut pub_m = Vec::with_capacity(16 + exchange.len() + routing_key.len());
    pub_m.extend_from_slice(&60u16.to_be_bytes());
    pub_m.extend_from_slice(&40u16.to_be_bytes());
    pub_m.extend_from_slice(&0u16.to_be_bytes()); // reserved-1
    amqp_write_shortstr(&mut pub_m, &exchange);
    amqp_write_shortstr(&mut pub_m, &routing_key);
    pub_m.push(0); // mandatory=false, immediate=false
    amqp_send_frame(&mut sock, 1, 1, &pub_m)?;

    // 7. Content Header frame (type=2, class=60, props: content-type + delivery-mode=2 + message-id)
    let prop_flags: u16 = (1 << 15) | (1 << 11) | (1 << 8);
    let mut hdr_body = Vec::with_capacity(32 + event_id.len());
    hdr_body.extend_from_slice(&60u16.to_be_bytes()); // class-id
    hdr_body.extend_from_slice(&0u16.to_be_bytes()); // weight
    hdr_body.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    hdr_body.extend_from_slice(&prop_flags.to_be_bytes());
    amqp_write_shortstr(&mut hdr_body, "application/json");
    hdr_body.push(2); // delivery-mode = 2 (persistent)
    amqp_write_shortstr(&mut hdr_body, event_id);
    amqp_send_frame(&mut sock, 2, 1, &hdr_body)?;

    // 8. Content Body frame(s) (type=3)
    let max_chunk = (frame_max as usize).saturating_sub(8).max(4096);
    if payload.is_empty() {
        amqp_send_frame(&mut sock, 3, 1, &[])?;
    } else {
        for chunk in payload.chunks(max_chunk) {
            amqp_send_frame(&mut sock, 3, 1, chunk)?;
        }
    }

    // 9. Graceful Channel.Close + Connection.Close (best-effort)
    let mut ch_close = Vec::with_capacity(12);
    ch_close.extend_from_slice(&20u16.to_be_bytes());
    ch_close.extend_from_slice(&40u16.to_be_bytes());
    ch_close.extend_from_slice(&200u16.to_be_bytes());
    amqp_write_shortstr(&mut ch_close, "OK");
    ch_close.extend_from_slice(&0u16.to_be_bytes());
    ch_close.extend_from_slice(&0u16.to_be_bytes());
    let _ = amqp_send_frame(&mut sock, 1, 1, &ch_close);
    let _ = amqp_expect_method(&mut sock, 20, 41);

    let mut conn_close = Vec::with_capacity(12);
    conn_close.extend_from_slice(&10u16.to_be_bytes());
    conn_close.extend_from_slice(&50u16.to_be_bytes());
    conn_close.extend_from_slice(&200u16.to_be_bytes());
    amqp_write_shortstr(&mut conn_close, "OK");
    conn_close.extend_from_slice(&0u16.to_be_bytes());
    conn_close.extend_from_slice(&0u16.to_be_bytes());
    let _ = amqp_send_frame(&mut sock, 1, 0, &conn_close);

    Ok(format!(
        "amqp PUBLISH ex={:?} rk={:?} ({} B)",
        exchange,
        routing_key,
        payload.len()
    ))
}

/// Shared hardware-`ring` AWS Signature Version 4 (`AWS4-HMAC-SHA256`) request signer
/// powering both AWS SQS and AWS EventBridge sinks with zero AWS SDK bloat.
#[allow(clippy::too_many_arguments)]
fn sign_aws_sigv4_post(
    service: &str,
    http_url: String,
    content_type: &str,
    extra_signed_headers: &[(&str, &str)],
    body: Vec<u8>,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    now_unix: i64,
) -> Result<SignedHttpSinkRequest, String> {
    if access_key.trim().is_empty() || secret_key.trim().is_empty() {
        return Err(format!(
            "AWS {service} sink requires AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY"
        ));
    }
    let rest = http_url
        .strip_prefix("https://")
        .or_else(|| http_url.strip_prefix("http://"))
        .ok_or_else(|| format!("invalid AWS HTTP URL {http_url:?}"))?;
    let (host, canonical_uri) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let region = extract_aws_region(host).unwrap_or_else(|| "us-east-1".to_owned());
    let payload_hash = hex::encode(digest::digest(&SHA256, &body).as_ref());

    let dt = DateTime::from_timestamp(now_unix, 0).unwrap_or_else(Utc::now);
    let amz_date = dt.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = dt.format("%Y%m%d").to_string();

    let mut hdr_map: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    hdr_map.insert("content-type".to_owned(), content_type.to_owned());
    hdr_map.insert("host".to_owned(), host.to_owned());
    hdr_map.insert("x-amz-date".to_owned(), amz_date.clone());
    if let Some(tok) = session_token.filter(|s| !s.is_empty()) {
        hdr_map.insert("x-amz-security-token".to_owned(), tok.to_owned());
    }
    for (k, v) in extra_signed_headers {
        hdr_map.insert(k.to_ascii_lowercase(), (*v).to_owned());
    }

    let mut canonical_headers = String::new();
    let mut signed_names = Vec::with_capacity(hdr_map.len());
    for (k, v) in &hdr_map {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v.trim());
        canonical_headers.push('\n');
        signed_names.push(k.as_str());
    }
    let signed_headers = signed_names.join(";");

    let canonical_request = format!(
        "POST\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let cred_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let canonical_hash = hex::encode(digest::digest(&SHA256, canonical_request.as_bytes()).as_ref());
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{cred_scope}\n{canonical_hash}");

    let k_date = hmac_sha256_raw(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256_raw(&k_date, region.as_bytes());
    let k_service = hmac_sha256_raw(&k_region, service.as_bytes());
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
    for (k, v) in extra_signed_headers {
        headers.push(((*k).to_owned(), (*v).to_owned()));
    }

    Ok(SignedHttpSinkRequest {
        url: http_url,
        body,
        headers,
    })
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
) -> Result<SignedHttpSinkRequest, String> {
    let http_url = strip_scheme_prefix(sqs_uri.trim(), "sqs+");
    let encoded_msg = percent_encode_form(payload);
    let body = format!("Action=SendMessage&Version=2012-11-05&MessageBody={encoded_msg}").into_bytes();
    sign_aws_sigv4_post(
        "sqs",
        http_url,
        "application/x-www-form-urlencoded; charset=utf-8",
        &[],
        body,
        access_key,
        secret_key,
        session_token,
        now_unix,
    )
}

/// Computes an AWS Signature Version 4 (`AWS4-HMAC-SHA256`) EventBridge `PutEvents`
/// POST request (`eventbridge+https://events.<region>.amazonaws.com[/<bus_name>]`).
#[allow(clippy::too_many_arguments)]
pub fn build_signed_eventbridge_request(
    eb_uri: &str,
    slug: &str,
    event_type: &str,
    payload: &[u8],
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    now_unix: i64,
) -> Result<SignedHttpSinkRequest, String> {
    let stripped = strip_scheme_prefix(eb_uri.trim(), "eventbridge+");
    let (scheme, rest) = stripped
        .split_once("://")
        .ok_or_else(|| format!("invalid eventbridge URI {eb_uri:?}"))?;
    let (authority, bus_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx + 1..].trim_matches('/')),
        None => (rest, ""),
    };
    let event_bus = if bus_path.is_empty() {
        "default"
    } else {
        bus_path
    };
    let endpoint_url = format!("{scheme}://{authority}/");
    let detail = if serde_json::from_slice::<serde_json::Value>(payload).is_ok() {
        String::from_utf8_lossy(payload).into_owned()
    } else {
        json!({ "raw": String::from_utf8_lossy(payload) }).to_string()
    };
    let body = serde_json::to_vec(&json!({
        "Entries": [{
            "Source": format!("hookguard.{slug}"),
            "DetailType": event_type,
            "Detail": detail,
            "EventBusName": event_bus,
        }]
    }))
    .map_err(|e| e.to_string())?;
    sign_aws_sigv4_post(
        "events",
        endpoint_url,
        "application/x-amz-json-1.1",
        &[("X-Amz-Target", "AWSEvents.PutEvents")],
        body,
        access_key,
        secret_key,
        session_token,
        now_unix,
    )
}

/// Builds a Google Cloud Pub/Sub REST `:publish` request
/// (`pubsub+https://pubsub.googleapis.com/v1/projects/<p>/topics/<t>:publish`).
pub fn build_gcp_pubsub_request(
    pubsub_uri: &str,
    event_id: &str,
    slug: &str,
    event_type: &str,
    traceparent: &str,
    payload: &[u8],
    bearer_token: Option<&str>,
) -> Result<SignedHttpSinkRequest, String> {
    let http_url = strip_scheme_prefix(pubsub_uri.trim(), "pubsub+");
    if !(http_url.starts_with("https://") || http_url.starts_with("http://")) {
        return Err(format!("invalid pubsub URI {pubsub_uri:?}"));
    }
    let body = serde_json::to_vec(&json!({
        "messages": [{
            "data": BASE64.encode(payload),
            "attributes": {
                "event_id": event_id,
                "slug": slug,
                "event_type": event_type,
                "traceparent": traceparent,
            }
        }]
    }))
    .map_err(|e| e.to_string())?;
    let mut headers = vec![("Content-Type".to_owned(), "application/json".to_owned())];
    if let Some(tok) = bearer_token.filter(|s| !s.trim().is_empty()) {
        headers.push(("Authorization".to_owned(), format!("Bearer {}", tok.trim())));
    }
    Ok(SignedHttpSinkRequest {
        url: http_url,
        body,
        headers,
    })
}

/// Builds an Azure Service Bus REST message publish request with native HMAC-SHA256
/// `SharedAccessSignature` (SAS) token generation (or optional Bearer token).
#[allow(clippy::too_many_arguments)]
pub fn build_azure_servicebus_request(
    sb_uri: &str,
    event_id: &str,
    event_type: &str,
    payload: &[u8],
    key_name: Option<&str>,
    key_value: Option<&str>,
    bearer_token: Option<&str>,
    now_unix: i64,
) -> Result<SignedHttpSinkRequest, String> {
    let raw_url = strip_scheme_prefix(sb_uri.trim(), "servicebus+");
    if !(raw_url.starts_with("https://") || raw_url.starts_with("http://")) {
        return Err(format!("invalid servicebus URI {sb_uri:?}"));
    }
    let post_url = if raw_url.ends_with("/messages") {
        raw_url.clone()
    } else {
        format!("{}/messages", raw_url.trim_end_matches('/'))
    };
    let resource_uri = post_url
        .strip_suffix("/messages")
        .unwrap_or(&post_url)
        .to_owned();

    let mut headers = vec![
        ("Content-Type".to_owned(), "application/json".to_owned()),
        (
            "BrokerProperties".to_owned(),
            json!({
                "MessageId": event_id,
                "Label": event_type,
            })
            .to_string(),
        ),
    ];

    if let (Some(kn), Some(kv)) = (
        key_name.filter(|s| !s.trim().is_empty()),
        key_value.filter(|s| !s.trim().is_empty()),
    ) {
        let expiry = now_unix + 300;
        let encoded_uri = percent_encode_form(resource_uri.as_bytes());
        let to_sign = format!("{encoded_uri}\n{expiry}");
        let sig = BASE64.encode(hmac_sha256_raw(kv.trim().as_bytes(), to_sign.as_bytes()));
        let encoded_sig = percent_encode_form(sig.as_bytes());
        headers.push((
            "Authorization".to_owned(),
            format!(
                "SharedAccessSignature sr={encoded_uri}&sig={encoded_sig}&se={expiry}&skn={}",
                kn.trim()
            ),
        ));
    } else if let Some(tok) = bearer_token.filter(|s| !s.trim().is_empty()) {
        headers.push(("Authorization".to_owned(), format!("Bearer {}", tok.trim())));
    }

    Ok(SignedHttpSinkRequest {
        url: post_url,
        body: payload.to_vec(),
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
    let host_no_port = host.split(':').next().unwrap_or(host);
    let parts: Vec<&str> = host_no_port.split('.').collect();
    if parts.len() >= 3 && matches!(parts[0], "sqs" | "events") {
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
        assert_eq!(SinkKind::classify("kafka://127.0.0.1:9092/webhooks.stripe"), SinkKind::Kafka);
        assert_eq!(SinkKind::classify("amqp://guest:guest@127.0.0.1:5672/events/invoice.paid"), SinkKind::RabbitMq);
        assert_eq!(
            SinkKind::classify("sqs+https://sqs.eu-central-1.amazonaws.com/123456789012/webhooks"),
            SinkKind::AwsSqs
        );
        assert_eq!(
            SinkKind::classify("eventbridge+https://events.us-west-2.amazonaws.com/billing-bus"),
            SinkKind::AwsEventBridge
        );
        assert_eq!(
            SinkKind::classify("pubsub+https://pubsub.googleapis.com/v1/projects/acme/topics/hooks:publish"),
            SinkKind::GcpPubSub
        );
        assert_eq!(
            SinkKind::classify("servicebus+https://acme.servicebus.windows.net/webhooks"),
            SinkKind::AzureServiceBus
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

        let eb = build_signed_eventbridge_request(
            "eventbridge+https://events.us-west-2.amazonaws.com/billing-bus",
            "stripe",
            "invoice.paid",
            br#"{"id":"evt_eb"}"#,
            "TEST_SIGV4_ACCESS_ID",
            "demo_sigv4_secret_material_unit_test",
            None,
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(eb.url, "https://events.us-west-2.amazonaws.com/");
        let eb_auth = eb.headers.iter().find(|(k, _)| k == "Authorization").unwrap();
        assert!(eb_auth.1.starts_with("AWS4-HMAC-SHA256 Credential=TEST_SIGV4_ACCESS_ID/20231114/us-west-2/events/aws4_request"));
        assert!(String::from_utf8_lossy(&eb.body).contains("billing-bus"));

        let ps = build_gcp_pubsub_request(
            "pubsub+https://pubsub.googleapis.com/v1/projects/acme/topics/hooks:publish",
            "evt_ps_1",
            "stripe",
            "invoice.paid",
            "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01",
            br#"{"amount":500}"#,
            Some("test-gcp-bearer"),
        )
        .unwrap();
        assert!(ps.url.ends_with(":publish"));
        assert!(String::from_utf8_lossy(&ps.body).contains(&BASE64.encode(br#"{"amount":500}"#)));
        assert!(ps.headers.iter().any(|(k, v)| k == "Authorization" && v == "Bearer test-gcp-bearer"));

        let sb = build_azure_servicebus_request(
            "servicebus+https://acme.servicebus.windows.net/webhooks",
            "evt_sb_1",
            "invoice.paid",
            br#"{"amount":500}"#,
            Some("RootManageSharedAccessKey"),
            Some("unit_test_sas_secret_material"),
            None,
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(sb.url, "https://acme.servicebus.windows.net/webhooks/messages");
        assert!(sb.headers.iter().any(|(k, v)| k == "Authorization" && v.starts_with("SharedAccessSignature sr=") && v.contains("skn=RootManageSharedAccessKey")));
    }

    #[test]
    fn delivers_to_mock_kafka_and_rabbitmq_wire_protocols() {
        // 1. Mock Kafka Produce v1 broker
        let k_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let k_port = k_ln.local_addr().unwrap().port();
        let k_th = thread::spawn(move || {
            let (mut s, _) = k_ln.accept().unwrap();
            let mut len_b = [0u8; 4];
            s.read_exact(&mut len_b).unwrap();
            let req_len = i32::from_be_bytes(len_b) as usize;
            let mut req = vec![0u8; req_len];
            s.read_exact(&mut req).unwrap();
            assert_eq!(i16::from_be_bytes([req[0], req[1]]), 0); // Produce API key
            assert_eq!(i16::from_be_bytes([req[2], req[3]]), 1); // v1
            let corr = i32::from_be_bytes([req[4], req[5], req[6], req[7]]);
            assert_eq!(corr, 1);
            assert!(String::from_utf8_lossy(&req).contains("billing.events"));
            assert!(String::from_utf8_lossy(&req).contains("invoice_99"));

            let topic = b"billing.events";
            let mut resp = Vec::new();
            resp.extend_from_slice(&corr.to_be_bytes());
            resp.extend_from_slice(&1i32.to_be_bytes()); // 1 topic
            resp.extend_from_slice(&(topic.len() as i16).to_be_bytes());
            resp.extend_from_slice(topic);
            resp.extend_from_slice(&1i32.to_be_bytes()); // 1 partition
            resp.extend_from_slice(&0i32.to_be_bytes()); // partition 0
            resp.extend_from_slice(&0i16.to_be_bytes()); // error_code 0
            resp.extend_from_slice(&42i64.to_be_bytes()); // base_offset 42
            resp.extend_from_slice(&0i32.to_be_bytes()); // throttle_time_ms
            let mut out = Vec::new();
            out.extend_from_slice(&(resp.len() as i32).to_be_bytes());
            out.extend_from_slice(&resp);
            s.write_all(&out).unwrap();
        });
        let k_res = deliver_kafka(
            &format!("kafka://127.0.0.1:{k_port}/billing.events"),
            "evt_k_1",
            "stripe",
            br#"{"id":"invoice_99"}"#,
            true,
            Duration::from_secs(2),
        )
        .unwrap();
        assert!(k_res.contains("offset=42"), "unexpected kafka res: {k_res}");
        k_th.join().unwrap();

        // 2. Mock RabbitMQ AMQP 0-9-1 broker
        let a_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let a_port = a_ln.local_addr().unwrap().port();
        let a_th = thread::spawn(move || {
            let (mut s, _) = a_ln.accept().unwrap();
            let mut proto = [0u8; 8];
            s.read_exact(&mut proto).unwrap();
            assert_eq!(&proto, b"AMQP\x00\x00\x09\x01");
            // Send Connection.Start (10.10)
            amqp_send_frame(&mut s, 1, 0, &[0, 10, 0, 10, 0, 9]).unwrap();
            // Read Connection.Start-Ok (10.11)
            let (_, _, start_ok) = amqp_read_frame(&mut s).unwrap();
            assert_eq!(&start_ok[..4], &[0, 10, 0, 11]);
            // Send Connection.Tune (10.30)
            let mut tune = vec![0, 10, 0, 30, 0, 0];
            tune.extend_from_slice(&131_072u32.to_be_bytes());
            tune.extend_from_slice(&0u16.to_be_bytes());
            amqp_send_frame(&mut s, 1, 0, &tune).unwrap();
            // Read Tune-Ok (10.31) & Connection.Open (10.40)
            let (_, _, tune_ok) = amqp_read_frame(&mut s).unwrap();
            assert_eq!(&tune_ok[..4], &[0, 10, 0, 31]);
            let (_, _, open) = amqp_read_frame(&mut s).unwrap();
            assert_eq!(&open[..4], &[0, 10, 0, 40]);
            // Send Connection.Open-Ok (10.41)
            amqp_send_frame(&mut s, 1, 0, &[0, 10, 0, 41, 0]).unwrap();
            // Read Channel.Open (20.10) & send Open-Ok (20.11)
            let (_, ch, ch_open) = amqp_read_frame(&mut s).unwrap();
            assert_eq!(ch, 1);
            assert_eq!(&ch_open[..4], &[0, 20, 0, 10]);
            amqp_send_frame(&mut s, 1, 1, &[0, 20, 0, 11, 0, 0, 0, 0]).unwrap();
            // Read Basic.Publish (60.40), Content Header (type 2), Content Body (type 3)
            let (ft1, _, pub_f) = amqp_read_frame(&mut s).unwrap();
            assert_eq!(ft1, 1);
            assert_eq!(&pub_f[..4], &[0, 60, 0, 40]);
            assert!(String::from_utf8_lossy(&pub_f).contains("billing_ex"));
            assert!(String::from_utf8_lossy(&pub_f).contains("invoice.paid"));
            let (ft2, _, _) = amqp_read_frame(&mut s).unwrap();
            assert_eq!(ft2, 2);
            let (ft3, _, body_f) = amqp_read_frame(&mut s).unwrap();
            assert_eq!(ft3, 3);
            assert_eq!(body_f, br#"{"amqp_ok":true}"#);
            // Read Channel.Close (20.40) -> reply Close-Ok (20.41)
            let _ = amqp_read_frame(&mut s);
            let _ = amqp_send_frame(&mut s, 1, 1, &[0, 20, 0, 41]);
        });
        let a_res = deliver_rabbitmq(
            &format!("amqp://guest:guest@127.0.0.1:{a_port}/billing_ex/invoice.paid"),
            "evt_amqp_1",
            "stripe",
            br#"{"amqp_ok":true}"#,
            true,
            Duration::from_secs(2),
        )
        .unwrap();
        assert!(a_res.contains("billing_ex") && a_res.contains("invoice.paid"));
        a_th.join().unwrap();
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
