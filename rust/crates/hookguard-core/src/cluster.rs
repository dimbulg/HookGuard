use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::Mutex;
use std::time::Duration;

use crate::ssrf::resolve_and_check_addr;

/// Operating role of a HookGuard Zero-GC Rust node inside an Active-Active HA cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClusterRole {
    /// Accepts ingress + outbound publish, serves portal/UI, and runs delivery workers.
    All,
    /// Edge-only ingress node: verifies crypto, persists WAL, pushes to shared Redis Stream.
    Ingress,
    /// Delivery-only worker node: consumes from Redis Consumer Group + XAUTOCLAIM failover.
    Worker,
}

impl ClusterRole {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "all" | "hybrid" => Ok(Self::All),
            "ingress" | "edge" => Ok(Self::Ingress),
            "worker" | "forwarder" => Ok(Self::Worker),
            other => Err(format!(
                "invalid --cluster-mode {other:?} (expected all, ingress, or worker)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Ingress => "ingress",
            Self::Worker => "worker",
        }
    }

    pub fn runs_ingress(self) -> bool {
        matches!(self, Self::All | Self::Ingress)
    }

    pub fn runs_workers(self) -> bool {
        matches!(self, Self::All | Self::Worker)
    }
}

/// Configuration for Active-Active multi-node Redis Streams HA clustering.
#[derive(Debug, Clone)]
pub struct ClusterConfig {
    pub redis_url: String,
    pub node_id: String,
    pub role: ClusterRole,
    pub stream_key: String,
    pub consumer_group: String,
    pub claim_idle_ms: u64,
    pub allow_private: bool,
}

impl ClusterConfig {
    pub fn new(redis_url: String, node_id: String, role: ClusterRole, allow_private: bool) -> Self {
        Self {
            redis_url,
            node_id,
            role,
            stream_key: "hookguard:cluster:events".to_owned(),
            consumer_group: "hookguard-workers".to_owned(),
            claim_idle_ms: 30_000,
            allow_private,
        }
    }
}

/// Serializable delivery envelope transported through the shared Redis Stream
/// so any surviving pod in the HA cluster can execute delivery + retries + DLQ.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterEventEnvelope {
    pub event_id: String,
    pub slug: String,
    pub tenant_id: String,
    pub direction: String,
    pub provider: String,
    pub event_type: String,
    pub traceparent: String,
    pub headers: BTreeMap<String, String>,
    pub payload: String,
    pub targets: Vec<String>,
    pub is_replay: bool,
    pub origin_node: String,
}

/// Live cluster node heartbeat exposed via `/api/cluster/nodes`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeHeartbeat {
    pub node_id: String,
    pub role: String,
    pub version: String,
    pub unix_ts: i64,
    pub webhooks_accepted: i64,
    pub deliveries_success: i64,
    pub deliveries_dlq: i64,
    pub xautoclaim_recovered: i64,
}

/// Minimal zero-dependency RESP2 value AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RespValue {
    Simple(String),
    Error(String),
    Integer(i64),
    Bulk(Vec<u8>),
    Nil,
    Array(Vec<RespValue>),
}

impl RespValue {
    pub fn as_str(&self) -> Option<String> {
        match self {
            Self::Simple(s) => Some(s.clone()),
            Self::Bulk(b) => Some(String::from_utf8_lossy(b).into_owned()),
            Self::Integer(i) => Some(i.to_string()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct RedisEndpoint {
    host: String,
    port: u16,
    user: Option<String>,
    pass: Option<String>,
    db: Option<u32>,
}

fn parse_redis_url(raw: &str) -> Result<RedisEndpoint, String> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("redis://")
        .or_else(|| trimmed.strip_prefix("REDIS://"))
        .ok_or_else(|| format!("cluster redis URL must start with redis:// (got {raw:?})"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx + 1..].trim_matches('/')),
        None => (rest, ""),
    };
    let (user, pass, host_port) = match authority.rsplit_once('@') {
        Some((creds, hp)) => match creds.split_once(':') {
            Some((u, p)) => (
                if u.is_empty() { None } else { Some(u.to_owned()) },
                if p.is_empty() { None } else { Some(p.to_owned()) },
                hp,
            ),
            None => (None, Some(creds.to_owned()), hp),
        },
        None => (None, None, authority),
    };
    let (host, port) = if let Some(stripped) = host_port.strip_prefix('[') {
        let (h, tail) = stripped
            .split_once(']')
            .ok_or_else(|| format!("malformed IPv6 host in {raw:?}"))?;
        let p = tail
            .strip_prefix(':')
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(6379);
        (h.to_owned(), p)
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| format!("invalid redis port in {raw:?}"))?;
        (h.to_owned(), p)
    } else {
        (host_port.to_owned(), 6379)
    };
    if host.is_empty() {
        return Err(format!("missing redis host in {raw:?}"));
    }
    let db = if !path.is_empty() {
        path.parse::<u32>().ok()
    } else {
        None
    };
    Ok(RedisEndpoint {
        host,
        port,
        user,
        pass,
        db,
    })
}

fn write_resp_cmd(sock: &mut TcpStream, args: &[&[u8]]) -> Result<(), String> {
    let mut buf = Vec::with_capacity(64 + args.iter().map(|a| a.len() + 12).sum::<usize>());
    buf.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
    for a in args {
        buf.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        buf.extend_from_slice(a);
        buf.extend_from_slice(b"\r\n");
    }
    sock.write_all(&buf).map_err(|e| format!("redis write: {e}"))
}

fn read_crlf_line(reader: &mut BufReader<TcpStream>) -> Result<String, String> {
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("redis read: {e}"))?;
    if n == 0 {
        return Err("redis connection closed (EOF)".to_owned());
    }
    Ok(line.trim_end_matches(&['\r', '\n'][..]).to_owned())
}

fn read_resp(reader: &mut BufReader<TcpStream>) -> Result<RespValue, String> {
    let line = read_crlf_line(reader)?;
    let prefix = line
        .as_bytes()
        .first()
        .copied()
        .ok_or_else(|| "empty RESP line".to_owned())?;
    let body = &line[1..];
    match prefix {
        b'+' => Ok(RespValue::Simple(body.to_owned())),
        b'-' => Ok(RespValue::Error(body.to_owned())),
        b':' => body
            .parse::<i64>()
            .map(RespValue::Integer)
            .map_err(|_| format!("invalid RESP integer {body:?}")),
        b'$' => {
            let len: i64 = body
                .parse()
                .map_err(|_| format!("invalid RESP bulk len {body:?}"))?;
            if len < 0 {
                return Ok(RespValue::Nil);
            }
            let n = len as usize;
            let mut data = vec![0u8; n];
            reader
                .read_exact(&mut data)
                .map_err(|e| format!("redis bulk read: {e}"))?;
            let mut crlf = [0u8; 2];
            reader
                .read_exact(&mut crlf)
                .map_err(|e| format!("redis bulk crlf read: {e}"))?;
            Ok(RespValue::Bulk(data))
        }
        b'*' => {
            let count: i64 = body
                .parse()
                .map_err(|_| format!("invalid RESP array len {body:?}"))?;
            if count < 0 {
                return Ok(RespValue::Nil);
            }
            let mut items = Vec::with_capacity((count as usize).min(1024));
            for _ in 0..count {
                items.push(read_resp(reader)?);
            }
            Ok(RespValue::Array(items))
        }
        other => Err(format!("unexpected RESP prefix 0x{other:02x}")),
    }
}

struct RedisConn {
    writer: TcpStream,
    reader: BufReader<TcpStream>,
}

impl RedisConn {
    fn connect(ep: &RedisEndpoint, allow_private: bool, timeout: Duration) -> Result<Self, String> {
        let addrs = resolve_and_check_addr(&ep.host, ep.port, allow_private)?;
        let sock = TcpStream::connect_timeout(&addrs[0], timeout)
            .map_err(|e| format!("cluster redis connect {}: {e}", addrs[0]))?;
        let _ = sock.set_nodelay(true);
        let _ = sock.set_read_timeout(Some(timeout));
        let _ = sock.set_write_timeout(Some(timeout));
        let reader_sock = sock
            .try_clone()
            .map_err(|e| format!("cluster redis clone socket: {e}"))?;
        let mut conn = Self {
            writer: sock,
            reader: BufReader::new(reader_sock),
        };
        if let Some(ref pass) = ep.pass {
            let resp = if let Some(ref user) = ep.user {
                conn.cmd(&[b"AUTH", user.as_bytes(), pass.as_bytes()])?
            } else {
                conn.cmd(&[b"AUTH", pass.as_bytes()])?
            };
            if let RespValue::Error(e) = resp {
                return Err(format!("cluster redis AUTH failed: {e}"));
            }
        }
        if let Some(db) = ep.db {
            let db_s = db.to_string();
            let resp = conn.cmd(&[b"SELECT", db_s.as_bytes()])?;
            if let RespValue::Error(e) = resp {
                return Err(format!("cluster redis SELECT {db} failed: {e}"));
            }
        }
        Ok(conn)
    }

    fn cmd(&mut self, args: &[&[u8]]) -> Result<RespValue, String> {
        write_resp_cmd(&mut self.writer, args)?;
        read_resp(&mut self.reader)
    }
}

/// Active-Active HA Cluster Coordinator backed by Redis Streams (`XADD` / `XGROUP`
/// / `XREADGROUP` / `XACK` / `XAUTOCLAIM`), global `SET NX EX` deduplication,
/// distributed portal/route revision sync, and live node heartbeats.
pub struct ClusterCoordinator {
    cfg: ClusterConfig,
    ep: RedisEndpoint,
    /// Persistent command connection for fast non-blocking control/publish ops.
    conn: Mutex<Option<RedisConn>>,
    /// Dedicated connection for blocking `XREADGROUP` worker consumption.
    consumer_conn: Mutex<Option<RedisConn>>,
}

impl ClusterCoordinator {
    pub fn connect(cfg: ClusterConfig) -> Result<Self, String> {
        let ep = parse_redis_url(&cfg.redis_url)?;
        let mut initial = RedisConn::connect(&ep, cfg.allow_private, Duration::from_secs(5))?;
        match initial.cmd(&[b"PING"])? {
            RespValue::Simple(_) | RespValue::Bulk(_) => {}
            RespValue::Error(e) => return Err(format!("cluster redis PING failed: {e}")),
            other => return Err(format!("unexpected PING reply: {other:?}")),
        }
        let coord = Self {
            cfg,
            ep,
            conn: Mutex::new(Some(initial)),
            consumer_conn: Mutex::new(None),
        };
        coord.ensure_consumer_group()?;
        Ok(coord)
    }

    pub fn config(&self) -> &ClusterConfig {
        &self.cfg
    }

    fn exec(&self, args: &[&[u8]]) -> Result<RespValue, String> {
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        for attempt in 0..2 {
            if guard.is_none() {
                *guard = Some(RedisConn::connect(
                    &self.ep,
                    self.cfg.allow_private,
                    Duration::from_secs(5),
                )?);
            }
            if let Some(ref mut c) = *guard {
                match c.cmd(args) {
                    Ok(v) => return Ok(v),
                    Err(e) => {
                        *guard = None;
                        if attempt == 1 {
                            return Err(e);
                        }
                    }
                }
            }
        }
        Err("cluster redis command failed".to_owned())
    }

    fn exec_consumer(&self, args: &[&[u8]], read_timeout: Duration) -> Result<RespValue, String> {
        let mut guard = self.consumer_conn.lock().unwrap_or_else(|e| e.into_inner());
        for attempt in 0..2 {
            if guard.is_none() {
                *guard = Some(RedisConn::connect(
                    &self.ep,
                    self.cfg.allow_private,
                    read_timeout,
                )?);
            }
            if let Some(ref mut c) = *guard {
                let _ = c.writer.set_read_timeout(Some(read_timeout));
                match c.cmd(args) {
                    Ok(v) => return Ok(v),
                    Err(e) => {
                        *guard = None;
                        if attempt == 1 {
                            return Err(e);
                        }
                    }
                }
            }
        }
        Err("cluster redis consumer command failed".to_owned())
    }

    /// Creates the Redis Streams consumer group if it does not already exist.
    pub fn ensure_consumer_group(&self) -> Result<(), String> {
        let resp = self.exec(&[
            b"XGROUP",
            b"CREATE",
            self.cfg.stream_key.as_bytes(),
            self.cfg.consumer_group.as_bytes(),
            b"0",
            b"MKSTREAM",
        ])?;
        match resp {
            RespValue::Simple(_) => Ok(()),
            RespValue::Error(e) if e.contains("BUSYGROUP") => Ok(()),
            RespValue::Error(e) => Err(format!("XGROUP CREATE failed: {e}")),
            _ => Ok(()),
        }
    }

    /// Cluster-wide atomic idempotency deduplication (`SET ... NX EX`).
    /// Returns `Ok(None)` if this key is new, or `Ok(Some(existing_event_id))` if duplicate.
    pub fn check_or_record_dedupe(
        &self,
        dedupe_key: &str,
        event_id: &str,
        window_sec: i64,
    ) -> Result<Option<String>, String> {
        if window_sec <= 0 || dedupe_key.is_empty() {
            return Ok(None);
        }
        let redis_key = format!("hookguard:cluster:dedupe:{dedupe_key}");
        let ttl_s = window_sec.to_string();
        let resp = self.exec(&[
            b"SET",
            redis_key.as_bytes(),
            event_id.as_bytes(),
            b"NX",
            b"EX",
            ttl_s.as_bytes(),
        ])?;
        match resp {
            RespValue::Simple(_) => Ok(None),
            RespValue::Nil => {
                let existing = self.exec(&[b"GET", redis_key.as_bytes()])?;
                Ok(Some(
                    existing.as_str().unwrap_or_else(|| event_id.to_owned()),
                ))
            }
            RespValue::Error(e) => Err(format!("cluster dedupe SET failed: {e}")),
            _ => Ok(None),
        }
    }

    /// Publishes an accepted webhook envelope into the shared HA Redis Stream.
    pub fn enqueue_event(&self, env: &ClusterEventEnvelope) -> Result<String, String> {
        let json_bytes = serde_json::to_vec(env).map_err(|e| e.to_string())?;
        let resp = self.exec(&[
            b"XADD",
            self.cfg.stream_key.as_bytes(),
            b"*",
            b"envelope",
            &json_bytes,
        ])?;
        match resp {
            RespValue::Bulk(b) => Ok(String::from_utf8_lossy(&b).into_owned()),
            RespValue::Simple(s) => Ok(s),
            RespValue::Error(e) => Err(format!("cluster XADD failed: {e}")),
            other => Err(format!("unexpected XADD reply: {other:?}")),
        }
    }

    /// Reads up to `count` new event envelopes from the shared Consumer Group.
    pub fn read_group_batch(
        &self,
        count: usize,
        block_ms: u64,
    ) -> Result<Vec<(String, ClusterEventEnvelope)>, String> {
        let count_s = count.max(1).to_string();
        let block_s = block_ms.to_string();
        let timeout = Duration::from_millis(block_ms.saturating_add(3000));
        let resp = self.exec_consumer(
            &[
                b"XREADGROUP",
                b"GROUP",
                self.cfg.consumer_group.as_bytes(),
                self.cfg.node_id.as_bytes(),
                b"COUNT",
                count_s.as_bytes(),
                b"BLOCK",
                block_s.as_bytes(),
                b"STREAMS",
                self.cfg.stream_key.as_bytes(),
                b">",
            ],
            timeout,
        )?;
        match resp {
            RespValue::Nil => Ok(Vec::new()),
            RespValue::Array(streams) => {
                let mut out = Vec::new();
                for stream_item in streams {
                    if let RespValue::Array(pair) = stream_item {
                        if pair.len() >= 2 {
                            if let RespValue::Array(entries) = &pair[1] {
                                parse_stream_entries(entries, &mut out);
                            }
                        }
                    }
                }
                Ok(out)
            }
            RespValue::Error(e) => Err(format!("cluster XREADGROUP failed: {e}")),
            _ => Ok(Vec::new()),
        }
    }

    /// Claims stale pending deliveries left behind by crashed/SIGKILLed peer nodes
    /// via Redis 6.2+ `XAUTOCLAIM`.
    pub fn autoclaim_stale(
        &self,
        count: usize,
    ) -> Result<Vec<(String, ClusterEventEnvelope)>, String> {
        let idle_s = self.cfg.claim_idle_ms.to_string();
        let count_s = count.max(1).to_string();
        let resp = self.exec(&[
            b"XAUTOCLAIM",
            self.cfg.stream_key.as_bytes(),
            self.cfg.consumer_group.as_bytes(),
            self.cfg.node_id.as_bytes(),
            idle_s.as_bytes(),
            b"0-0",
            b"COUNT",
            count_s.as_bytes(),
        ])?;
        match resp {
            RespValue::Array(parts) if parts.len() >= 2 => {
                let mut out = Vec::new();
                if let RespValue::Array(entries) = &parts[1] {
                    parse_stream_entries(entries, &mut out);
                }
                Ok(out)
            }
            RespValue::Nil => Ok(Vec::new()),
            RespValue::Error(e) => Err(format!("cluster XAUTOCLAIM failed: {e}")),
            _ => Ok(Vec::new()),
        }
    }

    /// Acknowledges processed Redis Stream entries (`XACK`).
    pub fn ack(&self, stream_id: &str) -> Result<(), String> {
        let resp = self.exec(&[
            b"XACK",
            self.cfg.stream_key.as_bytes(),
            self.cfg.consumer_group.as_bytes(),
            stream_id.as_bytes(),
        ])?;
        if let RespValue::Error(e) = resp {
            return Err(format!("cluster XACK failed: {e}"));
        }
        Ok(())
    }

    /// Publishes the serialized route/portal table so all sibling HA nodes
    /// converge immediately on portal mutations, secret rotations, or auto-disables.
    pub fn publish_routes_state(&self, routes_json: &[u8]) -> Result<i64, String> {
        let set_r = self.exec(&[b"SET", b"hookguard:cluster:routes", routes_json])?;
        if let RespValue::Error(e) = set_r {
            return Err(format!("cluster SET routes failed: {e}"));
        }
        let rev_r = self.exec(&[b"INCR", b"hookguard:cluster:routes_rev"])?;
        match rev_r {
            RespValue::Integer(rev) => Ok(rev),
            RespValue::Error(e) => Err(format!("cluster INCR routes_rev failed: {e}")),
            _ => Ok(0),
        }
    }

    /// Checks whether another pod published a newer route/portal table revision.
    pub fn fetch_routes_if_newer(&self, current_rev: i64) -> Result<Option<(i64, Vec<u8>)>, String> {
        let rev_r = self.exec(&[b"GET", b"hookguard:cluster:routes_rev"])?;
        let remote_rev = match rev_r {
            RespValue::Nil => return Ok(None),
            RespValue::Bulk(b) => String::from_utf8_lossy(&b).trim().parse::<i64>().unwrap_or(0),
            RespValue::Simple(s) => s.trim().parse::<i64>().unwrap_or(0),
            RespValue::Integer(i) => i,
            RespValue::Error(e) => return Err(format!("cluster GET routes_rev failed: {e}")),
            _ => return Ok(None),
        };
        if remote_rev <= current_rev {
            return Ok(None);
        }
        let body_r = self.exec(&[b"GET", b"hookguard:cluster:routes"])?;
        match body_r {
            RespValue::Bulk(b) if !b.is_empty() => Ok(Some((remote_rev, b))),
            _ => Ok(None),
        }
    }

    /// Publishes this node's live heartbeat into `hookguard:cluster:nodes`.
    pub fn send_heartbeat(&self, hb: &NodeHeartbeat) -> Result<(), String> {
        let payload = serde_json::to_vec(hb).map_err(|e| e.to_string())?;
        let r = self.exec(&[
            b"HSET",
            b"hookguard:cluster:nodes",
            self.cfg.node_id.as_bytes(),
            &payload,
        ])?;
        if let RespValue::Error(e) = r {
            return Err(format!("cluster heartbeat HSET failed: {e}"));
        }
        let _ = self.exec(&[b"EXPIRE", b"hookguard:cluster:nodes", b"120"]);
        Ok(())
    }

    /// Lists active cluster peers (filtering out heartbeats older than `max_age_sec`).
    pub fn list_nodes(&self, now_unix: i64, max_age_sec: i64) -> Result<Vec<NodeHeartbeat>, String> {
        let r = self.exec(&[b"HGETALL", b"hookguard:cluster:nodes"])?;
        let mut nodes = Vec::new();
        if let RespValue::Array(items) = r {
            let mut idx = 0usize;
            while idx + 1 < items.len() {
                if let RespValue::Bulk(val) = &items[idx + 1] {
                    if let Ok(hb) = serde_json::from_slice::<NodeHeartbeat>(val) {
                        if now_unix.saturating_sub(hb.unix_ts) <= max_age_sec {
                            nodes.push(hb);
                        }
                    }
                }
                idx += 2;
            }
        }
        nodes.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        Ok(nodes)
    }

    /// Removes this node from the active registry during graceful shutdown.
    pub fn unregister_node(&self) {
        let _ = self.exec(&[
            b"HDEL",
            b"hookguard:cluster:nodes",
            self.cfg.node_id.as_bytes(),
        ]);
    }
}

fn parse_stream_entries(entries: &[RespValue], out: &mut Vec<(String, ClusterEventEnvelope)>) {
    for entry in entries {
        if let RespValue::Array(parts) = entry {
            if parts.len() >= 2 {
                let id = match parts[0].as_str() {
                    Some(s) => s,
                    None => continue,
                };
                if let RespValue::Array(fields) = &parts[1] {
                    let mut i = 0usize;
                    while i + 1 < fields.len() {
                        let k = fields[i].as_str().unwrap_or_default();
                        if k == "envelope" {
                            if let RespValue::Bulk(raw) = &fields[i + 1] {
                                if let Ok(env) = serde_json::from_slice::<ClusterEventEnvelope>(raw)
                                {
                                    out.push((id.clone(), env));
                                }
                            }
                        }
                        i += 2;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex as StdMutex};
    use std::thread;

    fn resp_bulk(b: &[u8]) -> Vec<u8> {
        let mut v = format!("${}\r\n", b.len()).into_bytes();
        v.extend_from_slice(b);
        v.extend_from_slice(b"\r\n");
        v
    }

    #[test]
    fn cluster_coordinator_handles_dedupe_streams_autoclaim_routes_and_heartbeats() {
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = ln.local_addr().unwrap().port();

        #[derive(Default)]
        struct MockRedis {
            kv: HashMap<String, Vec<u8>>,
            hashes: HashMap<String, HashMap<String, Vec<u8>>>,
            stream: Vec<(String, Vec<u8>)>,
            acked: Vec<String>,
            rev: i64,
        }
        let state = Arc::new(StdMutex::new(MockRedis::default()));
        let state_srv = state.clone();

        let srv = thread::spawn(move || {
            // Accept the 2 connections opened by node_a (control + consumer_conn)
            for _ in 0..2 {
                let Ok((mut s, _)) = ln.accept() else { break };
                let st = state_srv.clone();
                thread::spawn(move || {
                    let mut r = BufReader::new(s.try_clone().unwrap());
                    while let Ok(RespValue::Array(args)) = read_resp(&mut r) {
                        if args.is_empty() {
                            break;
                        }
                        let cmd = args[0].as_str().unwrap_or_default().to_ascii_uppercase();
                        let reply: Vec<u8> = match cmd.as_str() {
                            "PING" => b"+PONG\r\n".to_vec(),
                            "XGROUP" => b"+OK\r\n".to_vec(),
                            "SET" => {
                                let k = args[1].as_str().unwrap();
                                let val = match &args[2] {
                                    RespValue::Bulk(b) => b.clone(),
                                    _ => Vec::new(),
                                };
                                let nx = args.iter().any(|a| a.as_str().as_deref() == Some("NX"));
                                let mut g = st.lock().unwrap();
                                if nx && g.kv.contains_key(&k) {
                                    b"$-1\r\n".to_vec()
                                } else {
                                    g.kv.insert(k, val);
                                    b"+OK\r\n".to_vec()
                                }
                            }
                            "GET" => {
                                let k = args[1].as_str().unwrap();
                                let g = st.lock().unwrap();
                                match g.kv.get(&k) {
                                    Some(v) => resp_bulk(v),
                                    None => b"$-1\r\n".to_vec(),
                                }
                            }
                            "INCR" => {
                                let mut g = st.lock().unwrap();
                                g.rev += 1;
                                format!(":{}\r\n", g.rev).into_bytes()
                            }
                            "XADD" => {
                                let env = match &args[4] {
                                    RespValue::Bulk(b) => b.clone(),
                                    _ => Vec::new(),
                                };
                                let mut g = st.lock().unwrap();
                                let id = format!("1700000000000-{}", g.stream.len());
                                g.stream.push((id.clone(), env));
                                resp_bulk(id.as_bytes())
                            }
                            "XREADGROUP" => {
                                let g = st.lock().unwrap();
                                if g.stream.is_empty() {
                                    b"*-1\r\n".to_vec()
                                } else {
                                    let (ref id, ref env) = g.stream[0];
                                    let mut out = b"*1\r\n*2\r\n".to_vec();
                                    out.extend_from_slice(&resp_bulk(b"hookguard:cluster:events"));
                                    out.extend_from_slice(b"*1\r\n*2\r\n");
                                    out.extend_from_slice(&resp_bulk(id.as_bytes()));
                                    out.extend_from_slice(b"*2\r\n");
                                    out.extend_from_slice(&resp_bulk(b"envelope"));
                                    out.extend_from_slice(&resp_bulk(env));
                                    out
                                }
                            }
                            "XAUTOCLAIM" => {
                                let g = st.lock().unwrap();
                                let mut out = b"*3\r\n".to_vec();
                                out.extend_from_slice(&resp_bulk(b"0-0"));
                                if let Some((id, env)) = g.stream.last() {
                                    out.extend_from_slice(b"*1\r\n*2\r\n");
                                    out.extend_from_slice(&resp_bulk(id.as_bytes()));
                                    out.extend_from_slice(b"*2\r\n");
                                    out.extend_from_slice(&resp_bulk(b"envelope"));
                                    out.extend_from_slice(&resp_bulk(env));
                                } else {
                                    out.extend_from_slice(b"*0\r\n");
                                }
                                out.extend_from_slice(b"*0\r\n");
                                out
                            }
                            "XACK" => {
                                let id = args[3].as_str().unwrap();
                                st.lock().unwrap().acked.push(id);
                                b":1\r\n".to_vec()
                            }
                            "HSET" => {
                                let hk = args[1].as_str().unwrap();
                                let f = args[2].as_str().unwrap();
                                let val = match &args[3] {
                                    RespValue::Bulk(b) => b.clone(),
                                    _ => Vec::new(),
                                };
                                st.lock().unwrap().hashes.entry(hk).or_default().insert(f, val);
                                b":1\r\n".to_vec()
                            }
                            "EXPIRE" => b":1\r\n".to_vec(),
                            "HGETALL" => {
                                let hk = args[1].as_str().unwrap();
                                let g = st.lock().unwrap();
                                let map = g.hashes.get(&hk).cloned().unwrap_or_default();
                                let mut out = format!("*{}\r\n", map.len() * 2).into_bytes();
                                for (k, v) in map {
                                    out.extend_from_slice(&resp_bulk(k.as_bytes()));
                                    out.extend_from_slice(&resp_bulk(&v));
                                }
                                out
                            }
                            "HDEL" => {
                                let hk = args[1].as_str().unwrap();
                                let f = args[2].as_str().unwrap();
                                if let Some(m) = st.lock().unwrap().hashes.get_mut(&hk) {
                                    m.remove(&f);
                                }
                                b":1\r\n".to_vec()
                            }
                            _ => b"+OK\r\n".to_vec(),
                        };
                        if s.write_all(&reply).is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let url = format!("redis://127.0.0.1:{port}");
        let node_a = ClusterCoordinator::connect(ClusterConfig::new(
            url.clone(),
            "pod-a".to_owned(),
            ClusterRole::All,
            true,
        ))
        .unwrap();

        // 1. Global dedupe
        assert_eq!(node_a.check_or_record_dedupe("stripe:evt_1", "hg_1", 300).unwrap(), None);
        assert_eq!(
            node_a.check_or_record_dedupe("stripe:evt_1", "hg_2", 300).unwrap(),
            Some("hg_1".to_owned())
        );

        // 2. Enqueue & consume & ack & XAUTOCLAIM
        let env = ClusterEventEnvelope {
            event_id: "hg_1".into(),
            slug: "stripe".into(),
            tenant_id: "tenant_acme".into(),
            direction: "inbound".into(),
            provider: "stripe".into(),
            event_type: "invoice.paid".into(),
            traceparent: String::new(),
            headers: BTreeMap::new(),
            payload: r#"{"paid":true}"#.into(),
            targets: vec!["https://example.com/hook".into()],
            is_replay: false,
            origin_node: "pod-a".into(),
        };
        let sid = node_a.enqueue_event(&env).unwrap();
        assert_eq!(sid, "1700000000000-0");

        let batch = node_a.read_group_batch(8, 50).unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].1.event_id, "hg_1");
        node_a.ack(&batch[0].0).unwrap();

        let claimed = node_a.autoclaim_stale(8).unwrap();
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].1.slug, "stripe");

        // 3. Distributed route/portal sync
        let rev = node_a.publish_routes_state(br#"{"endpoints":[]}"#).unwrap();
        assert_eq!(rev, 1);
        // Set rev key in mock so GET returns "1"
        state.lock().unwrap().kv.insert("hookguard:cluster:routes_rev".into(), b"1".to_vec());
        let fetched = node_a.fetch_routes_if_newer(0).unwrap().unwrap();
        assert_eq!(fetched.0, 1);
        assert_eq!(fetched.1, br#"{"endpoints":[]}"#);

        // 4. Node heartbeats + unregister
        node_a
            .send_heartbeat(&NodeHeartbeat {
                node_id: "pod-a".into(),
                role: "all".into(),
                version: "0.8.0".into(),
                unix_ts: 1_700_000_000,
                webhooks_accepted: 100,
                deliveries_success: 99,
                deliveries_dlq: 1,
                xautoclaim_recovered: 1,
            })
            .unwrap();
        let nodes = node_a.list_nodes(1_700_000_010, 30).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].node_id, "pod-a");
        node_a.unregister_node();
        let nodes_after = node_a.list_nodes(1_700_000_010, 30).unwrap();
        assert!(nodes_after.is_empty());

        drop(node_a);
        let _ = srv.join();
    }
}
