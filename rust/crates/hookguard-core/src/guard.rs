use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

// --- Per-Endpoint Circuit Breaker ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CircuitSnapshot {
    pub state: String,
    pub consecutive_failures: usize,
    pub total_trips: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_until: Option<String>,
}

struct CbInner {
    consecutive_failures: usize,
    total_trips: u64,
    open_until: Option<Instant>,
    open_until_utc: Option<DateTime<Utc>>,
}

pub struct CircuitBreaker {
    threshold: usize,
    cooldown: Duration,
    inner: Mutex<CbInner>,
}

impl CircuitBreaker {
    pub fn new(threshold: usize, cooldown: Duration) -> Self {
        Self {
            threshold: threshold.max(1),
            cooldown: if cooldown.is_zero() {
                Duration::from_secs(30)
            } else {
                cooldown
            },
            inner: Mutex::new(CbInner {
                consecutive_failures: 0,
                total_trips: 0,
                open_until: None,
                open_until_utc: None,
            }),
        }
    }

    pub fn allow(&self) -> bool {
        let g = self.inner.lock().unwrap();
        match g.open_until {
            Some(until) if Instant::now() < until => false,
            _ => true,
        }
    }

    pub fn record_success(&self) {
        let mut g = self.inner.lock().unwrap();
        g.consecutive_failures = 0;
        g.open_until = None;
        g.open_until_utc = None;
    }

    pub fn record_failure(&self) -> bool {
        let mut g = self.inner.lock().unwrap();
        g.consecutive_failures += 1;
        let now = Instant::now();
        let expired_or_closed = g.open_until.map(|u| now >= u).unwrap_or(true);
        if g.consecutive_failures >= self.threshold && expired_or_closed {
            g.open_until = Some(now + self.cooldown);
            g.open_until_utc = Some(
                Utc::now() + chrono::Duration::from_std(self.cooldown).unwrap_or_default(),
            );
            g.total_trips += 1;
            return true;
        }
        false
    }

    pub fn snapshot(&self) -> CircuitSnapshot {
        let g = self.inner.lock().unwrap();
        let now = Instant::now();
        let (state, open_until) = match g.open_until {
            Some(u) if now < u => (
                "OPEN".to_owned(),
                g.open_until_utc.map(|t| t.to_rfc3339()),
            ),
            Some(_) if g.consecutive_failures >= self.threshold => ("HALF_OPEN".to_owned(), None),
            _ => ("CLOSED".to_owned(), None),
        };
        CircuitSnapshot {
            state,
            consecutive_failures: g.consecutive_failures,
            total_trips: g.total_trips,
            open_until,
        }
    }
}

// --- Per-Endpoint Token-Bucket Rate Limiter ---

struct BucketInner {
    tokens: f64,
    last_refill: Instant,
}

pub struct TokenBucket {
    rate: f64,
    burst: f64,
    inner: Mutex<BucketInner>,
}

impl TokenBucket {
    pub fn new(rate_per_sec: f64, burst: usize) -> Option<Self> {
        if rate_per_sec <= 0.0 {
            return None;
        }
        let b = if burst == 0 {
            (rate_per_sec as usize).max(1)
        } else {
            burst
        } as f64;
        Some(Self {
            rate: rate_per_sec,
            burst: b,
            inner: Mutex::new(BucketInner {
                tokens: b,
                last_refill: Instant::now(),
            }),
        })
    }

    pub fn allow(&self) -> bool {
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(g.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            g.tokens = (g.tokens + elapsed * self.rate).min(self.burst);
            g.last_refill = now;
        }
        if g.tokens >= 1.0 {
            g.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Blocks smoothly until 1 delivery pacing token is available (protects
    /// fragile downstream databases from webhook traffic spikes, like Hookdeck).
    pub fn wait_and_take(&self) {
        loop {
            let sleep_dur = {
                let mut g = self.inner.lock().unwrap();
                let now = Instant::now();
                let elapsed = now.saturating_duration_since(g.last_refill).as_secs_f64();
                if elapsed > 0.0 {
                    g.tokens = (g.tokens + elapsed * self.rate).min(self.burst);
                    g.last_refill = now;
                }
                if g.tokens >= 1.0 {
                    g.tokens -= 1.0;
                    return;
                }
                let need = 1.0 - g.tokens;
                Duration::from_secs_f64((need / self.rate).clamp(0.001, 1.0))
            };
            thread::sleep(sleep_dur);
        }
    }
}

/// Per-endpoint in-flight concurrency limiter (semaphore) guaranteeing no more
/// than `max_in_flight` concurrent deliveries hit a downstream service at once.
pub struct ConcurrencyCap {
    max: usize,
    active: Mutex<usize>,
    cv: Condvar,
}

pub struct ConcurrencyGuard<'a> {
    cap: &'a ConcurrencyCap,
}

impl Drop for ConcurrencyGuard<'_> {
    fn drop(&mut self) {
        let mut g = self.cap.active.lock().unwrap();
        *g = g.saturating_sub(1);
        self.cap.cv.notify_one();
    }
}

impl ConcurrencyCap {
    pub fn new(max_in_flight: usize) -> Option<Self> {
        if max_in_flight == 0 {
            return None;
        }
        Some(Self {
            max: max_in_flight,
            active: Mutex::new(0),
            cv: Condvar::new(),
        })
    }

    pub fn acquire(&self) -> ConcurrencyGuard<'_> {
        let mut g = self.active.lock().unwrap();
        while *g >= self.max {
            g = self.cv.wait(g).unwrap();
        }
        *g += 1;
        ConcurrencyGuard { cap: self }
    }

    pub fn in_flight(&self) -> usize {
        *self.active.lock().unwrap()
    }
}

// --- 64-Shard Edge Deduplication Cache ---

const DEDUPE_SHARDS: usize = 64;
const MAX_DEDUPE_TOTAL: usize = 100_000;

struct DedupeEntry {
    event_id: String,
    at_unix: i64,
}

pub struct DedupeCache {
    shards: Vec<RwLock<HashMap<String, DedupeEntry>>>,
}

impl Default for DedupeCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DedupeCache {
    pub fn new() -> Self {
        let mut shards = Vec::with_capacity(DEDUPE_SHARDS);
        for _ in 0..DEDUPE_SHARDS {
            shards.push(RwLock::new(HashMap::with_capacity(64)));
        }
        Self { shards }
    }

    pub fn check(&self, slug: &str, key: &str, min_unix: i64) -> Option<String> {
        let composite = format!("{slug}\0{key}");
        let idx = (fnv32a(composite.as_bytes()) as usize) & (DEDUPE_SHARDS - 1);
        let guard = self.shards[idx].read().unwrap();
        guard
            .get(&composite)
            .filter(|e| e.at_unix >= min_unix && !e.event_id.is_empty())
            .map(|e| e.event_id.clone())
    }

    pub fn record(&self, slug: &str, key: &str, event_id: &str, now_unix: i64) {
        let composite = format!("{slug}\0{key}");
        let idx = (fnv32a(composite.as_bytes()) as usize) & (DEDUPE_SHARDS - 1);
        let mut guard = self.shards[idx].write().unwrap();
        if guard.len() >= MAX_DEDUPE_TOTAL / DEDUPE_SHARDS {
            guard.clear();
        }
        guard.insert(
            composite,
            DedupeEntry {
                event_id: event_id.to_owned(),
                at_unix: now_unix,
            },
        );
    }
}

pub const DEDUPE_HEADER_KEYS: [&str; 8] = [
    "Idempotency-Key",
    "X-Hookguard-Idempotency-Key",
    "Webhook-Id",
    "X-Github-Delivery",
    "X-Shopify-Webhook-Id",
    "Linear-Delivery",
    "Twitch-Eventsub-Message-Id",
    "X-Gitlab-Event-Uuid",
];

pub fn scan_body_dedupe_key(body: &[u8]) -> Option<&str> {
    if body.len() <= 4 || body[0] != b'{' {
        return None;
    }
    for pat in [b"\"event_id\":\"".as_slice(), b"\"id\":\"".as_slice()] {
        if let Some(pos) = body.windows(pat.len()).position(|w| w == pat) {
            let start = pos + pat.len();
            if let Some(end) = body[start..].iter().position(|&b| b == b'"') {
                if end > 0 && end <= 128 {
                    if let Ok(s) = std::str::from_utf8(&body[start..start + end]) {
                        return Some(s);
                    }
                }
            }
        }
    }
    None
}

fn fnv32a(bytes: &[u8]) -> u32 {
    let mut h: u32 = 2166136261;
    for &b in bytes {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    h
}

// --- Zero-Key Local SRE DLQ Root-Cause Diagnostician ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DlqDiagnosis {
    pub event_id: String,
    pub slug: String,
    pub category: String,
    pub severity: String,
    pub confidence: u8,
    pub summary: String,
    pub likely_cause: String,
    pub remediation: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub total_attempts: usize,
    pub safe_to_replay_now: bool,
}

pub fn diagnose_failure(
    event_id: &str,
    slug: &str,
    target_url: &str,
    status_code: u16,
    error_text: &str,
    response_body: &str,
    total_attempts: usize,
) -> DlqDiagnosis {
    let err_low = error_text.to_ascii_lowercase();
    let body_low = response_body.to_ascii_lowercase();

    let mut d = DlqDiagnosis {
        event_id: event_id.to_owned(),
        slug: slug.to_owned(),
        category: "unknown_failure".into(),
        severity: "medium".into(),
        confidence: 70,
        summary: "Webhook delivery exhausted retries and entered the Dead Letter Queue.".into(),
        likely_cause: "Downstream target returned a non-2xx status or failed to respond.".into(),
        remediation: vec![
            "Inspect the response body and downstream target logs.".into(),
            "Verify target reachability, then replay safely from the DLQ Inbox.".into(),
        ],
        last_status_code: if status_code > 0 { Some(status_code) } else { None },
        last_error: if !error_text.is_empty() {
            Some(error_text.to_owned())
        } else {
            None
        },
        total_attempts,
        safe_to_replay_now: true,
    };

    if err_low.contains("ssrf blocked") {
        d.category = "ssrf_blocked".into();
        d.severity = "high".into();
        d.confidence = 99;
        d.summary = "Outbound delivery blocked by HookGuard's SSRF guard.".into();
        d.likely_cause = "Target resolved to a private/loopback/cloud-metadata IP while strict SSRF protection is active.".into();
        d.remediation = vec![
            "Verify target_url points to a public hostname.".into(),
            "For local development only, restart with --allow-localhost.".into(),
        ];
        d.safe_to_replay_now = false;
    } else if err_low.contains("circuit breaker open") {
        d.category = "circuit_open".into();
        d.severity = "high".into();
        d.confidence = 98;
        d.summary = "Delivery short-circuited because the endpoint circuit breaker is OPEN.".into();
        d.likely_cause = "Consecutive downstream failures tripped the circuit breaker to protect the target from retry storms.".into();
        d.remediation = vec![
            "Restore downstream service health first.".into(),
            "Wait for cooldown (HALF_OPEN), then click Replay All DLQ.".into(),
        ];
        d.safe_to_replay_now = false;
    } else if err_low.contains("connection refused") {
        d.category = "connection_refused".into();
        d.severity = "critical".into();
        d.confidence = 96;
        d.summary = "Downstream service refused the TCP connection.".into();
        d.likely_cause = format!("Target server process at {target_url} is down or restarting.");
        d.remediation = vec![
            format!("Confirm your consumer is listening at {target_url}."),
            "Click Safe Replay once the process is back online.".into(),
        ];
        d.safe_to_replay_now = true;
    } else if err_low.contains("timed out") || err_low.contains("timeout") {
        d.category = "downstream_timeout".into();
        d.severity = "high".into();
        d.confidence = 94;
        d.summary = "Downstream endpoint timed out before responding.".into();
        d.likely_cause = "Target handler is doing heavy synchronous work exceeding delivery_timeout_ms.".into();
        d.remediation = vec![
            "Return HTTP 200/202 immediately and process webhook jobs asynchronously.".into(),
            "Raise delivery_timeout_ms in hookguard.endpoints.json and hot-reload (SIGHUP).".into(),
        ];
        d.safe_to_replay_now = true;
    } else if status_code == 401 || status_code == 403 {
        d.category = "auth_or_signature_mismatch".into();
        d.severity = "high".into();
        d.confidence = 93;
        d.summary = format!("Target rejected webhook with HTTP {status_code}.");
        d.likely_cause = if body_low.contains("signature") || body_low.contains("hmac") {
            "Outbound Standard Webhooks signature mismatch (rotated or wrong key).".into()
        } else {
            "Missing or invalid Authorization / custom header on target.".into()
        };
        d.remediation = vec![
            "Check outbound_signing_secret matches your receiver's Standard Webhooks verifier.".into(),
            "Update custom_headers and trigger SIGHUP hot reload before replaying.".into(),
        ];
        d.safe_to_replay_now = false;
    } else if status_code == 404 || status_code == 405 {
        d.category = "route_mismatch".into();
        d.severity = "high".into();
        d.confidence = 95;
        d.summary = format!("Target returned HTTP {status_code} (route or method mismatch).");
        d.likely_cause = format!("Path {target_url} does not exist or rejects POST requests.");
        d.remediation = vec![
            "Verify target_url spelling in hookguard.endpoints.json.".into(),
            "Use Edit & Replay to test a corrected URL before updating config.".into(),
        ];
        d.safe_to_replay_now = false;
    } else if status_code == 429 {
        d.category = "downstream_rate_limited".into();
        d.severity = "medium".into();
        d.confidence = 96;
        d.summary = "Downstream receiver rate-limited delivery with HTTP 429.".into();
        d.likely_cause = "Burst traffic exceeded downstream API or WAF rate limit.".into();
        d.remediation = vec![
            "Configure rate_limit_per_sec / rate_limit_burst on this slug.".into(),
            "Safe to replay once the downstream rate-limit window resets.".into(),
        ];
        d.safe_to_replay_now = true;
    } else if (500..=599).contains(&status_code) {
        d.category = "upstream_5xx_error".into();
        d.severity = "high".into();
        d.confidence = 92;
        d.summary = format!("Downstream service failed with HTTP {status_code}.");
        d.likely_cause = "Unhandled exception, database saturation, or bad gateway upstream.".into();
        d.remediation = vec![
            format!("Check target logs for X-Hookguard-Event={event_id}."),
            "Click Safe Replay once the downstream service recovers.".into(),
        ];
        d.safe_to_replay_now = true;
    }

    d
}
