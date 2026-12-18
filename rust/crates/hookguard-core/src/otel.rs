use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::{fast_random_hex, now_unix_nanos};

/// W3C Trace Context (`traceparent: 00-<trace_id>-<span_id>-<flags>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceContext {
    pub trace_id: String,
    pub parent_span_id: Option<String>,
    pub span_id: String,
    pub sampled: bool,
}

impl TraceContext {
    /// Parses an incoming W3C `traceparent` header or starts a new root trace.
    pub fn from_traceparent_or_new(header: &str) -> Self {
        let trimmed = header.trim();
        let parts: Vec<&str> = trimmed.split('-').collect();
        if parts.len() >= 4
            && parts[0] == "00"
            && parts[1].len() == 32
            && parts[2].len() == 16
            && is_hex_nonzero(parts[1])
            && is_hex_nonzero(parts[2])
        {
            let flags = u8::from_str_radix(parts[3], 16).unwrap_or(1);
            return Self {
                trace_id: parts[1].to_ascii_lowercase(),
                parent_span_id: Some(parts[2].to_ascii_lowercase()),
                span_id: fast_random_hex(8),
                sampled: (flags & 0x01) != 0,
            };
        }
        Self {
            trace_id: fast_random_hex(16),
            parent_span_id: None,
            span_id: fast_random_hex(8),
            sampled: true,
        }
    }

    /// Creates a child span (e.g., outbound delivery attempt) linked to this span.
    pub fn child_span(&self) -> Self {
        Self {
            trace_id: self.trace_id.clone(),
            parent_span_id: Some(self.span_id.clone()),
            span_id: fast_random_hex(8),
            sampled: self.sampled,
        }
    }

    /// Formats the canonical W3C `traceparent` HTTP header value.
    pub fn to_traceparent(&self) -> String {
        let flags = if self.sampled { "01" } else { "00" };
        format!("00-{}-{}-{}", self.trace_id, self.span_id, flags)
    }
}

fn is_hex_nonzero(s: &str) -> bool {
    let mut nonzero = false;
    for b in s.bytes() {
        if !b.is_ascii_hexdigit() {
            return false;
        }
        if b != b'0' {
            nonzero = true;
        }
    }
    nonzero
}

#[derive(Debug, Clone)]
pub struct OtlpSpan {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub name: String,
    pub kind: u8, // 2 = SERVER, 3 = CLIENT, 4 = PRODUCER
    pub start_time_unix_nano: i64,
    pub end_time_unix_nano: i64,
    pub status_ok: bool,
    pub status_message: String,
    pub attributes: Vec<(String, String)>,
}

/// Encodes a batch of spans into a standard OpenTelemetry OTLP/HTTP JSON
/// `ExportTraceServiceRequest` payload (compatible with Jaeger, Grafana Tempo,
/// Honeycomb, Datadog, SigNoz, and the OpenTelemetry Collector).
pub fn encode_otlp_traces_json(service_name: &str, service_version: &str, spans: &[OtlpSpan]) -> Vec<u8> {
    let json_spans: Vec<Value> = spans
        .iter()
        .map(|s| {
            let attrs: Vec<Value> = s
                .attributes
                .iter()
                .map(|(k, v)| {
                    json!({
                        "key": k,
                        "value": { "stringValue": v }
                    })
                })
                .collect();
            let mut obj = json!({
                "traceId": s.trace_id,
                "spanId": s.span_id,
                "name": s.name,
                "kind": s.kind,
                "startTimeUnixNano": s.start_time_unix_nano.to_string(),
                "endTimeUnixNano": s.end_time_unix_nano.to_string(),
                "attributes": attrs,
                "status": {
                    "code": if s.status_ok { 1 } else { 2 },
                    "message": s.status_message
                }
            });
            if let Some(ref pid) = s.parent_span_id {
                obj["parentSpanId"] = json!(pid);
            }
            obj
        })
        .collect();

    let body = json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    { "key": "service.name", "value": { "stringValue": service_name } },
                    { "key": "service.version", "value": { "stringValue": service_version } }
                ]
            },
            "scopeSpans": [{
                "scope": { "name": "hookguard.otel", "version": service_version },
                "spans": json_spans
            }]
        }]
    });
    serde_json::to_vec(&body).unwrap_or_default()
}

pub type OtlpPostFn = Arc<dyn Fn(&str, Vec<u8>) + Send + Sync + 'static>;

/// Non-blocking bounded OTLP/HTTP JSON span exporter. Drops oldest spans under
/// extreme collector backpressure so webhook ingress latency is never impacted.
pub struct OtlpTracer {
    endpoint: String,
    queue: Arc<(Mutex<VecDeque<OtlpSpan>>, Condvar)>,
    stop: Arc<AtomicBool>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl OtlpTracer {
    pub fn spawn(
        endpoint: String,
        service_name: String,
        service_version: String,
        poster: OtlpPostFn,
    ) -> Arc<Self> {
        let endpoint_norm = normalize_otlp_traces_url(&endpoint);
        let queue = Arc::new((Mutex::new(VecDeque::with_capacity(512)), Condvar::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let q_bg = Arc::clone(&queue);
        let stop_bg = Arc::clone(&stop);
        let ep_bg = endpoint_norm.clone();
        let handle = thread::Builder::new()
            .name("hg-otlp-export".into())
            .spawn(move || {
                let mut batch: Vec<OtlpSpan> = Vec::with_capacity(128);
                loop {
                    batch.clear();
                    {
                        let (mu, cv) = &*q_bg;
                        let mut g = mu.lock().unwrap();
                        if g.is_empty() && !stop_bg.load(Ordering::Relaxed) {
                            let (ng, _) = cv.wait_timeout(g, Duration::from_secs(2)).unwrap();
                            g = ng;
                        }
                        while batch.len() < 128 {
                            if let Some(s) = g.pop_front() {
                                batch.push(s);
                            } else {
                                break;
                            }
                        }
                    }
                    if !batch.is_empty() {
                        let body = encode_otlp_traces_json(&service_name, &service_version, &batch);
                        (poster)(&ep_bg, body);
                    }
                    if stop_bg.load(Ordering::Relaxed) {
                        let (mu, _) = &*q_bg;
                        if mu.lock().unwrap().is_empty() {
                            break;
                        }
                    }
                }
            })
            .ok();

        Arc::new(Self {
            endpoint: endpoint_norm,
            queue,
            stop,
            worker: Mutex::new(handle),
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn record(&self, span: OtlpSpan) {
        let (mu, cv) = &*self.queue;
        let mut g = mu.lock().unwrap();
        if g.len() >= 4096 {
            g.pop_front();
        }
        g.push_back(span);
        if g.len() >= 64 {
            cv.notify_one();
        }
    }

    pub fn record_simple(
        &self,
        ctx: &TraceContext,
        name: &str,
        kind: u8,
        start_ns: i64,
        ok: bool,
        msg: &str,
        attrs: Vec<(String, String)>,
    ) {
        if !ctx.sampled {
            return;
        }
        self.record(OtlpSpan {
            trace_id: ctx.trace_id.clone(),
            span_id: ctx.span_id.clone(),
            parent_span_id: ctx.parent_span_id.clone(),
            name: name.to_owned(),
            kind,
            start_time_unix_nano: start_ns,
            end_time_unix_nano: now_unix_nanos().max(start_ns),
            status_ok: ok,
            status_message: msg.to_owned(),
            attributes: attrs,
        });
    }

    pub fn close(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.queue.1.notify_all();
        if let Some(h) = self.worker.lock().unwrap().take() {
            let _ = h.join();
        }
    }
}

pub fn normalize_otlp_traces_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.ends_with("/v1/traces") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/v1/traces")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_w3c_traceparent_and_encodes_valid_otlp_json() {
        let incoming = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let ctx = TraceContext::from_traceparent_or_new(incoming);
        assert_eq!(ctx.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(ctx.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_eq!(ctx.span_id.len(), 16);
        assert!(ctx.sampled);

        let child = ctx.child_span();
        assert_eq!(child.trace_id, ctx.trace_id);
        assert_eq!(child.parent_span_id.as_deref(), Some(ctx.span_id.as_str()));
        assert!(child.to_traceparent().starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));

        let span = OtlpSpan {
            trace_id: child.trace_id.clone(),
            span_id: child.span_id.clone(),
            parent_span_id: child.parent_span_id.clone(),
            name: "hookguard.deliver".into(),
            kind: 3,
            start_time_unix_nano: 1_700_000_000_000_000_000,
            end_time_unix_nano: 1_700_000_000_012_000_000,
            status_ok: true,
            status_message: "200 OK".into(),
            attributes: vec![("hookguard.slug".into(), "stripe".into())],
        };
        let bytes = encode_otlp_traces_json("hookguard", "0.7.0", &[span]);
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            v["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["traceId"],
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert_eq!(
            normalize_otlp_traces_url("http://otel-collector:4318"),
            "http://otel-collector:4318/v1/traces"
        );
    }
}
