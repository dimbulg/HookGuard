use chrono::Utc;
use hookguard_core::crypto::{OutboundSigner, Provider, Verifier, VerifyResult};
use hookguard_core::filter::{CompiledFilter, FilterRules, EVENT_TYPE_HEADERS};
use hookguard_core::guard::{
    diagnose_failure, scan_body_dedupe_key, CircuitBreaker, CircuitSnapshot, DedupeCache,
    DlqDiagnosis, TokenBucket, DEDUPE_HEADER_KEYS,
};
use hookguard_core::ssrf::{resolve_and_check_addr, validate_outbound_url};
use hookguard_core::transform::{TransformContext, TransformRules};
use hookguard_core::wal::{RecordType, ShardedWal, SyncMode, WalOptions, WalStats};
use hookguard_core::{fast_random_hex, fast_random_hex_into, now_unix_secs};
use hookguard_edge::{
    verify_request_fast, AsyncBatchHandler, BatchHandler, CommitPermit, RequestView, Response,
    Server, ServerConfig, ServerHandle,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const INSPECTOR_HTML: &str = include_str!("inspector.html");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitOpsManifest {
    #[serde(default)]
    pub version: String,
    pub endpoints: Vec<GitOpsEndpoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitOpsEndpoint {
    pub slug: String,
    #[serde(default)]
    pub target_url: String,
    #[serde(default)]
    pub fanout_target_urls: Vec<String>,
    pub is_active: Option<bool>,
    #[serde(default)]
    pub ingress_provider: String,
    #[serde(default)]
    pub ingress_hmac_secret: String,
    #[serde(default)]
    pub outbound_signing_secret: String,
    #[serde(default)]
    pub ingress_dedupe_window_sec: i64,
    #[serde(default)]
    pub delivery_timeout_ms: u64,
    pub delivery_filter_rules: Option<FilterRules>,
    pub delivery_transform_rules: Option<TransformRules>,
    #[serde(default)]
    pub custom_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub rate_limit_per_sec: f64,
    #[serde(default)]
    pub rate_limit_burst: usize,
    #[serde(default)]
    pub circuit_breaker_threshold: usize,
    #[serde(default)]
    pub circuit_breaker_cooldown_sec: u64,
}

#[derive(Debug, Clone)]
pub struct RoutePolicy {
    pub slug: String,
    pub targets: Vec<String>,
    pub provider: Provider,
    pub secret: String,
    pub outbound_secret: String,
    pub dedupe_window_sec: i64,
    pub filter_rules: Option<FilterRules>,
    pub transform_rules: Option<TransformRules>,
    pub custom_headers: BTreeMap<String, String>,
    pub rate_limit_per_sec: f64,
    pub rate_limit_burst: usize,
    pub cb_threshold: usize,
    pub cb_cooldown_sec: u64,
    pub max_retries: usize,
    pub timeout_ms: u64,
    pub active: bool,
}

struct CompiledRoute {
    policy: RoutePolicy,
    verifier: Verifier,
    outbound_signer: OutboundSigner,
    filter: Option<CompiledFilter>,
    limiter: Option<TokenBucket>,
    breaker: Arc<CircuitBreaker>,
}

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub ingress_port: u16,
    pub ui_port: u16,
    pub config_path: Option<PathBuf>,
    pub forward_urls: Vec<String>,
    pub simple_routes: BTreeMap<String, Vec<String>>,
    pub route_policies: BTreeMap<String, RoutePolicy>,
    pub strict_routes: bool,
    pub strict_ssrf: bool,
    pub provider: Provider,
    pub ingress_secret: String,
    pub outbound_secret: String,
    pub tolerance_sec: i64,
    pub max_retries: usize,
    pub dedupe_window_sec: i64,
    pub filter_event_types: Vec<String>,
    pub alert_webhook_url: String,
    pub wal_dir: Option<PathBuf>,
    pub wal_sync_mode: SyncMode,
    pub wal_shards: usize,
    pub wal_encryption_key: Option<[u8; 32]>,
    pub worker_count: usize,
    pub ring_capacity: usize,
    pub disable_history: bool,
    pub quiet: bool,
    pub mode_label: String,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            ingress_port: 8080,
            ui_port: 4040,
            config_path: None,
            forward_urls: Vec::new(),
            simple_routes: BTreeMap::new(),
            route_policies: BTreeMap::new(),
            strict_routes: false,
            strict_ssrf: false,
            provider: Provider::Generic,
            ingress_secret: String::new(),
            outbound_secret: String::new(),
            tolerance_sec: 300,
            max_retries: 3,
            dedupe_window_sec: 0,
            filter_event_types: Vec::new(),
            alert_webhook_url: String::new(),
            wal_dir: None,
            wal_sync_mode: SyncMode::GroupCommit,
            wal_shards: 0,
            wal_encryption_key: None,
            worker_count: 32,
            ring_capacity: 500,
            disable_history: false,
            quiet: false,
            mode_label: "rust-standalone-wal".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attempt {
    pub id: String,
    pub target_url: String,
    pub status: String,
    #[serde(skip_serializing_if = "is_zero_u16")]
    pub status_code: u16,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub response_body: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    pub is_replay: bool,
    pub at: String,
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedEvent {
    pub id: String,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub slug: String,
    pub headers: BTreeMap<String, Vec<String>>,
    pub payload: String,
    pub payload_bytes: usize,
    pub verified: bool,
    pub verify_reason: String,
    pub verify_details: String,
    #[serde(default)]
    pub filtered: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub filter_reason: String,
    #[serde(default)]
    pub delivery_state: String,
    pub received_at: String,
    #[serde(default)]
    pub attempts: Vec<Attempt>,
}

#[derive(Debug, Clone, Serialize)]
struct DlqEntry {
    event: CapturedEvent,
    diagnosis: DlqDiagnosis,
    entered_at: String,
}

struct DeliveryJob {
    event_id: String,
    ev: CapturedEvent,
    targets: Vec<String>,
    signer: OutboundSigner,
    transform: Option<TransformRules>,
    provider: Provider,
    custom_headers: BTreeMap<String, String>,
    breaker: Arc<CircuitBreaker>,
    max_retries: usize,
    timeout_ms: u64,
    is_replay: bool,
}

struct JobQueue {
    mu: Mutex<VecDeque<DeliveryJob>>,
    cv: Condvar,
    closed: AtomicBool,
}

impl JobQueue {
    fn new() -> Self {
        Self {
            mu: Mutex::new(VecDeque::with_capacity(4096)),
            cv: Condvar::new(),
            closed: AtomicBool::new(false),
        }
    }

    fn push(&self, job: DeliveryJob) {
        let mut q = self.mu.lock().unwrap();
        q.push_back(job);
        self.cv.notify_one();
    }

    fn pop(&self) -> Option<DeliveryJob> {
        let mut q = self.mu.lock().unwrap();
        loop {
            if let Some(j) = q.pop_front() {
                return Some(j);
            }
            if self.closed.load(Ordering::Relaxed) {
                return None;
            }
            q = self.cv.wait(q).unwrap();
        }
    }

    fn len(&self) -> usize {
        self.mu.lock().unwrap().len()
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.cv.notify_all();
    }
}

struct HistoryState {
    ring: VecDeque<String>,
    events: HashMap<String, CapturedEvent>,
    dlq: HashMap<String, DlqEntry>,
    cap: usize,
}

impl HistoryState {
    fn new(cap: usize) -> Self {
        Self {
            ring: VecDeque::with_capacity(cap),
            events: HashMap::with_capacity(cap),
            dlq: HashMap::new(),
            cap: cap.max(1),
        }
    }

    fn push(&mut self, ev: CapturedEvent) {
        let id = ev.id.clone();
        if self.ring.len() >= self.cap {
            if let Some(oldest) = self.ring.pop_back() {
                self.events.remove(&oldest);
            }
        }
        self.ring.push_front(id.clone());
        self.events.insert(id, ev);
    }

    fn snapshot(&self) -> Vec<CapturedEvent> {
        self.ring
            .iter()
            .filter_map(|id| self.events.get(id).cloned())
            .collect()
    }
}

pub struct Gateway {
    cfg: GatewayConfig,
    started_at: Instant,
    default_verifier: Verifier,
    default_signer: OutboundSigner,
    default_filter: Option<CompiledFilter>,
    default_breaker: Arc<CircuitBreaker>,
    routes: RwLock<Arc<HashMap<String, CompiledRoute>>>,
    wal: Option<Arc<ShardedWal>>,
    dedupe: DedupeCache,
    history: RwLock<HistoryState>,
    jobs: Arc<JobQueue>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    alert_cooldown: Mutex<HashMap<String, Instant>>,
    agent: ureq::Agent,

    // Live atomic metrics
    pub recovered_pending: AtomicI64,
    pub config_reloads: AtomicI64,
    pub webhooks_accepted: AtomicI64,
    pub webhooks_rejected: AtomicI64,
    pub webhooks_rate_limited: AtomicI64,
    pub webhooks_deduplicated: AtomicI64,
    pub webhooks_filtered: AtomicI64,
    pub deliveries_success: AtomicI64,
    pub deliveries_failed: AtomicI64,
    pub deliveries_dlq: AtomicI64,
    pub payload_bytes_total: AtomicI64,
}

pub fn load_manifest_file(path: &PathBuf, default_max_retries: usize) -> Result<BTreeMap<String, RoutePolicy>, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read manifest {}: {e}", path.display()))?;
    let expanded = expand_env_vars(&raw);
    let manifest: GitOpsManifest =
        serde_json::from_str(&expanded).map_err(|e| format!("parse manifest {}: {e}", path.display()))?;
    if manifest.endpoints.is_empty() {
        return Err(format!("manifest {} contains no endpoints", path.display()));
    }
    let mut out = BTreeMap::new();
    for (i, ep) in manifest.endpoints.into_iter().enumerate() {
        let slug = ep.slug.trim().to_owned();
        if slug.is_empty() {
            return Err(format!("manifest endpoint #{i} missing slug"));
        }
        let mut targets = Vec::new();
        if !ep.target_url.trim().is_empty() {
            targets.push(ep.target_url.trim().to_owned());
        }
        for ft in ep.fanout_target_urls {
            if !ft.trim().is_empty() {
                targets.push(ft.trim().to_owned());
            }
        }
        let provider = Provider::parse(&ep.ingress_provider).unwrap_or(Provider::Generic);
        out.insert(
            slug.clone(),
            RoutePolicy {
                slug,
                targets,
                provider,
                secret: ep.ingress_hmac_secret.trim().to_owned(),
                outbound_secret: ep.outbound_signing_secret.trim().to_owned(),
                dedupe_window_sec: ep.ingress_dedupe_window_sec,
                filter_rules: ep.delivery_filter_rules,
                transform_rules: ep.delivery_transform_rules,
                custom_headers: ep.custom_headers,
                rate_limit_per_sec: ep.rate_limit_per_sec,
                rate_limit_burst: ep.rate_limit_burst,
                cb_threshold: if ep.circuit_breaker_threshold > 0 {
                    ep.circuit_breaker_threshold
                } else {
                    5
                },
                cb_cooldown_sec: if ep.circuit_breaker_cooldown_sec > 0 {
                    ep.circuit_breaker_cooldown_sec
                } else {
                    30
                },
                max_retries: default_max_retries,
                timeout_ms: ep.delivery_timeout_ms,
                active: ep.is_active.unwrap_or(true),
            },
        );
    }
    Ok(out)
}

fn expand_env_vars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(rel_end) = input[i + 2..].find('}') {
                let var_name = &input[i + 2..i + 2 + rel_end];
                if let Ok(val) = std::env::var(var_name) {
                    out.push_str(&val);
                }
                i += 2 + rel_end + 1;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

impl Gateway {
    pub fn new(cfg: GatewayConfig) -> Result<Arc<Self>, String> {
        let default_verifier = Verifier::new(cfg.provider, &cfg.ingress_secret, cfg.tolerance_sec);
        let default_signer = OutboundSigner::new(&cfg.outbound_secret);
        let default_filter = if !cfg.filter_event_types.is_empty() {
            Some(
                FilterRules {
                    event_types: cfg.filter_event_types.clone(),
                    ..Default::default()
                }
                .compile(),
            )
        } else {
            None
        };

        let wal = if let Some(ref dir) = cfg.wal_dir {
            Some(Arc::new(ShardedWal::open(
                dir,
                WalOptions {
                    sync_mode: cfg.wal_sync_mode,
                    encryption_key: cfg.wal_encryption_key,
                    shards: cfg.wal_shards,
                    ..Default::default()
                },
            )?))
        } else {
            None
        };

        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(5))
            .timeout_read(Duration::from_secs(10))
            .timeout_write(Duration::from_secs(10))
            .build();

        let compiled = compile_routes(&cfg, &default_verifier, &default_signer, &default_filter);

        let gw = Arc::new(Self {
            cfg: cfg.clone(),
            started_at: Instant::now(),
            default_verifier,
            default_signer,
            default_filter,
            default_breaker: Arc::new(CircuitBreaker::new(5, Duration::from_secs(30))),
            routes: RwLock::new(Arc::new(compiled)),
            wal,
            dedupe: DedupeCache::new(),
            history: RwLock::new(HistoryState::new(cfg.ring_capacity)),
            jobs: Arc::new(JobQueue::new()),
            workers: Mutex::new(Vec::new()),
            alert_cooldown: Mutex::new(HashMap::new()),
            agent,
            recovered_pending: AtomicI64::new(0),
            config_reloads: AtomicI64::new(0),
            webhooks_accepted: AtomicI64::new(0),
            webhooks_rejected: AtomicI64::new(0),
            webhooks_rate_limited: AtomicI64::new(0),
            webhooks_deduplicated: AtomicI64::new(0),
            webhooks_filtered: AtomicI64::new(0),
            deliveries_success: AtomicI64::new(0),
            deliveries_failed: AtomicI64::new(0),
            deliveries_dlq: AtomicI64::new(0),
            payload_bytes_total: AtomicI64::new(0),
        });

        // Recover WAL state machine before starting ingress!
        let mut pending_to_deliver: Vec<CapturedEvent> = Vec::new();
        if let Some(ref w) = gw.wal {
            if !cfg.disable_history {
                let rec_state = w.recover_state()?;
                let mut pending_ids = std::collections::HashSet::new();
                for p in &rec_state.pending_events {
                    if let Ok(ev) = serde_json::from_slice::<CapturedEvent>(&p.payload) {
                        pending_ids.insert(ev.id);
                    }
                }
                let mut dlq_meta: HashMap<String, Value> = HashMap::new();
                for d in &rec_state.dlq_events {
                    if let Ok(v) = serde_json::from_slice::<Value>(&d.payload) {
                        if let Some(id) = v
                            .get("id")
                            .or_else(|| v.get("event_id"))
                            .and_then(|x| x.as_str())
                        {
                            dlq_meta.insert(id.to_owned(), v);
                        }
                    }
                }

                let mut hist = gw.history.write().unwrap();
                for e_rec in &rec_state.all_events {
                    let Ok(mut ev) = serde_json::from_slice::<CapturedEvent>(&e_rec.payload) else {
                        continue;
                    };
                    if ev.id.is_empty() {
                        continue;
                    }
                    if pending_ids.contains(&ev.id) {
                        ev.delivery_state = "PENDING".into();
                        if !ev.filtered {
                            pending_to_deliver.push(ev.clone());
                        }
                    } else if let Some(meta) = dlq_meta.get(&ev.id) {
                        ev.delivery_state = "DLQ".into();
                        if ev.attempts.is_empty() {
                            let err_s = meta
                                .get("error")
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_owned();
                            let t_url = meta
                                .get("target_url")
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_owned();
                            let sc = meta.get("status_code").and_then(|x| x.as_u64()).unwrap_or(0)
                                as u16;
                            ev.attempts.push(Attempt {
                                id: "recovered".into(),
                                target_url: t_url.clone(),
                                status: "FAILED".into(),
                                status_code: sc,
                                latency_ms: 0,
                                response_body: String::new(),
                                error: err_s.clone(),
                                is_replay: false,
                                at: ev.received_at.clone(),
                            });
                        }
                        let last = ev.attempts.last();
                        let diag = diagnose_failure(
                            &ev.id,
                            &ev.slug,
                            last.map(|a| a.target_url.as_str()).unwrap_or(""),
                            last.map(|a| a.status_code).unwrap_or(0),
                            last.map(|a| a.error.as_str()).unwrap_or(""),
                            last.map(|a| a.response_body.as_str()).unwrap_or(""),
                            ev.attempts.len(),
                        );
                        hist.dlq.insert(
                            ev.id.clone(),
                            DlqEntry {
                                event: ev.clone(),
                                diagnosis: diag,
                                entered_at: ev.received_at.clone(),
                            },
                        );
                    } else if ev.filtered {
                        ev.delivery_state = "FILTERED".into();
                    } else {
                        ev.delivery_state = "DELIVERED".into();
                    }
                    hist.push(ev);
                }
            }
        }

        // Start bounded outbound delivery workers.
        let worker_n = cfg.worker_count.max(1);
        let mut handles = Vec::with_capacity(worker_n);
        for i in 0..worker_n {
            let gw_clone = Arc::clone(&gw);
            let h = thread::Builder::new()
                .name(format!("hg-worker-{i}"))
                .spawn(move || {
                    while let Some(job) = gw_clone.jobs.pop() {
                        gw_clone.deliver_job(job);
                    }
                })
                .map_err(|e| format!("spawn worker {i}: {e}"))?;
            handles.push(h);
        }
        *gw.workers.lock().unwrap() = handles;

        // Auto-redeliver every crash-interrupted PENDING event from the WAL!
        if !pending_to_deliver.is_empty() {
            let routes = gw.routes.read().unwrap().clone();
            let mut enqueued = 0i64;
            for ev in pending_to_deliver {
                let (targets, signer, transform, prov, custom_hdrs, breaker, max_retries, timeout_ms) =
                    gw.resolve_delivery_params(&routes, &ev.slug);
                if targets.is_empty() {
                    continue;
                }
                enqueued += 1;
                gw.jobs.push(DeliveryJob {
                    event_id: ev.id.clone(),
                    ev,
                    targets,
                    signer,
                    transform,
                    provider: prov,
                    custom_headers: custom_hdrs,
                    breaker,
                    max_retries,
                    timeout_ms,
                    is_replay: false,
                });
            }
            gw.recovered_pending.store(enqueued, Ordering::Relaxed);
        }

        Ok(gw)
    }

    pub fn wal_stats(&self) -> Option<WalStats> {
        self.wal.as_ref().map(|w| w.stats())
    }

    pub fn reload_config(&self) -> Result<usize, String> {
        let Some(ref path) = self.cfg.config_path else {
            return Err("no --config manifest configured for hot reload".into());
        };
        let loaded = load_manifest_file(path, self.cfg.max_retries)?;
        let count = loaded.len();
        let mut next_cfg = self.cfg.clone();
        next_cfg.route_policies = loaded;
        let new_map = compile_routes(
            &next_cfg,
            &self.default_verifier,
            &self.default_signer,
            &self.default_filter,
        );
        *self.routes.write().unwrap() = Arc::new(new_map);
        self.config_reloads.fetch_add(1, Ordering::Relaxed);
        Ok(count)
    }

    pub fn close(&self) {
        self.jobs.close();
        let handles: Vec<JoinHandle<()>> = self.workers.lock().unwrap().drain(..).collect();
        for h in handles {
            let _ = h.join();
        }
        if let Some(ref w) = self.wal {
            w.close();
        }
    }

    pub fn ingress_handler(self: &Arc<Self>) -> BatchHandler {
        let gw = Arc::clone(self);
        Arc::new(move |reqs, resps| {
            gw.handle_ingress_batch(reqs, resps, None);
        })
    }

    pub fn ingress_async_handler(self: &Arc<Self>) -> AsyncBatchHandler {
        let gw = Arc::clone(self);
        Arc::new(move |reqs, resps, arm| {
            gw.handle_ingress_batch(reqs, resps, Some(arm));
        })
    }

    pub fn spawn_ui(self: &Arc<Self>, bind_addr: &str) -> std::io::Result<ServerHandle> {
        let gw = Arc::clone(self);
        let handler: BatchHandler = Arc::new(move |reqs, resps| {
            for (req, resp) in reqs.iter().zip(resps.iter_mut()) {
                gw.handle_ui_request(req, resp);
            }
        });
        Server::new(
            ServerConfig {
                max_pipeline_batch: 8,
                ..Default::default()
            },
            handler,
        )
        .spawn(bind_addr)
    }

    fn resolve_delivery_params(
        &self,
        routes: &HashMap<String, CompiledRoute>,
        slug: &str,
    ) -> (
        Vec<String>,
        OutboundSigner,
        Option<TransformRules>,
        Provider,
        BTreeMap<String, String>,
        Arc<CircuitBreaker>,
        usize,
        u64,
    ) {
        if let Some(rt) = routes.get(slug) {
            let targets = if !rt.policy.targets.is_empty() {
                rt.policy.targets.clone()
            } else {
                self.cfg.forward_urls.clone()
            };
            return (
                targets,
                rt.outbound_signer.clone(),
                rt.policy.transform_rules.clone(),
                rt.policy.provider,
                rt.policy.custom_headers.clone(),
                Arc::clone(&rt.breaker),
                rt.policy.max_retries,
                rt.policy.timeout_ms,
            );
        }
        (
            self.cfg.forward_urls.clone(),
            self.default_signer.clone(),
            None,
            self.cfg.provider,
            BTreeMap::new(),
            Arc::clone(&self.default_breaker),
            self.cfg.max_retries,
            0,
        )
    }

    fn handle_ingress_batch(
        self: &Arc<Self>,
        reqs: &[RequestView<'_>],
        resps: &mut [Response],
        arm: Option<&mut dyn FnMut() -> CommitPermit>,
    ) {
        let now_unix = now_unix_secs();

        // Ultra-fast zero-alloc edge-bench / WAL-only path.
        if self.cfg.disable_history && self.cfg.forward_urls.is_empty() && !self.cfg.strict_routes {
            self.handle_bench_batch(reqs, resps, now_unix, arm);
            return;
        }

        let routes = self.routes.read().unwrap().clone();
        let mut wal_payloads: Vec<Vec<u8>> = Vec::with_capacity(reqs.len());
        let mut wal_meta: Vec<(usize, CapturedEvent, Option<String>)> = Vec::with_capacity(reqs.len());

        for (i, req) in reqs.iter().enumerate() {
            let path = req.path_str();
            if path == "/healthz" || path == "/readyz" {
                resps[i].set_static(200, br#"{"status":"ok","engine":"rust-fastedge"}"#);
                continue;
            }
            if path == "/metrics" {
                resps[i].set_dynamic(
                    200,
                    "text/plain; version=0.0.4; charset=utf-8",
                    self.render_metrics().into_bytes(),
                );
                continue;
            }

            let slug = extract_slug(path);
            let route = routes.get(slug);
            if self.cfg.strict_routes && route.is_none() {
                self.webhooks_rejected.fetch_add(1, Ordering::Relaxed);
                resps[i].set_static(404, br#"{"error":"not_found"}"#);
                continue;
            }
            if let Some(rt) = route {
                if !rt.policy.active {
                    self.webhooks_rejected.fetch_add(1, Ordering::Relaxed);
                    resps[i].set_static(410, br#"{"error":"endpoint_inactive"}"#);
                    continue;
                }
                if let Some(ref lim) = rt.limiter {
                    if !lim.allow() {
                        self.webhooks_rate_limited.fetch_add(1, Ordering::Relaxed);
                        resps[i].set_static(429, br#"{"error":"rate_limited"}"#);
                        continue;
                    }
                }
            }

            let verifier = route
                .map(|r| &r.verifier)
                .unwrap_or(&self.default_verifier);
            let dedupe_sec = route
                .map(|r| r.policy.dedupe_window_sec)
                .unwrap_or(self.cfg.dedupe_window_sec);
            let filter = route
                .and_then(|r| r.filter.as_ref())
                .or(self.default_filter.as_ref());

            let vr = verify_request_fast(verifier, req, now_unix);
            if !vr.valid {
                self.webhooks_rejected.fetch_add(1, Ordering::Relaxed);
                if !self.cfg.disable_history {
                    let ev = make_captured_event(req, slug, &vr, false, String::new());
                    self.history.write().unwrap().push(ev);
                }
                let err_json = format!(
                    r#"{{"error":"{}","reason":"{}"}}"#,
                    vr.details, vr.reason
                );
                resps[i].set_inline(401, err_json.as_bytes());
                continue;
            }

            let mut dedupe_key: Option<String> = None;
            if dedupe_sec > 0 {
                let k = extract_dedupe_key_fast(req);
                if let Some(dk) = k {
                    if let Some(existing_id) =
                        self.dedupe.check(slug, &dk, now_unix - dedupe_sec)
                    {
                        self.webhooks_deduplicated.fetch_add(1, Ordering::Relaxed);
                        let resp_body = format!(
                            r#"{{"delivery_id":"{existing_id}","deduplicated":true}}"#
                        );
                        resps[i].set_inline(202, resp_body.as_bytes());
                        continue;
                    }
                    dedupe_key = Some(dk);
                }
            }

            let mut filtered = false;
            let mut filter_reason = String::new();
            if let Some(f) = filter {
                let hdr_ty = extract_event_type_hdr_fast(req);
                let (matched, reason) = f.evaluate(hdr_ty, req.body);
                if !matched {
                    filtered = true;
                    filter_reason = reason;
                }
            }

            let mut ev = make_captured_event(req, slug, &vr, filtered, filter_reason);
            ev.delivery_state = if filtered {
                "FILTERED".into()
            } else {
                "PENDING".into()
            };

            if self.wal.is_some() {
                match serde_json::to_vec(&ev) {
                    Ok(encoded) => {
                        wal_payloads.push(encoded);
                        wal_meta.push((i, ev, dedupe_key));
                    }
                    Err(_) => {
                        self.webhooks_rejected.fetch_add(1, Ordering::Relaxed);
                        resps[i].set_static(500, br#"{"error":"encode_failed"}"#);
                    }
                }
            } else {
                let id = ev.id.clone();
                self.finalize_accepted_event(ev, &routes, dedupe_key, now_unix);
                let ok_body = format!(
                    r#"{{"delivery_id":"{id}","mode":"{}"}}"#,
                    self.cfg.mode_label
                );
                resps[i].set_inline(202, ok_body.as_bytes());
            }
        }

        // Durable-first group commit for the entire pipelined burst BEFORE writing 202!
        if !wal_payloads.is_empty() {
            let wal = self.wal.as_ref().unwrap();
            let refs: Vec<&[u8]> = wal_payloads.iter().map(|v| v.as_slice()).collect();
            if wal.sync_mode().is_strict_sync() {
                if let Some(arm_fn) = arm {
                    for (idx, ev, _) in &wal_meta {
                        let ok_body = format!(
                            r#"{{"delivery_id":"{}","mode":"{}"}}"#,
                            ev.id, self.cfg.mode_label
                        );
                        resps[*idx].set_deferred_inline(202, ok_body.as_bytes());
                    }
                    let permit = arm_fn();
                    let gw = Arc::clone(self);
                    wal.submit_batch_callback(RecordType::Event, &refs, move |res| {
                        if res.is_err() {
                            gw.webhooks_rejected
                                .fetch_add(wal_meta.len() as i64, Ordering::Relaxed);
                            permit.complete(false);
                            return;
                        }
                        if let Some(ref w) = gw.wal {
                            for (_idx, ev, dedupe_key) in wal_meta {
                                if ev.filtered {
                                    let marker = json!({"id": ev.id, "reason": ev.filter_reason})
                                        .to_string();
                                    let _ =
                                        w.append_key(&ev.id, RecordType::Filtered, marker.as_bytes());
                                }
                                gw.finalize_accepted_event(ev, &routes, dedupe_key, now_unix);
                            }
                        }
                        permit.complete(true);
                    });
                    return;
                }
            }
            if wal.append_batch(RecordType::Event, &refs).is_err() {
                for (idx, _, _) in wal_meta {
                    self.webhooks_rejected.fetch_add(1, Ordering::Relaxed);
                    resps[idx].set_static(503, br#"{"error":"wal_durability_error"}"#);
                }
                return;
            }
            for (idx, ev, dedupe_key) in wal_meta {
                if ev.filtered {
                    let marker = json!({"id": ev.id, "reason": ev.filter_reason}).to_string();
                    let _ = wal.append_key(&ev.id, RecordType::Filtered, marker.as_bytes());
                }
                let id = ev.id.clone();
                self.finalize_accepted_event(ev, &routes, dedupe_key, now_unix);
                let ok_body = format!(
                    r#"{{"delivery_id":"{id}","mode":"{}"}}"#,
                    self.cfg.mode_label
                );
                resps[idx].set_inline(202, ok_body.as_bytes());
            }
        }
    }

    fn handle_bench_batch(
        self: &Arc<Self>,
        reqs: &[RequestView<'_>],
        resps: &mut [Response],
        now_unix: i64,
        arm: Option<&mut dyn FnMut() -> CommitPermit>,
    ) {
        let mut accepted = 0i64;
        let mut rejected = 0i64;
        let mut bytes_sum = 0i64;

        if self.wal.is_none() {
            for (i, req) in reqs.iter().enumerate() {
                if !verify_request_fast(&self.default_verifier, req, now_unix).valid {
                    rejected += 1;
                    resps[i].set_static(401, br#"{"error":"invalid_signature"}"#);
                    continue;
                }
                bytes_sum += req.body.len() as i64;
                accepted += 1;
                resps[i].set_static(202, br#"{"status":"accepted"}"#);
            }
        } else if reqs.len() <= 1024 {
            let mut wal_slices: [&[u8]; 1024] = [&[]; 1024];
            let mut wal_idxs: [usize; 1024] = [0; 1024];
            let mut wal_count = 0usize;

            for (i, req) in reqs.iter().enumerate() {
                if !verify_request_fast(&self.default_verifier, req, now_unix).valid {
                    rejected += 1;
                    resps[i].set_static(401, br#"{"error":"invalid_signature"}"#);
                    continue;
                }
                bytes_sum += req.body.len() as i64;
                wal_slices[wal_count] = req.body;
                wal_idxs[wal_count] = i;
                wal_count += 1;
            }
            if wal_count > 0 {
                let wal = self.wal.as_ref().unwrap();
                if wal.sync_mode().is_strict_sync() {
                    if let Some(arm_fn) = arm {
                        for &idx in &wal_idxs[..wal_count] {
                            resps[idx].set_deferred_static(202, br#"{"status":"accepted"}"#);
                        }
                        let permit = arm_fn();
                        let gw = Arc::clone(self);
                        let n_ok = wal_count as i64;
                        wal.submit_batch_callback(
                            RecordType::Event,
                            &wal_slices[..wal_count],
                            move |res| {
                                if res.is_ok() {
                                    gw.webhooks_accepted.fetch_add(n_ok, Ordering::Relaxed);
                                    permit.complete(true);
                                } else {
                                    gw.webhooks_rejected.fetch_add(n_ok, Ordering::Relaxed);
                                    permit.complete(false);
                                }
                            },
                        );
                        if rejected > 0 {
                            self.webhooks_rejected.fetch_add(rejected, Ordering::Relaxed);
                        }
                        if bytes_sum > 0 {
                            self.payload_bytes_total
                                .fetch_add(bytes_sum, Ordering::Relaxed);
                        }
                        return;
                    }
                }
                if wal
                    .append_batch(RecordType::Event, &wal_slices[..wal_count])
                    .is_ok()
                {
                    accepted += wal_count as i64;
                    for &idx in &wal_idxs[..wal_count] {
                        resps[idx].set_static(202, br#"{"status":"accepted"}"#);
                    }
                } else {
                    rejected += wal_count as i64;
                    for &idx in &wal_idxs[..wal_count] {
                        resps[idx].set_static(503, br#"{"error":"wal_durability_error"}"#);
                    }
                }
            }
        } else {
            let mut wal_slices: Vec<&[u8]> = Vec::with_capacity(reqs.len());
            let mut wal_idxs: Vec<usize> = Vec::with_capacity(reqs.len());
            for (i, req) in reqs.iter().enumerate() {
                if !verify_request_fast(&self.default_verifier, req, now_unix).valid {
                    rejected += 1;
                    resps[i].set_static(401, br#"{"error":"invalid_signature"}"#);
                    continue;
                }
                bytes_sum += req.body.len() as i64;
                wal_slices.push(req.body);
                wal_idxs.push(i);
            }
            if !wal_slices.is_empty() {
                let wal = self.wal.as_ref().unwrap();
                if wal.sync_mode().is_strict_sync() {
                    if let Some(arm_fn) = arm {
                        for &idx in &wal_idxs {
                            resps[idx].set_deferred_static(202, br#"{"status":"accepted"}"#);
                        }
                        let permit = arm_fn();
                        let gw = Arc::clone(self);
                        let n_ok = wal_slices.len() as i64;
                        wal.submit_batch_callback(RecordType::Event, &wal_slices, move |res| {
                            if res.is_ok() {
                                gw.webhooks_accepted.fetch_add(n_ok, Ordering::Relaxed);
                                permit.complete(true);
                            } else {
                                gw.webhooks_rejected.fetch_add(n_ok, Ordering::Relaxed);
                                permit.complete(false);
                            }
                        });
                        if rejected > 0 {
                            self.webhooks_rejected.fetch_add(rejected, Ordering::Relaxed);
                        }
                        if bytes_sum > 0 {
                            self.payload_bytes_total
                                .fetch_add(bytes_sum, Ordering::Relaxed);
                        }
                        return;
                    }
                }
                if wal.append_batch(RecordType::Event, &wal_slices).is_ok() {
                    accepted += wal_slices.len() as i64;
                    for idx in wal_idxs {
                        resps[idx].set_static(202, br#"{"status":"accepted"}"#);
                    }
                } else {
                    rejected += wal_slices.len() as i64;
                    for idx in wal_idxs {
                        resps[idx].set_static(503, br#"{"error":"wal_durability_error"}"#);
                    }
                }
            }
        }

        if accepted > 0 {
            self.webhooks_accepted.fetch_add(accepted, Ordering::Relaxed);
        }
        if rejected > 0 {
            self.webhooks_rejected.fetch_add(rejected, Ordering::Relaxed);
        }
        if bytes_sum > 0 {
            self.payload_bytes_total
                .fetch_add(bytes_sum, Ordering::Relaxed);
        }
    }

    fn finalize_accepted_event(
        &self,
        ev: CapturedEvent,
        routes: &HashMap<String, CompiledRoute>,
        dedupe_key: Option<String>,
        now_unix: i64,
    ) {
        if let Some(dk) = dedupe_key {
            self.dedupe.record(&ev.slug, &dk, &ev.id, now_unix);
        }
        self.payload_bytes_total
            .fetch_add(ev.payload_bytes as i64, Ordering::Relaxed);

        let is_filtered = ev.filtered;
        let slug = ev.slug.clone();
        let ev_id = ev.id.clone();

        if !self.cfg.disable_history {
            self.history.write().unwrap().push(ev.clone());
        }

        if is_filtered {
            self.webhooks_filtered.fetch_add(1, Ordering::Relaxed);
            if !self.cfg.quiet {
                println!(
                    "  {}  {:<4} {:<24}  \x1b[36mFILTERED\x1b[0m ({})  id={}",
                    Utc::now().format("%H:%M:%S"),
                    ev.method,
                    ev.path,
                    ev.filter_reason,
                    &ev_id[..ev_id.len().min(8)]
                );
            }
            return;
        }

        self.webhooks_accepted.fetch_add(1, Ordering::Relaxed);
        if !self.cfg.quiet {
            let tag = if ev.verify_reason == "unconfigured" {
                "\x1b[90mOPEN\x1b[0m"
            } else {
                "\x1b[32mVERIFIED\x1b[0m"
            };
            println!(
                "  {}  {:<4} {:<24}  {}  {}B  id={}",
                Utc::now().format("%H:%M:%S"),
                ev.method,
                ev.path,
                tag,
                ev.payload_bytes,
                &ev_id[..ev_id.len().min(8)]
            );
        }

        let (targets, signer, transform, prov, custom_hdrs, breaker, max_retries, timeout_ms) =
            self.resolve_delivery_params(routes, &slug);
        if !targets.is_empty() {
            self.jobs.push(DeliveryJob {
                event_id: ev_id,
                ev,
                targets,
                signer,
                transform,
                provider: prov,
                custom_headers: custom_hdrs,
                breaker,
                max_retries,
                timeout_ms,
                is_replay: false,
            });
        }
    }

    fn deliver_job(&self, job: DeliveryJob) {
        let max_attempts = (1 + job.max_retries).max(1);
        let mut all_ok = true;
        let mut last_fail: Option<Attempt> = None;

        for target_url in &job.targets {
            let mut delivered = false;
            for attempt_idx in 0..max_attempts {
                if !job.breaker.allow() {
                    let res = Attempt {
                        id: fast_random_hex(12),
                        target_url: target_url.clone(),
                        status: "FAILED".into(),
                        status_code: 0,
                        latency_ms: 0,
                        response_body: String::new(),
                        error: format!("circuit breaker open for slug {}", job.ev.slug),
                        is_replay: job.is_replay,
                        at: Utc::now().to_rfc3339(),
                    };
                    self.record_attempt(&job.event_id, res.clone());
                    self.deliveries_failed.fetch_add(1, Ordering::Relaxed);
                    last_fail = Some(res);
                    break;
                }

                let res = self.forward_one(
                    &job.ev,
                    target_url,
                    &job.signer,
                    job.transform.as_ref(),
                    job.provider,
                    &job.custom_headers,
                    job.timeout_ms,
                    job.is_replay,
                );
                self.record_attempt(&job.event_id, res.clone());
                if res.status == "SUCCESS" {
                    job.breaker.record_success();
                    self.deliveries_success.fetch_add(1, Ordering::Relaxed);
                    delivered = true;
                    break;
                }

                self.deliveries_failed.fetch_add(1, Ordering::Relaxed);
                let tripped = job.breaker.record_failure();
                if tripped {
                    self.send_alert_async(
                        &format!("cb:{}", job.ev.slug),
                        &format!("Circuit Breaker OPEN for /i/{}", job.ev.slug),
                        &format!(
                            "Target {} failed consecutively (status={} err={})",
                            target_url, res.status_code, res.error
                        ),
                    );
                }
                last_fail = Some(res);
                if attempt_idx + 1 == max_attempts {
                    break;
                }
                let backoff_sec = (1u64 << attempt_idx).min(8);
                thread::sleep(Duration::from_secs(backoff_sec));
            }

            if !delivered {
                all_ok = false;
                self.deliveries_dlq.fetch_add(1, Ordering::Relaxed);
                let lf = last_fail.as_ref();
                let mut hist = self.history.write().unwrap();
                let ev_snap = if let Some(ev) = hist.events.get_mut(&job.event_id) {
                    ev.delivery_state = "DLQ".into();
                    ev.clone()
                } else {
                    let mut c = job.ev.clone();
                    c.delivery_state = "DLQ".into();
                    c
                };
                let diag = diagnose_failure(
                    &ev_snap.id,
                    &ev_snap.slug,
                    target_url,
                    lf.map(|a| a.status_code).unwrap_or(0),
                    lf.map(|a| a.error.as_str()).unwrap_or(""),
                    lf.map(|a| a.response_body.as_str()).unwrap_or(""),
                    ev_snap.attempts.len(),
                );
                hist.dlq.insert(
                    job.event_id.clone(),
                    DlqEntry {
                        event: ev_snap,
                        diagnosis: diag.clone(),
                        entered_at: Utc::now().to_rfc3339(),
                    },
                );
                drop(hist);

                if let Some(ref w) = self.wal {
                    let marker = json!({
                        "id": job.event_id,
                        "event_id": job.event_id,
                        "slug": job.ev.slug,
                        "target_url": target_url,
                        "status_code": lf.map(|a| a.status_code).unwrap_or(0),
                        "error": lf.map(|a| a.error.as_str()).unwrap_or(""),
                        "failed_at": Utc::now().to_rfc3339(),
                    })
                    .to_string();
                    let _ = w.append_key(&job.event_id, RecordType::Dlq, marker.as_bytes());
                }

                self.send_alert_async(
                    &format!("dlq:{}", job.ev.slug),
                    &format!("Webhook entered DLQ on /i/{}", job.ev.slug),
                    &format!("Event {} -> {} ({})", job.event_id, target_url, diag.summary),
                );
            }
        }

        if all_ok {
            {
                let mut hist = self.history.write().unwrap();
                if let Some(ev) = hist.events.get_mut(&job.event_id) {
                    ev.delivery_state = "DELIVERED".into();
                }
                hist.dlq.remove(&job.event_id);
            }
            if let Some(ref w) = self.wal {
                let marker = json!({
                    "id": job.event_id,
                    "delivered_at": Utc::now().to_rfc3339(),
                })
                .to_string();
                let _ = w.append_key(&job.event_id, RecordType::Delivered, marker.as_bytes());
            }
        }
    }

    fn record_attempt(&self, event_id: &str, attempt: Attempt) {
        if !self.cfg.disable_history {
            let mut hist = self.history.write().unwrap();
            if let Some(ev) = hist.events.get_mut(event_id) {
                ev.attempts.push(attempt.clone());
            }
        }
        if !self.cfg.quiet {
            let color = if attempt.status == "SUCCESS" {
                "\x1b[32m"
            } else {
                "\x1b[31m"
            };
            let tag = if attempt.is_replay { " [REPLAY]" } else { "" };
            println!(
                "            -> {}  {}{} {}\x1b[0m ({}ms){}",
                attempt.target_url, color, attempt.status, attempt.status_code, attempt.latency_ms, tag
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn forward_one(
        &self,
        ev: &CapturedEvent,
        target_url: &str,
        signer: &OutboundSigner,
        transform: Option<&TransformRules>,
        provider: Provider,
        custom_headers: &BTreeMap<String, String>,
        timeout_ms: u64,
        is_replay: bool,
    ) -> Attempt {
        let delivery_id = fast_random_hex(12);
        let allow_local = !self.cfg.strict_ssrf;
        if let Err(err) = validate_outbound_url(target_url, allow_local) {
            return Attempt {
                id: delivery_id,
                target_url: target_url.to_owned(),
                status: "FAILED".into(),
                status_code: 0,
                latency_ms: 0,
                response_body: String::new(),
                error: err,
                is_replay,
                at: Utc::now().to_rfc3339(),
            };
        }

        // DNS-rebinding SSRF check before opening the TCP socket.
        if !allow_local {
            if let Some((host, port)) = extract_host_port(target_url) {
                if let Err(err) = resolve_and_check_addr(&host, port, false) {
                    return Attempt {
                        id: delivery_id,
                        target_url: target_url.to_owned(),
                        status: "FAILED".into(),
                        status_code: 0,
                        latency_ms: 0,
                        response_body: String::new(),
                        error: err,
                        is_replay,
                        at: Utc::now().to_rfc3339(),
                    };
                }
            }
        }

        let outbound_payload = match transform {
            Some(tr) if !tr.is_empty() => tr.apply(
                ev.payload.as_bytes(),
                &TransformContext {
                    slug: &ev.slug,
                    event_id: &ev.id,
                    provider: provider.as_str(),
                },
            ),
            _ => ev.payload.as_bytes().to_vec(),
        };

        let mut req = self.agent.request(&ev.method, target_url);
        if (500..=30_000).contains(&timeout_ms) {
            req = req.timeout(Duration::from_millis(timeout_ms));
        }

        for (k, vals) in &ev.headers {
            let lk = k.to_ascii_lowercase();
            if lk == "host" || lk == "content-length" || lk == "connection" {
                continue;
            }
            for v in vals {
                req = req.set(k, v);
            }
        }
        for (k, v) in custom_headers {
            if !k.trim().is_empty() {
                req = req.set(k, v);
            }
        }
        req = req
            .set("X-Hookguard-Delivery", &delivery_id)
            .set("X-Hookguard-Event", &ev.id);
        if is_replay {
            req = req.set("X-Hookguard-Replay", "true");
        }
        if signer.enabled() {
            if let Some(hdrs) = signer.sign_headers(&delivery_id, &outbound_payload, now_unix_secs())
            {
                for (k, v) in hdrs {
                    req = req.set(&k, &v);
                }
            }
        }

        let t0 = Instant::now();
        let result = if ev.method == "GET" || ev.method == "HEAD" {
            req.call()
        } else {
            req.send_bytes(&outbound_payload)
        };
        let latency_ms = t0.elapsed().as_millis() as u64;

        match result {
            Ok(resp) => {
                let code = resp.status();
                let body = resp.into_string().unwrap_or_default();
                let truncated: String = body.chars().take(2048).collect();
                Attempt {
                    id: delivery_id,
                    target_url: target_url.to_owned(),
                    status: if (200..300).contains(&code) {
                        "SUCCESS".into()
                    } else {
                        "FAILED".into()
                    },
                    status_code: code,
                    latency_ms,
                    response_body: truncated,
                    error: String::new(),
                    is_replay,
                    at: Utc::now().to_rfc3339(),
                }
            }
            Err(ureq::Error::Status(code, resp)) => {
                let body = resp.into_string().unwrap_or_default();
                let truncated: String = body.chars().take(2048).collect();
                Attempt {
                    id: delivery_id,
                    target_url: target_url.to_owned(),
                    status: "FAILED".into(),
                    status_code: code,
                    latency_ms,
                    response_body: truncated,
                    error: format!("HTTP {code}"),
                    is_replay,
                    at: Utc::now().to_rfc3339(),
                }
            }
            Err(e) => Attempt {
                id: delivery_id,
                target_url: target_url.to_owned(),
                status: "FAILED".into(),
                status_code: 0,
                latency_ms,
                response_body: String::new(),
                error: e.to_string(),
                is_replay,
                at: Utc::now().to_rfc3339(),
            },
        }
    }

    fn send_alert_async(&self, key: &str, title: &str, detail: &str) {
        if self.cfg.alert_webhook_url.trim().is_empty() {
            return;
        }
        {
            let mut cd = self.alert_cooldown.lock().unwrap();
            let now = Instant::now();
            if let Some(&last) = cd.get(key) {
                if now.saturating_duration_since(last) < Duration::from_secs(60) {
                    return;
                }
            }
            cd.insert(key.to_owned(), now);
        }
        let url = self.cfg.alert_webhook_url.clone();
        let allow_local = !self.cfg.strict_ssrf;
        let title = title.to_owned();
        let detail = detail.to_owned();
        let agent = self.agent.clone();
        thread::spawn(move || {
            if validate_outbound_url(&url, allow_local).is_err() {
                return;
            }
            let lower = url.to_ascii_lowercase();
            let body = if lower.contains("discord.com/api/webhooks") {
                json!({"content": format!("**[HookGuard Alert]** {title} — {detail}")})
            } else if lower.contains("events.pagerduty.com") {
                json!({
                    "event_action": "trigger",
                    "payload": {"summary": format!("{title}: {detail}"), "source": "hookguard-rust", "severity": "error"}
                })
            } else {
                json!({"text": format!("*[HookGuard Alert]* {title}\n{detail}"), "title": title, "detail": detail})
            };
            let _ = agent.post(&url).send_json(body);
        });
    }

    fn replay_event(&self, event_id: &str, override_payload: Option<String>, override_target: Option<String>) -> Option<Vec<Attempt>> {
        let base_ev = {
            let hist = self.history.read().unwrap();
            hist.events
                .get(event_id)
                .cloned()
                .or_else(|| hist.dlq.get(event_id).map(|d| d.event.clone()))
        }?;

        let mut ev = base_ev.clone();
        if let Some(p) = override_payload {
            ev.payload_bytes = p.len();
            ev.payload = p;
        }
        let routes = self.routes.read().unwrap().clone();
        let (mut targets, signer, transform, prov, custom_hdrs, breaker, _, timeout_ms) =
            self.resolve_delivery_params(&routes, &ev.slug);
        if let Some(t) = override_target {
            if !t.trim().is_empty() {
                targets = vec![t.trim().to_owned()];
            }
        }

        let mut results = Vec::with_capacity(targets.len());
        let mut all_ok = !targets.is_empty();
        for t in targets {
            let res = self.forward_one(
                &ev,
                &t,
                &signer,
                transform.as_ref(),
                prov,
                &custom_hdrs,
                timeout_ms,
                true,
            );
            self.record_attempt(event_id, res.clone());
            if res.status == "SUCCESS" {
                breaker.record_success();
                self.deliveries_success.fetch_add(1, Ordering::Relaxed);
            } else {
                all_ok = false;
                self.deliveries_failed.fetch_add(1, Ordering::Relaxed);
            }
            results.push(res);
        }
        if all_ok {
            let mut hist = self.history.write().unwrap();
            if let Some(e) = hist.events.get_mut(event_id) {
                e.delivery_state = "DELIVERED".into();
            }
            hist.dlq.remove(event_id);
            if let Some(ref w) = self.wal {
                let m = json!({"id": event_id, "replayed_at": Utc::now().to_rfc3339()}).to_string();
                let _ = w.append_key(event_id, RecordType::Delivered, m.as_bytes());
            }
        }
        Some(results)
    }

    fn render_metrics(&self) -> String {
        let mut s = String::with_capacity(1536);
        s.push_str("# HELP hookguard_standalone_webhooks_total Total inbound webhooks by outcome.\n");
        s.push_str("# TYPE hookguard_standalone_webhooks_total counter\n");
        s.push_str(&format!(
            "hookguard_standalone_webhooks_total{{outcome=\"accepted\"}} {}\n",
            self.webhooks_accepted.load(Ordering::Relaxed)
        ));
        s.push_str(&format!(
            "hookguard_standalone_webhooks_total{{outcome=\"rejected\"}} {}\n",
            self.webhooks_rejected.load(Ordering::Relaxed)
        ));
        s.push_str(&format!(
            "hookguard_standalone_webhooks_total{{outcome=\"rate_limited\"}} {}\n",
            self.webhooks_rate_limited.load(Ordering::Relaxed)
        ));
        s.push_str(&format!(
            "hookguard_standalone_webhooks_total{{outcome=\"deduplicated\"}} {}\n",
            self.webhooks_deduplicated.load(Ordering::Relaxed)
        ));
        s.push_str(&format!(
            "hookguard_standalone_webhooks_total{{outcome=\"filtered\"}} {}\n",
            self.webhooks_filtered.load(Ordering::Relaxed)
        ));
        s.push_str("# HELP hookguard_standalone_deliveries_total Total outbound deliveries by outcome.\n");
        s.push_str("# TYPE hookguard_standalone_deliveries_total counter\n");
        s.push_str(&format!(
            "hookguard_standalone_deliveries_total{{outcome=\"success\"}} {}\n",
            self.deliveries_success.load(Ordering::Relaxed)
        ));
        s.push_str(&format!(
            "hookguard_standalone_deliveries_total{{outcome=\"failed\"}} {}\n",
            self.deliveries_failed.load(Ordering::Relaxed)
        ));
        s.push_str(&format!(
            "hookguard_standalone_deliveries_total{{outcome=\"dlq\"}} {}\n",
            self.deliveries_dlq.load(Ordering::Relaxed)
        ));
        s.push_str(&format!(
            "hookguard_standalone_payload_bytes_total {}\n",
            self.payload_bytes_total.load(Ordering::Relaxed)
        ));
        s.push_str(&format!(
            "hookguard_standalone_recovered_pending_total {}\n",
            self.recovered_pending.load(Ordering::Relaxed)
        ));
        if let Some(st) = self.wal_stats() {
            s.push_str(&format!("hookguard_standalone_wal_records_total {}\n", st.records_written));
            s.push_str(&format!("hookguard_standalone_wal_fsync_total {}\n", st.fsync_count));
            s.push_str(&format!("hookguard_standalone_wal_avg_batch_size {:.2}\n", st.avg_batch_size));
            s.push_str(&format!("hookguard_standalone_wal_last_fsync_micros {}\n", st.last_fsync_micros));
            s.push_str(&format!("hookguard_standalone_wal_shards {}\n", st.shards));
        }
        s
    }

    fn handle_ui_request(&self, req: &RequestView<'_>, resp: &mut Response) {
        let path = req.path_str();
        let method = std::str::from_utf8(req.method).unwrap_or("GET");

        match (method, path) {
            ("GET", "/") => {
                resp.set_dynamic(200, "text/html; charset=utf-8", INSPECTOR_HTML.as_bytes().to_vec());
            }
            ("GET", "/metrics") => {
                resp.set_dynamic(
                    200,
                    "text/plain; version=0.0.4; charset=utf-8",
                    self.render_metrics().into_bytes(),
                );
            }
            ("GET", "/api/config") => {
                let body = json!({
                    "ingress_port": self.cfg.ingress_port,
                    "ui_port": self.cfg.ui_port,
                    "forward_urls": self.cfg.forward_urls,
                    "provider": self.cfg.provider.as_str(),
                    "outbound_signed": self.default_signer.enabled(),
                    "mode": self.cfg.mode_label,
                    "engine": "rust-zero-gc",
                    "wal_enabled": self.wal.is_some(),
                    "wal_stats": self.wal_stats(),
                    "strict_ssrf": self.cfg.strict_ssrf,
                    "hot_reload_ready": self.cfg.config_path.is_some(),
                    "recovered_pending": self.recovered_pending.load(Ordering::Relaxed),
                });
                resp.set_dynamic(200, "application/json", serde_json::to_vec(&body).unwrap());
            }
            ("GET", "/api/stats") => {
                let (dlq_depth, ring_events) = {
                    let h = self.history.read().unwrap();
                    (h.dlq.len(), h.ring.len())
                };
                let body = json!({
                    "mode": self.cfg.mode_label,
                    "engine": "rust-zero-gc",
                    "uptime_sec": self.started_at.elapsed().as_secs(),
                    "webhooks_accepted": self.webhooks_accepted.load(Ordering::Relaxed),
                    "webhooks_rejected": self.webhooks_rejected.load(Ordering::Relaxed),
                    "webhooks_rate_limited": self.webhooks_rate_limited.load(Ordering::Relaxed),
                    "webhooks_deduplicated": self.webhooks_deduplicated.load(Ordering::Relaxed),
                    "webhooks_filtered": self.webhooks_filtered.load(Ordering::Relaxed),
                    "deliveries_success": self.deliveries_success.load(Ordering::Relaxed),
                    "deliveries_failed": self.deliveries_failed.load(Ordering::Relaxed),
                    "deliveries_dlq": self.deliveries_dlq.load(Ordering::Relaxed),
                    "dlq_depth": dlq_depth,
                    "ring_events": ring_events,
                    "queue_depth": self.jobs.len(),
                    "payload_bytes_total": self.payload_bytes_total.load(Ordering::Relaxed),
                    "recovered_pending": self.recovered_pending.load(Ordering::Relaxed),
                    "config_reloads": self.config_reloads.load(Ordering::Relaxed),
                    "strict_ssrf": self.cfg.strict_ssrf,
                    "wal": self.wal_stats(),
                });
                resp.set_dynamic(200, "application/json", serde_json::to_vec(&body).unwrap());
            }
            ("GET", "/api/routes") => {
                let routes = self.routes.read().unwrap().clone();
                let mut list: Vec<Value> = routes
                    .values()
                    .map(|r| {
                        let cb: CircuitSnapshot = r.breaker.snapshot();
                        json!({
                            "slug": r.policy.slug,
                            "provider": r.policy.provider.as_str(),
                            "targets": r.policy.targets,
                            "active": r.policy.active,
                            "has_secret": r.verifier.has_secret(),
                            "outbound_signed": r.outbound_signer.enabled(),
                            "dedupe_window_sec": r.policy.dedupe_window_sec,
                            "rate_limit_per_sec": r.policy.rate_limit_per_sec,
                            "filter_rules": r.policy.filter_rules,
                            "has_transform": r.policy.transform_rules.as_ref().map(|t| !t.is_empty()).unwrap_or(false),
                            "circuit": cb,
                        })
                    })
                    .collect();
                list.sort_by(|a, b| a["slug"].as_str().cmp(&b["slug"].as_str()));
                let body = json!({
                    "routes": list,
                    "default_targets": self.cfg.forward_urls,
                    "default_provider": self.cfg.provider.as_str(),
                    "hot_reload_ready": self.cfg.config_path.is_some(),
                });
                resp.set_dynamic(200, "application/json", serde_json::to_vec(&body).unwrap());
            }
            ("GET", "/api/events") => {
                let snap = self.history.read().unwrap().snapshot();
                resp.set_dynamic(200, "application/json", serde_json::to_vec(&snap).unwrap());
            }
            ("DELETE", "/api/events") => {
                let mut h = self.history.write().unwrap();
                h.ring.clear();
                h.events.clear();
                resp.set_static(204, b"");
            }
            ("GET", "/api/dlq") => {
                let mut items: Vec<DlqEntry> = self
                    .history
                    .read()
                    .unwrap()
                    .dlq
                    .values()
                    .cloned()
                    .collect();
                items.sort_by(|a, b| b.entered_at.cmp(&a.entered_at));
                resp.set_dynamic(200, "application/json", serde_json::to_vec(&items).unwrap());
            }
            ("POST", "/api/dlq/replay-all") => {
                let ids: Vec<String> = self.history.read().unwrap().dlq.keys().cloned().collect();
                let mut succeeded = 0usize;
                let mut failed = 0usize;
                for id in &ids {
                    if let Some(attempts) = self.replay_event(id, None, None) {
                        if !attempts.is_empty() && attempts.iter().all(|a| a.status == "SUCCESS") {
                            succeeded += 1;
                        } else {
                            failed += 1;
                        }
                    }
                }
                let body = json!({"total": ids.len(), "succeeded": succeeded, "failed": failed});
                resp.set_dynamic(200, "application/json", serde_json::to_vec(&body).unwrap());
            }
            ("POST", "/api/reload") => match self.reload_config() {
                Ok(n) => {
                    let body = json!({
                        "status": "reloaded",
                        "endpoints_loaded": n,
                        "reload_count": self.config_reloads.load(Ordering::Relaxed),
                    });
                    resp.set_dynamic(200, "application/json", serde_json::to_vec(&body).unwrap());
                }
                Err(e) => {
                    let body = json!({"error": e});
                    resp.set_dynamic(400, "application/json", serde_json::to_vec(&body).unwrap());
                }
            },
            ("POST", "/api/simulate") => {
                #[derive(Deserialize)]
                struct SimReq {
                    #[serde(default)]
                    rules: FilterRules,
                    #[serde(default)]
                    transform: Option<TransformRules>,
                    #[serde(default)]
                    payload: Value,
                }
                match serde_json::from_slice::<SimReq>(req.body) {
                    Ok(sim) => {
                        let raw_payload = serde_json::to_vec(&sim.payload).unwrap_or_default();
                        let compiled = sim.rules.compile();
                        let t0 = Instant::now();
                        let (matched, reason) = compiled.evaluate("", &raw_payload);
                        let filter_ns = t0.elapsed().as_nanos() as u64;
                        let transformed = sim.transform.as_ref().filter(|t| !t.is_empty()).map(|t| {
                            let out = t.apply(
                                &raw_payload,
                                &TransformContext {
                                    slug: "simulator",
                                    event_id: "evt_sim",
                                    provider: self.cfg.provider.as_str(),
                                },
                            );
                            serde_json::from_slice::<Value>(&out)
                                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&out).into()))
                        });
                        let body = json!({
                            "matched": matched,
                            "outcome": if matched { "DELIVER" } else { "FILTERED" },
                            "reason": reason,
                            "duration_ns": filter_ns,
                            "transformed_payload": transformed,
                        });
                        resp.set_dynamic(200, "application/json", serde_json::to_vec(&body).unwrap());
                    }
                    Err(e) => {
                        let body = json!({"error": format!("invalid simulation JSON: {e}")});
                        resp.set_dynamic(400, "application/json", serde_json::to_vec(&body).unwrap());
                    }
                }
            }
            ("POST", p) if p.starts_with("/api/events/") && p.ends_with("/replay") => {
                let id = &p["/api/events/".len()..p.len() - "/replay".len()];
                #[derive(Deserialize, Default)]
                struct ReplayBody {
                    payload: Option<String>,
                    target_url: Option<String>,
                }
                let opts: ReplayBody = if req.body.is_empty() {
                    ReplayBody::default()
                } else {
                    serde_json::from_slice(req.body).unwrap_or_default()
                };
                match self.replay_event(id, opts.payload, opts.target_url) {
                    Some(attempts) => {
                        let body = json!({"event_id": id, "attempts": attempts});
                        resp.set_dynamic(200, "application/json", serde_json::to_vec(&body).unwrap());
                    }
                    None => resp.set_static(404, br#"{"error":"event_not_found"}"#),
                }
            }
            ("POST", p) if p.starts_with("/api/dlq/") && p.ends_with("/replay") => {
                let id = &p["/api/dlq/".len()..p.len() - "/replay".len()];
                match self.replay_event(id, None, None) {
                    Some(attempts) => {
                        let body = json!({"event_id": id, "attempts": attempts});
                        resp.set_dynamic(200, "application/json", serde_json::to_vec(&body).unwrap());
                    }
                    None => resp.set_static(404, br#"{"error":"dlq_event_not_found"}"#),
                }
            }
            ("POST", p) if p.starts_with("/api/dlq/") && p.ends_with("/diagnose") => {
                let id = &p["/api/dlq/".len()..p.len() - "/diagnose".len()];
                let diag = {
                    let h = self.history.read().unwrap();
                    h.dlq.get(id).map(|d| d.diagnosis.clone()).or_else(|| {
                        h.events.get(id).map(|ev| {
                            let last = ev.attempts.last();
                            diagnose_failure(
                                &ev.id,
                                &ev.slug,
                                last.map(|a| a.target_url.as_str()).unwrap_or(""),
                                last.map(|a| a.status_code).unwrap_or(0),
                                last.map(|a| a.error.as_str()).unwrap_or(""),
                                last.map(|a| a.response_body.as_str()).unwrap_or(""),
                                ev.attempts.len(),
                            )
                        })
                    })
                };
                match diag {
                    Some(d) => resp.set_dynamic(200, "application/json", serde_json::to_vec(&d).unwrap()),
                    None => resp.set_static(404, br#"{"error":"dlq_event_not_found"}"#),
                }
            }
            _ => resp.set_static(404, br#"{"error":"not_found"}"#),
        }
    }
}

fn compile_routes(
    cfg: &GatewayConfig,
    default_verifier: &Verifier,
    default_signer: &OutboundSigner,
    default_filter: &Option<CompiledFilter>,
) -> HashMap<String, CompiledRoute> {
    let mut map = HashMap::new();
    for (slug, targets) in &cfg.simple_routes {
        map.insert(
            slug.clone(),
            CompiledRoute {
                policy: RoutePolicy {
                    slug: slug.clone(),
                    targets: targets.clone(),
                    provider: cfg.provider,
                    secret: cfg.ingress_secret.clone(),
                    outbound_secret: cfg.outbound_secret.clone(),
                    dedupe_window_sec: cfg.dedupe_window_sec,
                    filter_rules: None,
                    transform_rules: None,
                    custom_headers: BTreeMap::new(),
                    rate_limit_per_sec: 0.0,
                    rate_limit_burst: 0,
                    cb_threshold: 5,
                    cb_cooldown_sec: 30,
                    max_retries: cfg.max_retries,
                    timeout_ms: 0,
                    active: true,
                },
                verifier: default_verifier.clone(),
                outbound_signer: default_signer.clone(),
                filter: default_filter.clone(),
                limiter: None,
                breaker: Arc::new(CircuitBreaker::new(5, Duration::from_secs(30))),
            },
        );
    }
    for (slug, pol) in &cfg.route_policies {
        let verifier = Verifier::new(pol.provider, &pol.secret, cfg.tolerance_sec);
        let signer = if !pol.outbound_secret.trim().is_empty() {
            OutboundSigner::new(&pol.outbound_secret)
        } else {
            default_signer.clone()
        };
        let filter = pol
            .filter_rules
            .as_ref()
            .filter(|f| !f.is_empty())
            .map(|f| f.compile());
        let limiter = TokenBucket::new(pol.rate_limit_per_sec, pol.rate_limit_burst);
        let breaker = Arc::new(CircuitBreaker::new(
            pol.cb_threshold,
            Duration::from_secs(pol.cb_cooldown_sec),
        ));
        map.insert(
            slug.clone(),
            CompiledRoute {
                policy: pol.clone(),
                verifier,
                outbound_signer: signer,
                filter,
                limiter,
                breaker,
            },
        );
    }
    map
}

fn extract_slug(path: &str) -> &str {
    if let Some(rest) = path.strip_prefix("/i/") {
        rest.split('/').next().unwrap_or("")
    } else {
        ""
    }
}

fn extract_dedupe_key_fast(req: &RequestView<'_>) -> Option<String> {
    for k in DEDUPE_HEADER_KEYS {
        let v = req.header_str(k).trim();
        if !v.is_empty() {
            return Some(v.to_owned());
        }
    }
    scan_body_dedupe_key(req.body).map(|s| s.to_owned())
}

fn extract_event_type_hdr_fast<'a>(req: &RequestView<'a>) -> &'a str {
    for k in EVENT_TYPE_HEADERS {
        let v = req.header_str(k).trim();
        if !v.is_empty() {
            return v;
        }
    }
    ""
}

fn make_captured_event(
    req: &RequestView<'_>,
    slug: &str,
    vr: &VerifyResult,
    filtered: bool,
    filter_reason: String,
) -> CapturedEvent {
    let mut id_buf = [0u8; 24];
    let n = fast_random_hex_into(&mut id_buf, 12);
    let id = std::str::from_utf8(&id_buf[..n]).unwrap_or("evt").to_owned();
    let mut full_path = String::from_utf8_lossy(req.path).into_owned();
    if !req.query.is_empty() {
        full_path.push('?');
        full_path.push_str(&String::from_utf8_lossy(req.query));
    }
    CapturedEvent {
        id,
        method: String::from_utf8_lossy(req.method).into_owned(),
        path: full_path,
        slug: slug.to_owned(),
        headers: req.clone_headers_map(),
        payload: String::from_utf8_lossy(req.body).into_owned(),
        payload_bytes: req.body.len(),
        verified: vr.valid,
        verify_reason: vr.reason.to_owned(),
        verify_details: vr.details.to_owned(),
        filtered,
        filter_reason,
        delivery_state: "PENDING".into(),
        received_at: Utc::now().to_rfc3339(),
        attempts: Vec::new(),
    }
}

fn extract_host_port(raw_url: &str) -> Option<(String, u16)> {
    let (default_port, rest) = if let Some(r) = raw_url.strip_prefix("https://") {
        (443u16, r)
    } else if let Some(r) = raw_url.strip_prefix("http://") {
        (80u16, r)
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    if let Some(stripped) = host_port.strip_prefix('[') {
        let end = stripped.find(']')?;
        let host = stripped[..end].to_owned();
        let port = stripped[end + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        Some((host, port))
    } else if let Some((h, p)) = host_port.rsplit_once(':') {
        Some((h.to_owned(), p.parse::<u16>().unwrap_or(default_port)))
    } else {
        Some((host_port.to_owned(), default_port))
    }
}

pub fn decode_wal_key(raw: &str) -> Result<Option<[u8; 32]>, String> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    use base64::Engine;

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() == 64 {
        if let Ok(b) = hex::decode(trimmed) {
            if b.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&b);
                return Ok(Some(arr));
            }
        }
    }
    if let Ok(b) = STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
    {
        if b.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&b);
            return Ok(Some(arr));
        }
    }
    if trimmed.len() == 32 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(trimmed.as_bytes());
        return Ok(Some(arr));
    }
    Err("encryption key must be 32 raw bytes, 64 hex chars, or 44-char base64".into())
}
