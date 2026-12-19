use crate::tls::{build_outbound_agent, OutboundTransportConfig, OutboundTransportSummary};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Utc;
use hookguard_core::cluster::{
    ClusterConfig, ClusterCoordinator, ClusterEventEnvelope, ClusterRole, NodeHeartbeat,
};
use hookguard_core::crypto::{OutboundSigner, Provider, Verifier, VerifyResult};
use hookguard_core::filter::{CompiledFilter, FilterRules, EVENT_TYPE_HEADERS};
use hookguard_core::guard::{
    diagnose_failure, scan_body_dedupe_key, CircuitBreaker, CircuitSnapshot, ConcurrencyCap,
    DedupeCache, DlqDiagnosis, TokenBucket, DEDUPE_HEADER_KEYS,
};
use hookguard_core::otel::{OtlpTracer, TraceContext};
use hookguard_core::portal::{PortalClaims, PortalTokenSigner};
use hookguard_core::sinks::{
    build_azure_servicebus_request, build_gcp_pubsub_request, build_signed_eventbridge_request,
    build_signed_sqs_request, deliver_file_ndjson, deliver_kafka, deliver_nats, deliver_rabbitmq,
    deliver_redis_stream, format_discord_sink_body, format_slack_sink_body, validate_sink_target,
    SignedHttpSinkRequest, SinkKind,
};
use hookguard_core::ssrf::{resolve_and_check_addr, validate_outbound_url};
use hookguard_core::transform::{TransformContext, TransformRules};
use hookguard_core::wal::{RecordType, ShardedWal, SyncMode, WalOptions, WalStats};
use hookguard_core::{fast_random_hex, fast_random_hex_into, now_unix_nanos, now_unix_secs};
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
const PORTAL_HTML: &str = include_str!("portal.html");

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
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub direction: String,
    #[serde(default)]
    pub delivery_rate_per_sec: f64,
    #[serde(default)]
    pub max_in_flight: usize,
    #[serde(default)]
    pub auto_disable_after: usize,
    #[serde(default)]
    pub retry_strategy: String,
    #[serde(default)]
    pub retry_base_delay_ms: u64,
}

#[derive(Debug, Clone)]
pub struct RoutePolicy {
    pub slug: String,
    pub tenant_id: String,
    pub direction: String,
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
    pub delivery_rate_per_sec: f64,
    pub max_in_flight: usize,
    pub auto_disable_after: usize,
    pub retry_strategy: String,
    pub retry_base_delay_ms: u64,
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
    pacer: Option<Arc<TokenBucket>>,
    concurrency: Option<Arc<ConcurrencyCap>>,
    breaker: Arc<CircuitBreaker>,
    auto_disabled: Arc<AtomicBool>,
    consecutive_dlq: Arc<AtomicI64>,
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
    pub otlp_endpoint: String,
    pub publish_api_key: String,
    pub portal_secret: String,
    pub portal_admin_key: String,
    pub wal_dir: Option<PathBuf>,
    pub wal_sync_mode: SyncMode,
    pub wal_shards: usize,
    pub wal_encryption_key: Option<[u8; 32]>,
    pub transport: OutboundTransportConfig,
    pub cluster_redis_url: String,
    pub cluster_node_id: String,
    pub cluster_role: ClusterRole,
    pub cluster_claim_idle_ms: u64,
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
            otlp_endpoint: String::new(),
            publish_api_key: String::new(),
            portal_secret: String::new(),
            portal_admin_key: String::new(),
            wal_dir: None,
            wal_sync_mode: SyncMode::GroupCommit,
            wal_shards: 0,
            wal_encryption_key: None,
            transport: OutboundTransportConfig::default(),
            cluster_redis_url: String::new(),
            cluster_node_id: String::new(),
            cluster_role: ClusterRole::All,
            cluster_claim_idle_ms: 30_000,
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
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub event_type: String,
    #[serde(default)]
    pub direction: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub traceparent: String,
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

struct DeliveryParams {
    targets: Vec<String>,
    signer: OutboundSigner,
    transform: Option<TransformRules>,
    provider: Provider,
    custom_headers: BTreeMap<String, String>,
    breaker: Arc<CircuitBreaker>,
    pacer: Option<Arc<TokenBucket>>,
    concurrency: Option<Arc<ConcurrencyCap>>,
    auto_disabled: Option<Arc<AtomicBool>>,
    consecutive_dlq: Option<Arc<AtomicI64>>,
    auto_disable_after: usize,
    retry_strategy: String,
    retry_base_delay_ms: u64,
    max_retries: usize,
    timeout_ms: u64,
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
    pacer: Option<Arc<TokenBucket>>,
    concurrency: Option<Arc<ConcurrencyCap>>,
    auto_disabled: Option<Arc<AtomicBool>>,
    consecutive_dlq: Option<Arc<AtomicI64>>,
    auto_disable_after: usize,
    retry_strategy: String,
    retry_base_delay_ms: u64,
    max_retries: usize,
    timeout_ms: u64,
    is_replay: bool,
    cluster_stream_id: Option<String>,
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

#[derive(Default)]
struct SinkCounters {
    http: AtomicI64,
    redis_stream: AtomicI64,
    nats: AtomicI64,
    kafka: AtomicI64,
    rabbitmq: AtomicI64,
    aws_sqs: AtomicI64,
    aws_eventbridge: AtomicI64,
    gcp_pubsub: AtomicI64,
    azure_servicebus: AtomicI64,
    file_ndjson: AtomicI64,
    slack: AtomicI64,
    discord: AtomicI64,
}

impl SinkCounters {
    fn inc(&self, kind: SinkKind) {
        let ctr = match kind {
            SinkKind::Http => &self.http,
            SinkKind::RedisStream => &self.redis_stream,
            SinkKind::Nats => &self.nats,
            SinkKind::Kafka => &self.kafka,
            SinkKind::RabbitMq => &self.rabbitmq,
            SinkKind::AwsSqs => &self.aws_sqs,
            SinkKind::AwsEventBridge => &self.aws_eventbridge,
            SinkKind::GcpPubSub => &self.gcp_pubsub,
            SinkKind::AzureServiceBus => &self.azure_servicebus,
            SinkKind::FileNdjson => &self.file_ndjson,
            SinkKind::Slack => &self.slack,
            SinkKind::Discord => &self.discord,
        };
        ctr.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> [(&'static str, i64); 12] {
        [
            ("http", self.http.load(Ordering::Relaxed)),
            ("redis_stream", self.redis_stream.load(Ordering::Relaxed)),
            ("nats", self.nats.load(Ordering::Relaxed)),
            ("kafka", self.kafka.load(Ordering::Relaxed)),
            ("rabbitmq", self.rabbitmq.load(Ordering::Relaxed)),
            ("aws_sqs", self.aws_sqs.load(Ordering::Relaxed)),
            ("aws_eventbridge", self.aws_eventbridge.load(Ordering::Relaxed)),
            ("gcp_pubsub", self.gcp_pubsub.load(Ordering::Relaxed)),
            ("azure_servicebus", self.azure_servicebus.load(Ordering::Relaxed)),
            ("file_ndjson", self.file_ndjson.load(Ordering::Relaxed)),
            ("slack", self.slack.load(Ordering::Relaxed)),
            ("discord", self.discord.load(Ordering::Relaxed)),
        ]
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
    transport_summary: OutboundTransportSummary,
    tracer: Option<Arc<OtlpTracer>>,
    portal_signer: PortalTokenSigner,
    cluster: Option<Arc<ClusterCoordinator>>,
    cluster_stop: Arc<AtomicBool>,
    cluster_threads: Mutex<Vec<JoinHandle<()>>>,
    cluster_routes_rev: AtomicI64,
    sink_counters: SinkCounters,

    // Live atomic metrics
    pub recovered_pending: AtomicI64,
    pub config_reloads: AtomicI64,
    pub webhooks_accepted: AtomicI64,
    pub webhooks_rejected: AtomicI64,
    pub webhooks_rate_limited: AtomicI64,
    pub webhooks_deduplicated: AtomicI64,
    pub webhooks_filtered: AtomicI64,
    pub outbound_published: AtomicI64,
    pub endpoints_auto_disabled: AtomicI64,
    pub deliveries_success: AtomicI64,
    pub deliveries_failed: AtomicI64,
    pub deliveries_dlq: AtomicI64,
    pub payload_bytes_total: AtomicI64,
    pub cluster_enqueued: AtomicI64,
    pub cluster_consumed: AtomicI64,
    pub cluster_xautoclaim_recovered: AtomicI64,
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
                tenant_id: ep.tenant_id.trim().to_owned(),
                direction: if ep.direction.trim().is_empty() {
                    "inbound".to_owned()
                } else {
                    ep.direction.trim().to_ascii_lowercase()
                },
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
                delivery_rate_per_sec: ep.delivery_rate_per_sec,
                max_in_flight: ep.max_in_flight,
                auto_disable_after: ep.auto_disable_after,
                retry_strategy: if ep.retry_strategy.trim().is_empty() {
                    "exponential".to_owned()
                } else {
                    ep.retry_strategy.trim().to_ascii_lowercase()
                },
                retry_base_delay_ms: if ep.retry_base_delay_ms > 0 {
                    ep.retry_base_delay_ms
                } else {
                    1000
                },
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

        let (agent, transport_summary) = build_outbound_agent(&cfg.transport)?;

        let tracer = if !cfg.otlp_endpoint.trim().is_empty() {
            let otlp_agent = agent.clone();
            Some(OtlpTracer::spawn(
                cfg.otlp_endpoint.trim().to_owned(),
                "hookguard".to_owned(),
                env!("CARGO_PKG_VERSION").to_owned(),
                Arc::new(move |url, body| {
                    let _ = otlp_agent
                        .post(url)
                        .set("Content-Type", "application/json")
                        .send_bytes(&body);
                }),
            ))
        } else {
            None
        };

        let portal_key_bytes = if !cfg.portal_secret.trim().is_empty() {
            cfg.portal_secret.trim().as_bytes().to_vec()
        } else {
            fast_random_hex(32).into_bytes()
        };
        let portal_signer = PortalTokenSigner::new(&portal_key_bytes);

        let cluster = if !cfg.cluster_redis_url.trim().is_empty() {
            let node_id = if !cfg.cluster_node_id.trim().is_empty() {
                cfg.cluster_node_id.trim().to_owned()
            } else {
                std::env::var("HOSTNAME")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| format!("hg-{}", fast_random_hex(4)))
            };
            let mut cc = ClusterConfig::new(
                cfg.cluster_redis_url.trim().to_owned(),
                node_id,
                cfg.cluster_role,
                !cfg.strict_ssrf,
            );
            if cfg.cluster_claim_idle_ms > 0 {
                cc.claim_idle_ms = cfg.cluster_claim_idle_ms;
            }
            Some(Arc::new(ClusterCoordinator::connect(cc)?))
        } else {
            None
        };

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
            transport_summary,
            tracer,
            portal_signer,
            cluster,
            cluster_stop: Arc::new(AtomicBool::new(false)),
            cluster_threads: Mutex::new(Vec::new()),
            cluster_routes_rev: AtomicI64::new(0),
            sink_counters: SinkCounters::default(),
            recovered_pending: AtomicI64::new(0),
            config_reloads: AtomicI64::new(0),
            webhooks_accepted: AtomicI64::new(0),
            webhooks_rejected: AtomicI64::new(0),
            webhooks_rate_limited: AtomicI64::new(0),
            webhooks_deduplicated: AtomicI64::new(0),
            webhooks_filtered: AtomicI64::new(0),
            outbound_published: AtomicI64::new(0),
            endpoints_auto_disabled: AtomicI64::new(0),
            deliveries_success: AtomicI64::new(0),
            deliveries_failed: AtomicI64::new(0),
            deliveries_dlq: AtomicI64::new(0),
            payload_bytes_total: AtomicI64::new(0),
            cluster_enqueued: AtomicI64::new(0),
            cluster_consumed: AtomicI64::new(0),
            cluster_xautoclaim_recovered: AtomicI64::new(0),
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

        // Start bounded outbound delivery workers (skipped on ingress-only cluster nodes).
        let run_workers = gw
            .cluster
            .as_ref()
            .map(|c| c.config().role.runs_workers())
            .unwrap_or(true);
        if run_workers {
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
        }

        // Start Active-Active Multi-Node HA Cluster threads (heartbeat, route sync, XREADGROUP + XAUTOCLAIM).
        if let Some(ref coord) = gw.cluster {
            if let Ok(Some((rev, raw))) = coord.fetch_routes_if_newer(0) {
                gw.apply_cluster_routes_json(rev, &raw);
            } else {
                gw.sync_routes_to_cluster();
            }
            let _ = coord.send_heartbeat(&gw.build_node_heartbeat());

            let mut c_threads = Vec::new();

            // Maintenance thread: node heartbeat (5s), route/portal sync (2s), XAUTOCLAIM crash takeover (5s).
            let gw_m = Arc::clone(&gw);
            let coord_m = Arc::clone(coord);
            let stop_m = Arc::clone(&gw.cluster_stop);
            if let Ok(th) = thread::Builder::new()
                .name("hg-cluster-maint".into())
                .spawn(move || {
                    let mut ticks = 0u64;
                    while !stop_m.load(Ordering::Relaxed) {
                        thread::sleep(Duration::from_millis(500));
                        if stop_m.load(Ordering::Relaxed) {
                            break;
                        }
                        ticks += 1;
                        if ticks % 4 == 0 {
                            let cur_rev = gw_m.cluster_routes_rev.load(Ordering::Relaxed);
                            if let Ok(Some((rev, raw))) = coord_m.fetch_routes_if_newer(cur_rev) {
                                gw_m.apply_cluster_routes_json(rev, &raw);
                            }
                        }
                        if ticks % 10 == 0 {
                            let _ = coord_m.send_heartbeat(&gw_m.build_node_heartbeat());
                            if coord_m.config().role.runs_workers() {
                                if let Ok(claimed) = coord_m.autoclaim_stale(16) {
                                    for (sid, env) in claimed {
                                        gw_m.cluster_xautoclaim_recovered
                                            .fetch_add(1, Ordering::Relaxed);
                                        gw_m.enqueue_cluster_envelope_locally(sid, env);
                                    }
                                }
                            }
                        }
                    }
                })
            {
                c_threads.push(th);
            }

            // Consumer group worker loop (`XREADGROUP`) on worker/all nodes.
            if coord.config().role.runs_workers() {
                let gw_c = Arc::clone(&gw);
                let coord_c = Arc::clone(coord);
                let stop_c = Arc::clone(&gw.cluster_stop);
                if let Ok(th) = thread::Builder::new()
                    .name("hg-cluster-consumer".into())
                    .spawn(move || {
                        while !stop_c.load(Ordering::Relaxed) {
                            match coord_c.read_group_batch(16, 250) {
                                Ok(entries) => {
                                    for (sid, env) in entries {
                                        gw_c.cluster_consumed.fetch_add(1, Ordering::Relaxed);
                                        gw_c.enqueue_cluster_envelope_locally(sid, env);
                                    }
                                }
                                Err(_) => {
                                    if !stop_c.load(Ordering::Relaxed) {
                                        thread::sleep(Duration::from_millis(500));
                                    }
                                }
                            }
                        }
                    })
                {
                    c_threads.push(th);
                }
            }
            *gw.cluster_threads.lock().unwrap() = c_threads;
        }

        // Auto-redeliver every crash-interrupted PENDING event from the WAL!
        if !pending_to_deliver.is_empty() {
            let routes = gw.routes.read().unwrap().clone();
            let mut enqueued = 0i64;
            for ev in pending_to_deliver {
                let p = gw.resolve_delivery_params(&routes, &ev.slug);
                if p.targets.is_empty() {
                    continue;
                }
                enqueued += 1;
                gw.jobs.push(DeliveryJob {
                    event_id: ev.id.clone(),
                    ev,
                    targets: p.targets,
                    signer: p.signer,
                    transform: p.transform,
                    provider: p.provider,
                    custom_headers: p.custom_headers,
                    breaker: p.breaker,
                    pacer: p.pacer,
                    concurrency: p.concurrency,
                    auto_disabled: p.auto_disabled,
                    consecutive_dlq: p.consecutive_dlq,
                    auto_disable_after: p.auto_disable_after,
                    retry_strategy: p.retry_strategy,
                    retry_base_delay_ms: p.retry_base_delay_ms,
                    max_retries: p.max_retries,
                    timeout_ms: p.timeout_ms,
                    is_replay: false,
                    cluster_stream_id: None,
                });
            }
            gw.recovered_pending.store(enqueued, Ordering::Relaxed);
        }

        Ok(gw)
    }

    pub fn transport_summary(&self) -> &OutboundTransportSummary {
        &self.transport_summary
    }

    pub fn cluster_node_id(&self) -> Option<&str> {
        self.cluster.as_ref().map(|c| c.config().node_id.as_str())
    }

    fn build_node_heartbeat(&self) -> NodeHeartbeat {
        let (node_id, role) = match self.cluster {
            Some(ref c) => (c.config().node_id.clone(), c.config().role.as_str().to_owned()),
            None => ("standalone".to_owned(), "standalone".to_owned()),
        };
        NodeHeartbeat {
            node_id,
            role,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            unix_ts: now_unix_secs(),
            webhooks_accepted: self.webhooks_accepted.load(Ordering::Relaxed),
            deliveries_success: self.deliveries_success.load(Ordering::Relaxed),
            deliveries_dlq: self.deliveries_dlq.load(Ordering::Relaxed),
            xautoclaim_recovered: self.cluster_xautoclaim_recovered.load(Ordering::Relaxed),
        }
    }

    fn sync_routes_to_cluster(&self) {
        let Some(ref coord) = self.cluster else {
            return;
        };
        let routes = self.routes.read().unwrap().clone();
        let endpoints: Vec<GitOpsEndpoint> = routes
            .values()
            .map(|r| {
                let target_url = r.policy.targets.first().cloned().unwrap_or_default();
                let fanout_target_urls = if r.policy.targets.len() > 1 {
                    r.policy.targets[1..].to_vec()
                } else {
                    Vec::new()
                };
                GitOpsEndpoint {
                    slug: r.policy.slug.clone(),
                    target_url,
                    fanout_target_urls,
                    is_active: Some(r.policy.active && !r.auto_disabled.load(Ordering::Relaxed)),
                    ingress_provider: r.policy.provider.as_str().to_owned(),
                    ingress_hmac_secret: r.policy.secret.clone(),
                    outbound_signing_secret: r.policy.outbound_secret.clone(),
                    ingress_dedupe_window_sec: r.policy.dedupe_window_sec,
                    delivery_timeout_ms: r.policy.timeout_ms,
                    delivery_filter_rules: r.policy.filter_rules.clone(),
                    delivery_transform_rules: r.policy.transform_rules.clone(),
                    custom_headers: r.policy.custom_headers.clone(),
                    rate_limit_per_sec: r.policy.rate_limit_per_sec,
                    rate_limit_burst: r.policy.rate_limit_burst,
                    circuit_breaker_threshold: r.policy.cb_threshold,
                    circuit_breaker_cooldown_sec: r.policy.cb_cooldown_sec,
                    tenant_id: r.policy.tenant_id.clone(),
                    direction: r.policy.direction.clone(),
                    delivery_rate_per_sec: r.policy.delivery_rate_per_sec,
                    max_in_flight: r.policy.max_in_flight,
                    auto_disable_after: r.policy.auto_disable_after,
                    retry_strategy: r.policy.retry_strategy.clone(),
                    retry_base_delay_ms: r.policy.retry_base_delay_ms,
                }
            })
            .collect();
        let manifest = GitOpsManifest {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            endpoints,
        };
        if let Ok(raw) = serde_json::to_vec(&manifest) {
            if let Ok(rev) = coord.publish_routes_state(&raw) {
                self.cluster_routes_rev.store(rev, Ordering::Relaxed);
            }
        }
    }

    fn apply_cluster_routes_json(&self, rev: i64, raw: &[u8]) {
        let Ok(manifest) = serde_json::from_slice::<GitOpsManifest>(raw) else {
            return;
        };
        let mut policies = BTreeMap::new();
        for ep in manifest.endpoints {
            let slug = ep.slug.trim().to_owned();
            if slug.is_empty() {
                continue;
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
            policies.insert(
                slug.clone(),
                RoutePolicy {
                    slug,
                    tenant_id: ep.tenant_id.trim().to_owned(),
                    direction: if ep.direction.trim().is_empty() {
                        "inbound".to_owned()
                    } else {
                        ep.direction.trim().to_ascii_lowercase()
                    },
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
                    delivery_rate_per_sec: ep.delivery_rate_per_sec,
                    max_in_flight: ep.max_in_flight,
                    auto_disable_after: ep.auto_disable_after,
                    retry_strategy: if ep.retry_strategy.trim().is_empty() {
                        "exponential".to_owned()
                    } else {
                        ep.retry_strategy.trim().to_ascii_lowercase()
                    },
                    retry_base_delay_ms: if ep.retry_base_delay_ms > 0 {
                        ep.retry_base_delay_ms
                    } else {
                        1000
                    },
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
                    max_retries: self.cfg.max_retries,
                    timeout_ms: ep.delivery_timeout_ms,
                    active: ep.is_active.unwrap_or(true),
                },
            );
        }
        let mut next_cfg = self.cfg.clone();
        next_cfg.route_policies = policies;
        let compiled = compile_routes(
            &next_cfg,
            &self.default_verifier,
            &self.default_signer,
            &self.default_filter,
        );
        *self.routes.write().unwrap() = Arc::new(compiled);
        self.cluster_routes_rev.store(rev, Ordering::Relaxed);
    }

    fn enqueue_cluster_envelope_locally(&self, stream_id: String, env: ClusterEventEnvelope) {
        let routes = self.routes.read().unwrap().clone();
        let p = self.resolve_delivery_params(&routes, &env.slug);
        let targets = if !p.targets.is_empty() {
            p.targets
        } else {
            env.targets.clone()
        };
        if targets.is_empty() {
            if let Some(ref coord) = self.cluster {
                let _ = coord.ack(&stream_id);
            }
            return;
        }
        let mut hdrs = BTreeMap::new();
        for (k, v) in env.headers {
            hdrs.insert(k, vec![v]);
        }
        let ev = CapturedEvent {
            id: env.event_id.clone(),
            method: "POST".into(),
            path: format!("/i/{}", env.slug),
            slug: env.slug,
            tenant_id: env.tenant_id,
            event_type: env.event_type,
            direction: env.direction,
            traceparent: env.traceparent,
            headers: hdrs,
            payload_bytes: env.payload.len(),
            payload: env.payload,
            verified: true,
            verify_reason: "cluster_stream".into(),
            verify_details: format!("Consumed from HA cluster node {}", env.origin_node),
            filtered: false,
            filter_reason: String::new(),
            delivery_state: "PENDING".into(),
            received_at: Utc::now().to_rfc3339(),
            attempts: Vec::new(),
        };
        if !self.cfg.disable_history {
            self.history.write().unwrap().push(ev.clone());
        }
        self.jobs.push(DeliveryJob {
            event_id: env.event_id,
            ev,
            targets,
            signer: p.signer,
            transform: p.transform,
            provider: p.provider,
            custom_headers: p.custom_headers,
            breaker: p.breaker,
            pacer: p.pacer,
            concurrency: p.concurrency,
            auto_disabled: p.auto_disabled,
            consecutive_dlq: p.consecutive_dlq,
            auto_disable_after: p.auto_disable_after,
            retry_strategy: p.retry_strategy,
            retry_base_delay_ms: p.retry_base_delay_ms,
            max_retries: p.max_retries,
            timeout_ms: p.timeout_ms,
            is_replay: env.is_replay,
            cluster_stream_id: Some(stream_id),
        });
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
        self.sync_routes_to_cluster();
        Ok(count)
    }

    pub fn close(&self) {
        self.cluster_stop.store(true, Ordering::SeqCst);
        if let Some(ref coord) = self.cluster {
            coord.unregister_node();
        }
        let c_handles: Vec<JoinHandle<()>> = self.cluster_threads.lock().unwrap().drain(..).collect();
        for h in c_handles {
            let _ = h.join();
        }
        self.jobs.close();
        let handles: Vec<JoinHandle<()>> = self.workers.lock().unwrap().drain(..).collect();
        for h in handles {
            let _ = h.join();
        }
        if let Some(ref t) = self.tracer {
            t.close();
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
    ) -> DeliveryParams {
        if let Some(rt) = routes.get(slug) {
            let targets = if !rt.policy.targets.is_empty() {
                rt.policy.targets.clone()
            } else {
                self.cfg.forward_urls.clone()
            };
            return DeliveryParams {
                targets,
                signer: rt.outbound_signer.clone(),
                transform: rt.policy.transform_rules.clone(),
                provider: rt.policy.provider,
                custom_headers: rt.policy.custom_headers.clone(),
                breaker: Arc::clone(&rt.breaker),
                pacer: rt.pacer.clone(),
                concurrency: rt.concurrency.clone(),
                auto_disabled: Some(Arc::clone(&rt.auto_disabled)),
                consecutive_dlq: Some(Arc::clone(&rt.consecutive_dlq)),
                auto_disable_after: rt.policy.auto_disable_after,
                retry_strategy: rt.policy.retry_strategy.clone(),
                retry_base_delay_ms: rt.policy.retry_base_delay_ms,
                max_retries: rt.policy.max_retries,
                timeout_ms: rt.policy.timeout_ms,
            };
        }
        DeliveryParams {
            targets: self.cfg.forward_urls.clone(),
            signer: self.default_signer.clone(),
            transform: None,
            provider: self.cfg.provider,
            custom_headers: BTreeMap::new(),
            breaker: Arc::clone(&self.default_breaker),
            pacer: None,
            concurrency: None,
            auto_disabled: None,
            consecutive_dlq: None,
            auto_disable_after: 0,
            retry_strategy: "exponential".to_owned(),
            retry_base_delay_ms: 1000,
            max_retries: self.cfg.max_retries,
            timeout_ms: 0,
        }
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
            if req.is_method(b"POST") && (path == "/o/publish" || path == "/api/publish") {
                self.handle_outbound_publish(req, &mut resps[i]);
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
                if !rt.policy.active || rt.auto_disabled.load(Ordering::Relaxed) {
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
                    if let Some(ref coord) = self.cluster {
                        let global_key = format!("{slug}:{dk}");
                        let provisional_id = fast_random_hex(12);
                        if let Ok(Some(existing_id)) =
                            coord.check_or_record_dedupe(&global_key, &provisional_id, dedupe_sec)
                        {
                            self.dedupe.record(slug, &dk, &existing_id, now_unix);
                            self.webhooks_deduplicated.fetch_add(1, Ordering::Relaxed);
                            let resp_body = format!(
                                r#"{{"delivery_id":"{existing_id}","deduplicated":true}}"#
                            );
                            resps[i].set_inline(202, resp_body.as_bytes());
                            continue;
                        }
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

        let p = self.resolve_delivery_params(routes, &slug);
        if !p.targets.is_empty() {
            if let Some(ref coord) = self.cluster {
                let mut flat_hdrs = BTreeMap::new();
                for (k, vals) in &ev.headers {
                    if let Some(first) = vals.first() {
                        flat_hdrs.insert(k.clone(), first.clone());
                    }
                }
                let env = ClusterEventEnvelope {
                    event_id: ev_id.clone(),
                    slug: ev.slug.clone(),
                    tenant_id: ev.tenant_id.clone(),
                    direction: ev.direction.clone(),
                    provider: p.provider.as_str().to_owned(),
                    event_type: ev.event_type.clone(),
                    traceparent: ev.traceparent.clone(),
                    headers: flat_hdrs,
                    payload: ev.payload.clone(),
                    targets: p.targets.clone(),
                    is_replay: false,
                    origin_node: coord.config().node_id.clone(),
                };
                if coord.enqueue_event(&env).is_ok() {
                    self.cluster_enqueued.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            }
            self.jobs.push(DeliveryJob {
                event_id: ev_id,
                ev,
                targets: p.targets,
                signer: p.signer,
                transform: p.transform,
                provider: p.provider,
                custom_headers: p.custom_headers,
                breaker: p.breaker,
                pacer: p.pacer,
                concurrency: p.concurrency,
                auto_disabled: p.auto_disabled,
                consecutive_dlq: p.consecutive_dlq,
                auto_disable_after: p.auto_disable_after,
                retry_strategy: p.retry_strategy,
                retry_base_delay_ms: p.retry_base_delay_ms,
                max_retries: p.max_retries,
                timeout_ms: p.timeout_ms,
                is_replay: false,
                cluster_stream_id: None,
            });
        }
    }

    fn deliver_job(&self, job: DeliveryJob) {
        // Per-endpoint max_in_flight concurrency semaphore + smooth outbound rate pacing
        // (protects fragile downstream databases from Black Friday webhook spikes).
        let _conc_guard = job.concurrency.as_ref().map(|c| c.acquire());
        if let Some(ref pacer) = job.pacer {
            pacer.wait_and_take();
        }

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

                let (res, retry_after_sec) = self.forward_one(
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
                    if let Some(ref cdlq) = job.consecutive_dlq {
                        cdlq.store(0, Ordering::Relaxed);
                    }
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
                let wait_ms = if let Some(ra_sec) = retry_after_sec {
                    (ra_sec.clamp(1, 30)) * 1000
                } else {
                    let base = job.retry_base_delay_ms.clamp(50, 10_000);
                    if job.retry_strategy == "linear" {
                        base.saturating_mul((attempt_idx + 1) as u64).min(15_000)
                    } else {
                        base.saturating_mul(1u64 << attempt_idx.min(4)).min(15_000)
                    }
                };
                thread::sleep(Duration::from_millis(wait_ms));
            }

            if !delivered {
                all_ok = false;
                self.deliveries_dlq.fetch_add(1, Ordering::Relaxed);

                // Poison-endpoint auto-disable (like Svix $490/mo — prevents dead customer
                // webhooks from saturating delivery queues indefinitely).
                if job.auto_disable_after > 0 {
                    if let (Some(ref cdlq), Some(ref ad)) = (&job.consecutive_dlq, &job.auto_disabled) {
                        let c = cdlq.fetch_add(1, Ordering::Relaxed) + 1;
                        if (c as usize) >= job.auto_disable_after && !ad.swap(true, Ordering::SeqCst) {
                            self.endpoints_auto_disabled.fetch_add(1, Ordering::Relaxed);
                            self.send_alert_async(
                                &format!("autodisable:{}", job.ev.slug),
                                &format!("Endpoint AUTO-DISABLED: {}", job.ev.slug),
                                &format!(
                                    "Disabled after {} consecutive DLQ failures on {}",
                                    c, target_url
                                ),
                            );
                        }
                    }
                }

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
        if let Some(ref sid) = job.cluster_stream_id {
            if let Some(ref coord) = self.cluster {
                let _ = coord.ack(sid);
            }
        }
    }

    fn execute_signed_http_sink(
        &self,
        delivery_id: String,
        target_url: &str,
        label: &str,
        signed: SignedHttpSinkRequest,
        allow_local: bool,
        timeout: Duration,
        is_replay: bool,
    ) -> (Attempt, Option<u64>) {
        if let Err(err) = validate_outbound_url(&signed.url, allow_local) {
            return (
                Attempt {
                    id: delivery_id,
                    target_url: target_url.to_owned(),
                    status: "FAILED".into(),
                    status_code: 0,
                    latency_ms: 0,
                    response_body: String::new(),
                    error: err,
                    is_replay,
                    at: Utc::now().to_rfc3339(),
                },
                None,
            );
        }
        let t0 = Instant::now();
        let mut r = self.agent.post(&signed.url).timeout(timeout);
        for (k, v) in &signed.headers {
            if !k.eq_ignore_ascii_case("host") {
                r = r.set(k, v);
            }
        }
        match r.send_bytes(&signed.body) {
            Ok(resp) => {
                let code = resp.status();
                let body: String = resp
                    .into_string()
                    .unwrap_or_default()
                    .chars()
                    .take(1024)
                    .collect();
                (
                    Attempt {
                        id: delivery_id,
                        target_url: target_url.to_owned(),
                        status: if (200..300).contains(&code) {
                            "SUCCESS".into()
                        } else {
                            "FAILED".into()
                        },
                        status_code: code,
                        latency_ms: t0.elapsed().as_millis() as u64,
                        response_body: body,
                        error: String::new(),
                        is_replay,
                        at: Utc::now().to_rfc3339(),
                    },
                    None,
                )
            }
            Err(ureq::Error::Status(code, resp)) => {
                let retry_after = resp
                    .header("retry-after")
                    .and_then(|v| v.trim().parse::<u64>().ok());
                let body: String = resp
                    .into_string()
                    .unwrap_or_default()
                    .chars()
                    .take(1024)
                    .collect();
                (
                    Attempt {
                        id: delivery_id,
                        target_url: target_url.to_owned(),
                        status: "FAILED".into(),
                        status_code: code,
                        latency_ms: t0.elapsed().as_millis() as u64,
                        response_body: body,
                        error: format!("{label} HTTP {code}"),
                        is_replay,
                        at: Utc::now().to_rfc3339(),
                    },
                    retry_after,
                )
            }
            Err(e) => (
                Attempt {
                    id: delivery_id,
                    target_url: target_url.to_owned(),
                    status: "FAILED".into(),
                    status_code: 0,
                    latency_ms: t0.elapsed().as_millis() as u64,
                    response_body: String::new(),
                    error: e.to_string(),
                    is_replay,
                    at: Utc::now().to_rfc3339(),
                },
                None,
            ),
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
    ) -> (Attempt, Option<u64>) {
        let delivery_id = fast_random_hex(12);
        let allow_local = !self.cfg.strict_ssrf;
        let sink_kind = SinkKind::classify(target_url);
        self.sink_counters.inc(sink_kind);
        let span_start_ns = now_unix_nanos();
        let trace_ctx = TraceContext::from_traceparent_or_new(&ev.traceparent).child_span();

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

        let event_type = if !ev.event_type.is_empty() {
            ev.event_type.as_str()
        } else {
            "webhook.event"
        };
        let sink_timeout = Duration::from_millis(timeout_ms.clamp(1000, 30_000));

        // Non-HTTP Event Destination Sinks (Redis Streams, NATS, AWS SQS SigV4, File NDJSON, Slack, Discord).
        let (attempt, retry_after) = match sink_kind {
            SinkKind::RedisStream => {
                let t0 = Instant::now();
                match deliver_redis_stream(
                    target_url,
                    &ev.id,
                    &ev.slug,
                    event_type,
                    &outbound_payload,
                    allow_local,
                    sink_timeout,
                ) {
                    Ok(info) => (
                        Attempt {
                            id: delivery_id,
                            target_url: target_url.to_owned(),
                            status: "SUCCESS".into(),
                            status_code: 200,
                            latency_ms: t0.elapsed().as_millis() as u64,
                            response_body: info,
                            error: String::new(),
                            is_replay,
                            at: Utc::now().to_rfc3339(),
                        },
                        None,
                    ),
                    Err(e) => (
                        Attempt {
                            id: delivery_id,
                            target_url: target_url.to_owned(),
                            status: "FAILED".into(),
                            status_code: 0,
                            latency_ms: t0.elapsed().as_millis() as u64,
                            response_body: String::new(),
                            error: e,
                            is_replay,
                            at: Utc::now().to_rfc3339(),
                        },
                        None,
                    ),
                }
            }
            SinkKind::Nats => {
                let t0 = Instant::now();
                match deliver_nats(target_url, &ev.slug, &outbound_payload, allow_local, sink_timeout)
                {
                    Ok(info) => (
                        Attempt {
                            id: delivery_id,
                            target_url: target_url.to_owned(),
                            status: "SUCCESS".into(),
                            status_code: 200,
                            latency_ms: t0.elapsed().as_millis() as u64,
                            response_body: info,
                            error: String::new(),
                            is_replay,
                            at: Utc::now().to_rfc3339(),
                        },
                        None,
                    ),
                    Err(e) => (
                        Attempt {
                            id: delivery_id,
                            target_url: target_url.to_owned(),
                            status: "FAILED".into(),
                            status_code: 0,
                            latency_ms: t0.elapsed().as_millis() as u64,
                            response_body: String::new(),
                            error: e,
                            is_replay,
                            at: Utc::now().to_rfc3339(),
                        },
                        None,
                    ),
                }
            }
            SinkKind::FileNdjson => {
                let t0 = Instant::now();
                match deliver_file_ndjson(
                    target_url,
                    &ev.id,
                    &ev.slug,
                    event_type,
                    &outbound_payload,
                    allow_local,
                ) {
                    Ok(info) => (
                        Attempt {
                            id: delivery_id,
                            target_url: target_url.to_owned(),
                            status: "SUCCESS".into(),
                            status_code: 200,
                            latency_ms: t0.elapsed().as_millis() as u64,
                            response_body: info,
                            error: String::new(),
                            is_replay,
                            at: Utc::now().to_rfc3339(),
                        },
                        None,
                    ),
                    Err(e) => (
                        Attempt {
                            id: delivery_id,
                            target_url: target_url.to_owned(),
                            status: "FAILED".into(),
                            status_code: 0,
                            latency_ms: t0.elapsed().as_millis() as u64,
                            response_body: String::new(),
                            error: e,
                            is_replay,
                            at: Utc::now().to_rfc3339(),
                        },
                        None,
                    ),
                }
            }
            SinkKind::Kafka => {
                let t0 = Instant::now();
                match deliver_kafka(
                    target_url,
                    &ev.id,
                    &ev.slug,
                    &outbound_payload,
                    allow_local,
                    sink_timeout,
                ) {
                    Ok(info) => (
                        Attempt {
                            id: delivery_id,
                            target_url: target_url.to_owned(),
                            status: "SUCCESS".into(),
                            status_code: 200,
                            latency_ms: t0.elapsed().as_millis() as u64,
                            response_body: info,
                            error: String::new(),
                            is_replay,
                            at: Utc::now().to_rfc3339(),
                        },
                        None,
                    ),
                    Err(e) => (
                        Attempt {
                            id: delivery_id,
                            target_url: target_url.to_owned(),
                            status: "FAILED".into(),
                            status_code: 0,
                            latency_ms: t0.elapsed().as_millis() as u64,
                            response_body: String::new(),
                            error: e,
                            is_replay,
                            at: Utc::now().to_rfc3339(),
                        },
                        None,
                    ),
                }
            }
            SinkKind::RabbitMq => {
                let t0 = Instant::now();
                match deliver_rabbitmq(
                    target_url,
                    &ev.id,
                    &ev.slug,
                    &outbound_payload,
                    allow_local,
                    sink_timeout,
                ) {
                    Ok(info) => (
                        Attempt {
                            id: delivery_id,
                            target_url: target_url.to_owned(),
                            status: "SUCCESS".into(),
                            status_code: 200,
                            latency_ms: t0.elapsed().as_millis() as u64,
                            response_body: info,
                            error: String::new(),
                            is_replay,
                            at: Utc::now().to_rfc3339(),
                        },
                        None,
                    ),
                    Err(e) => (
                        Attempt {
                            id: delivery_id,
                            target_url: target_url.to_owned(),
                            status: "FAILED".into(),
                            status_code: 0,
                            latency_ms: t0.elapsed().as_millis() as u64,
                            response_body: String::new(),
                            error: e,
                            is_replay,
                            at: Utc::now().to_rfc3339(),
                        },
                        None,
                    ),
                }
            }
            SinkKind::AwsEventBridge => {
                let ak = std::env::var("AWS_ACCESS_KEY_ID").unwrap_or_default();
                let sk = std::env::var("AWS_SECRET_ACCESS_KEY").unwrap_or_default();
                let st = std::env::var("AWS_SESSION_TOKEN").ok();
                match build_signed_eventbridge_request(
                    target_url,
                    &ev.slug,
                    event_type,
                    &outbound_payload,
                    &ak,
                    &sk,
                    st.as_deref(),
                    now_unix_secs(),
                ) {
                    Ok(signed) => self.execute_signed_http_sink(
                        delivery_id,
                        target_url,
                        "EventBridge",
                        signed,
                        allow_local,
                        sink_timeout,
                        is_replay,
                    ),
                    Err(e) => (
                        Attempt {
                            id: delivery_id,
                            target_url: target_url.to_owned(),
                            status: "FAILED".into(),
                            status_code: 0,
                            latency_ms: 0,
                            response_body: String::new(),
                            error: e,
                            is_replay,
                            at: Utc::now().to_rfc3339(),
                        },
                        None,
                    ),
                }
            }
            SinkKind::GcpPubSub => {
                let tok = std::env::var("GCP_PUBSUB_TOKEN")
                    .or_else(|_| std::env::var("GOOGLE_OAUTH_ACCESS_TOKEN"))
                    .ok();
                match build_gcp_pubsub_request(
                    target_url,
                    &ev.id,
                    &ev.slug,
                    event_type,
                    &trace_ctx.to_traceparent(),
                    &outbound_payload,
                    tok.as_deref(),
                ) {
                    Ok(signed) => self.execute_signed_http_sink(
                        delivery_id,
                        target_url,
                        "GCP Pub/Sub",
                        signed,
                        allow_local,
                        sink_timeout,
                        is_replay,
                    ),
                    Err(e) => (
                        Attempt {
                            id: delivery_id,
                            target_url: target_url.to_owned(),
                            status: "FAILED".into(),
                            status_code: 0,
                            latency_ms: 0,
                            response_body: String::new(),
                            error: e,
                            is_replay,
                            at: Utc::now().to_rfc3339(),
                        },
                        None,
                    ),
                }
            }
            SinkKind::AzureServiceBus => {
                let kn = std::env::var("AZURE_SERVICEBUS_KEY_NAME").ok();
                let kv = std::env::var("AZURE_SERVICEBUS_KEY").ok();
                let tok = std::env::var("AZURE_SERVICEBUS_TOKEN").ok();
                match build_azure_servicebus_request(
                    target_url,
                    &ev.id,
                    event_type,
                    &outbound_payload,
                    kn.as_deref(),
                    kv.as_deref(),
                    tok.as_deref(),
                    now_unix_secs(),
                ) {
                    Ok(signed) => self.execute_signed_http_sink(
                        delivery_id,
                        target_url,
                        "Azure Service Bus",
                        signed,
                        allow_local,
                        sink_timeout,
                        is_replay,
                    ),
                    Err(e) => (
                        Attempt {
                            id: delivery_id,
                            target_url: target_url.to_owned(),
                            status: "FAILED".into(),
                            status_code: 0,
                            latency_ms: 0,
                            response_body: String::new(),
                            error: e,
                            is_replay,
                            at: Utc::now().to_rfc3339(),
                        },
                        None,
                    ),
                }
            }
            SinkKind::AwsSqs => {
                let ak = std::env::var("AWS_ACCESS_KEY_ID").unwrap_or_default();
                let sk = std::env::var("AWS_SECRET_ACCESS_KEY").unwrap_or_default();
                let st = std::env::var("AWS_SESSION_TOKEN").ok();
                let t0 = Instant::now();
                match build_signed_sqs_request(
                    target_url,
                    &outbound_payload,
                    &ak,
                    &sk,
                    st.as_deref(),
                    now_unix_secs(),
                ) {
                    Ok(signed_sqs) => {
                        if let Err(err) = validate_outbound_url(&signed_sqs.url, allow_local) {
                            (
                                Attempt {
                                    id: delivery_id,
                                    target_url: target_url.to_owned(),
                                    status: "FAILED".into(),
                                    status_code: 0,
                                    latency_ms: 0,
                                    response_body: String::new(),
                                    error: err,
                                    is_replay,
                                    at: Utc::now().to_rfc3339(),
                                },
                                None,
                            )
                        } else {
                            let mut r = self.agent.post(&signed_sqs.url).timeout(sink_timeout);
                            for (k, v) in &signed_sqs.headers {
                                if !k.eq_ignore_ascii_case("host") {
                                    r = r.set(k, v);
                                }
                            }
                            match r.send_bytes(&signed_sqs.body) {
                                Ok(resp) => {
                                    let code = resp.status();
                                    let body: String = resp.into_string().unwrap_or_default().chars().take(1024).collect();
                                    (
                                        Attempt {
                                            id: delivery_id,
                                            target_url: target_url.to_owned(),
                                            status: if (200..300).contains(&code) { "SUCCESS".into() } else { "FAILED".into() },
                                            status_code: code,
                                            latency_ms: t0.elapsed().as_millis() as u64,
                                            response_body: body,
                                            error: String::new(),
                                            is_replay,
                                            at: Utc::now().to_rfc3339(),
                                        },
                                        None,
                                    )
                                }
                                Err(ureq::Error::Status(code, resp)) => {
                                    let body: String = resp.into_string().unwrap_or_default().chars().take(1024).collect();
                                    (
                                        Attempt {
                                            id: delivery_id,
                                            target_url: target_url.to_owned(),
                                            status: "FAILED".into(),
                                            status_code: code,
                                            latency_ms: t0.elapsed().as_millis() as u64,
                                            response_body: body,
                                            error: format!("SQS HTTP {code}"),
                                            is_replay,
                                            at: Utc::now().to_rfc3339(),
                                        },
                                        None,
                                    )
                                }
                                Err(e) => (
                                    Attempt {
                                        id: delivery_id,
                                        target_url: target_url.to_owned(),
                                        status: "FAILED".into(),
                                        status_code: 0,
                                        latency_ms: t0.elapsed().as_millis() as u64,
                                        response_body: String::new(),
                                        error: e.to_string(),
                                        is_replay,
                                        at: Utc::now().to_rfc3339(),
                                    },
                                    None,
                                ),
                            }
                        }
                    }
                    Err(e) => (
                        Attempt {
                            id: delivery_id,
                            target_url: target_url.to_owned(),
                            status: "FAILED".into(),
                            status_code: 0,
                            latency_ms: 0,
                            response_body: String::new(),
                            error: e,
                            is_replay,
                            at: Utc::now().to_rfc3339(),
                        },
                        None,
                    ),
                }
            }
            SinkKind::Slack | SinkKind::Discord => {
                let raw_rest = target_url
                    .strip_prefix("slack://")
                    .or_else(|| target_url.strip_prefix("discord://"))
                    .unwrap_or(target_url);
                let http_url = if raw_rest.starts_with("http://") || raw_rest.starts_with("https://") {
                    raw_rest.to_owned()
                } else {
                    format!("https://{raw_rest}")
                };
                if let Err(err) = validate_outbound_url(&http_url, allow_local) {
                    (
                        Attempt {
                            id: delivery_id,
                            target_url: target_url.to_owned(),
                            status: "FAILED".into(),
                            status_code: 0,
                            latency_ms: 0,
                            response_body: String::new(),
                            error: err,
                            is_replay,
                            at: Utc::now().to_rfc3339(),
                        },
                        None,
                    )
                } else {
                    let body_bytes = if sink_kind == SinkKind::Slack {
                        format_slack_sink_body(&ev.slug, &ev.id, event_type, &outbound_payload)
                    } else {
                        format_discord_sink_body(&ev.slug, &ev.id, event_type, &outbound_payload)
                    };
                    let t0 = Instant::now();
                    match self
                        .agent
                        .post(&http_url)
                        .timeout(sink_timeout)
                        .set("Content-Type", "application/json")
                        .send_bytes(&body_bytes)
                    {
                        Ok(resp) => {
                            let code = resp.status();
                            let body: String = resp.into_string().unwrap_or_default().chars().take(1024).collect();
                            (
                                Attempt {
                                    id: delivery_id,
                                    target_url: target_url.to_owned(),
                                    status: if (200..300).contains(&code) { "SUCCESS".into() } else { "FAILED".into() },
                                    status_code: code,
                                    latency_ms: t0.elapsed().as_millis() as u64,
                                    response_body: body,
                                    error: String::new(),
                                    is_replay,
                                    at: Utc::now().to_rfc3339(),
                                },
                                None,
                            )
                        }
                        Err(ureq::Error::Status(code, resp)) => {
                            let ra = parse_retry_after_secs(resp.header("Retry-After"));
                            let body: String = resp.into_string().unwrap_or_default().chars().take(1024).collect();
                            (
                                Attempt {
                                    id: delivery_id,
                                    target_url: target_url.to_owned(),
                                    status: "FAILED".into(),
                                    status_code: code,
                                    latency_ms: t0.elapsed().as_millis() as u64,
                                    response_body: body,
                                    error: format!("HTTP {code}"),
                                    is_replay,
                                    at: Utc::now().to_rfc3339(),
                                },
                                ra,
                            )
                        }
                        Err(e) => (
                            Attempt {
                                id: delivery_id,
                                target_url: target_url.to_owned(),
                                status: "FAILED".into(),
                                status_code: 0,
                                latency_ms: t0.elapsed().as_millis() as u64,
                                response_body: String::new(),
                                error: e.to_string(),
                                is_replay,
                                at: Utc::now().to_rfc3339(),
                            },
                            None,
                        ),
                    }
                }
            }
            SinkKind::Http => {
                if let Err(err) = validate_outbound_url(target_url, allow_local) {
                    (
                        Attempt {
                            id: delivery_id,
                            target_url: target_url.to_owned(),
                            status: "FAILED".into(),
                            status_code: 0,
                            latency_ms: 0,
                            response_body: String::new(),
                            error: err,
                            is_replay,
                            at: Utc::now().to_rfc3339(),
                        },
                        None,
                    )
                } else if !allow_local
                    && extract_host_port(target_url)
                        .and_then(|(h, p)| resolve_and_check_addr(&h, p, false).err())
                        .is_some()
                {
                    (
                        Attempt {
                            id: delivery_id,
                            target_url: target_url.to_owned(),
                            status: "FAILED".into(),
                            status_code: 0,
                            latency_ms: 0,
                            response_body: String::new(),
                            error: "SSRF DNS guard blocked resolved private IP".into(),
                            is_replay,
                            at: Utc::now().to_rfc3339(),
                        },
                        None,
                    )
                } else {
                    let mut req = self.agent.request(&ev.method, target_url);
                    if (500..=30_000).contains(&timeout_ms) {
                        req = req.timeout(Duration::from_millis(timeout_ms));
                    }

                    for (k, vals) in &ev.headers {
                        let lk = k.to_ascii_lowercase();
                        if lk == "host"
                            || lk == "content-length"
                            || lk == "connection"
                            || lk == "traceparent"
                        {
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
                        .set("X-Hookguard-Event", &ev.id)
                        .set("traceparent", &trace_ctx.to_traceparent());
                    if !ev.tenant_id.is_empty() {
                        req = req.set("X-Hookguard-Tenant", &ev.tenant_id);
                    }
                    if is_replay {
                        req = req.set("X-Hookguard-Replay", "true");
                    }
                    if signer.enabled() {
                        if let Some(hdrs) =
                            signer.sign_headers(&delivery_id, &outbound_payload, now_unix_secs())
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
                            (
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
                                },
                                None,
                            )
                        }
                        Err(ureq::Error::Status(code, resp)) => {
                            let ra = parse_retry_after_secs(resp.header("Retry-After"));
                            let body = resp.into_string().unwrap_or_default();
                            let truncated: String = body.chars().take(2048).collect();
                            (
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
                                },
                                ra,
                            )
                        }
                        Err(e) => (
                            Attempt {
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
                            None,
                        ),
                    }
                }
            }
        };

        if let Some(ref tr) = self.tracer {
            tr.record_simple(
                &trace_ctx,
                "hookguard.deliver",
                3,
                span_start_ns,
                attempt.status == "SUCCESS",
                if attempt.error.is_empty() {
                    &attempt.status
                } else {
                    &attempt.error
                },
                vec![
                    ("hookguard.slug".into(), ev.slug.clone()),
                    ("hookguard.tenant_id".into(), ev.tenant_id.clone()),
                    ("hookguard.sink".into(), sink_kind.as_str().into()),
                    ("http.status_code".into(), attempt.status_code.to_string()),
                ],
            );
        }

        (attempt, retry_after)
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
        let mut p = self.resolve_delivery_params(&routes, &ev.slug);
        if let Some(t) = override_target {
            if !t.trim().is_empty() {
                p.targets = vec![t.trim().to_owned()];
            }
        }

        let mut results = Vec::with_capacity(p.targets.len());
        let mut all_ok = !p.targets.is_empty();
        for t in p.targets {
            let (res, _) = self.forward_one(
                &ev,
                &t,
                &p.signer,
                p.transform.as_ref(),
                p.provider,
                &p.custom_headers,
                p.timeout_ms,
                true,
            );
            self.record_attempt(event_id, res.clone());
            if res.status == "SUCCESS" {
                p.breaker.record_success();
                if let Some(ref cdlq) = p.consecutive_dlq {
                    cdlq.store(0, Ordering::Relaxed);
                }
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
        s.push_str(&format!(
            "hookguard_standalone_outbound_published_total {}\n",
            self.outbound_published.load(Ordering::Relaxed)
        ));
        s.push_str(&format!(
            "hookguard_standalone_endpoints_auto_disabled_total {}\n",
            self.endpoints_auto_disabled.load(Ordering::Relaxed)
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
        s.push_str("# HELP hookguard_standalone_sink_deliveries_total Total delivery attempts by destination sink type.\n");
        s.push_str("# TYPE hookguard_standalone_sink_deliveries_total counter\n");
        for (sink_name, val) in self.sink_counters.snapshot() {
            s.push_str(&format!(
                "hookguard_standalone_sink_deliveries_total{{sink=\"{sink_name}\"}} {val}\n"
            ));
        }
        s.push_str(&format!(
            "hookguard_standalone_mtls_enabled {}\n",
            if self.transport_summary.mtls_enabled { 1 } else { 0 }
        ));
        s.push_str(&format!(
            "hookguard_standalone_custom_ca_certs {}\n",
            self.transport_summary.custom_ca_certs
        ));
        s.push_str(&format!(
            "hookguard_cluster_enabled {}\n",
            if self.cluster.is_some() { 1 } else { 0 }
        ));
        s.push_str(&format!(
            "hookguard_cluster_enqueued_total {}\n",
            self.cluster_enqueued.load(Ordering::Relaxed)
        ));
        s.push_str(&format!(
            "hookguard_cluster_consumed_total {}\n",
            self.cluster_consumed.load(Ordering::Relaxed)
        ));
        s.push_str(&format!(
            "hookguard_cluster_xautoclaim_total {}\n",
            self.cluster_xautoclaim_recovered.load(Ordering::Relaxed)
        ));
        s
    }

    fn handle_ui_request(&self, req: &RequestView<'_>, resp: &mut Response) {
        let path = req.path_str();
        let method = std::str::from_utf8(req.method).unwrap_or("GET");

        match (method, path) {
            ("GET", "/") => {
                resp.set_dynamic(200, "text/html; charset=utf-8", INSPECTOR_HTML.as_bytes().to_vec());
            }
            ("GET", "/portal") => {
                resp.set_dynamic(200, "text/html; charset=utf-8", PORTAL_HTML.as_bytes().to_vec());
            }
            ("POST", "/api/publish") | ("POST", "/o/publish") => {
                self.handle_outbound_publish(req, resp);
            }
            ("POST", "/api/portal-sessions") => {
                self.handle_create_portal_session(req, resp);
            }
            (_, p) if p.starts_with("/api/portal/") => {
                self.handle_portal_api(method, p, req, resp);
            }
            ("GET", "/metrics") => {
                resp.set_dynamic(
                    200,
                    "text/plain; version=0.0.4; charset=utf-8",
                    self.render_metrics().into_bytes(),
                );
            }
            ("GET", "/api/cluster/nodes") => {
                let body = if let Some(ref coord) = self.cluster {
                    let nodes = coord.list_nodes(now_unix_secs(), 45).unwrap_or_default();
                    json!({
                        "enabled": true,
                        "node_id": coord.config().node_id,
                        "role": coord.config().role.as_str(),
                        "stream_key": coord.config().stream_key,
                        "consumer_group": coord.config().consumer_group,
                        "routes_rev": self.cluster_routes_rev.load(Ordering::Relaxed),
                        "enqueued": self.cluster_enqueued.load(Ordering::Relaxed),
                        "consumed": self.cluster_consumed.load(Ordering::Relaxed),
                        "xautoclaim_recovered": self.cluster_xautoclaim_recovered.load(Ordering::Relaxed),
                        "nodes": nodes,
                    })
                } else {
                    json!({
                        "enabled": false,
                        "mode": "standalone",
                        "nodes": [self.build_node_heartbeat()],
                    })
                };
                resp.set_dynamic(200, "application/json", serde_json::to_vec(&body).unwrap());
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
                    "otlp_enabled": self.tracer.is_some(),
                    "mtls_enabled": self.transport_summary.mtls_enabled,
                    "custom_ca_certs": self.transport_summary.custom_ca_certs,
                    "outbound_proxy_enabled": self.transport_summary.proxy_enabled,
                    "cluster_enabled": self.cluster.is_some(),
                    "cluster_node_id": self.cluster_node_id().unwrap_or("standalone"),
                    "cluster_role": self.cluster.as_ref().map(|c| c.config().role.as_str()).unwrap_or("standalone"),
                    "supported_sinks": [
                        "http", "kafka", "rabbitmq", "aws_sqs", "aws_eventbridge",
                        "gcp_pubsub", "azure_servicebus", "redis_stream", "nats",
                        "file_ndjson", "slack", "discord"
                    ],
                    "portal_enabled": true,
                    "bidirectional_waas": true,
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
                    "outbound_published": self.outbound_published.load(Ordering::Relaxed),
                    "endpoints_auto_disabled": self.endpoints_auto_disabled.load(Ordering::Relaxed),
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
                            "tenant_id": r.policy.tenant_id,
                            "direction": r.policy.direction,
                            "provider": r.policy.provider.as_str(),
                            "targets": r.policy.targets,
                            "active": r.policy.active,
                            "auto_disabled": r.auto_disabled.load(Ordering::Relaxed),
                            "has_secret": r.verifier.has_secret(),
                            "outbound_signed": r.outbound_signer.enabled(),
                            "dedupe_window_sec": r.policy.dedupe_window_sec,
                            "rate_limit_per_sec": r.policy.rate_limit_per_sec,
                            "delivery_rate_per_sec": r.policy.delivery_rate_per_sec,
                            "max_in_flight": r.policy.max_in_flight,
                            "auto_disable_after": r.policy.auto_disable_after,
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

    /// Bidirectional Outbound Webhooks-as-a-Service (WaaS) publish API:
    /// `POST /o/publish` or `POST /api/publish`.
    /// Persists matched tenant deliveries to WAL before returning `202 Accepted`,
    /// applies topic/filter matching, edge transforms, Standard Webhooks v1 signing,
    /// delivery pacing, concurrency caps, Event Sinks, and OTLP tracing.
    fn handle_outbound_publish(&self, req: &RequestView<'_>, resp: &mut Response) {
        if !self.cfg.publish_api_key.trim().is_empty() {
            let supplied = extract_bearer_or_key(req, "X-Hookguard-Key");
            if !ct_str_eq(&supplied, self.cfg.publish_api_key.trim()) {
                resp.set_static(401, br#"{"error":"unauthorized_publish_key"}"#);
                return;
            }
        }

        #[derive(Deserialize)]
        struct PublishReq {
            #[serde(default)]
            tenant_id: String,
            #[serde(default)]
            slug: String,
            event_type: String,
            #[serde(default)]
            idempotency_key: String,
            payload: Value,
        }

        let body: PublishReq = match serde_json::from_slice(req.body) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({"error": format!("invalid publish payload: {e}")});
                resp.set_dynamic(400, "application/json", serde_json::to_vec(&err).unwrap());
                return;
            }
        };

        let tenant_id = body.tenant_id.trim().to_owned();
        let slug_filter = body.slug.trim().to_owned();
        let event_type = body.event_type.trim().to_owned();
        if tenant_id.is_empty() && slug_filter.is_empty() {
            resp.set_static(400, br#"{"error":"tenant_id or slug is required"}"#);
            return;
        }
        if event_type.is_empty() {
            resp.set_static(400, br#"{"error":"event_type is required"}"#);
            return;
        }

        let payload_bytes = serde_json::to_vec(&body.payload).unwrap_or_default();
        let payload_str = String::from_utf8_lossy(&payload_bytes).into_owned();
        let now_unix = now_unix_secs();
        let span_start = now_unix_nanos();
        let trace_ctx = TraceContext::from_traceparent_or_new(req.header_str("traceparent"));

        let routes = self.routes.read().unwrap().clone();
        let mut matched_slugs: Vec<String> = Vec::new();
        for (slug, rt) in routes.iter() {
            if !rt.policy.active || rt.auto_disabled.load(Ordering::Relaxed) {
                continue;
            }
            if !slug_filter.is_empty() && slug != &slug_filter {
                continue;
            }
            if !tenant_id.is_empty() && rt.policy.tenant_id != tenant_id {
                continue;
            }
            if let Some(ref f) = rt.filter {
                let (ok, _) = f.evaluate(&event_type, &payload_bytes);
                if !ok {
                    continue;
                }
            }
            matched_slugs.push(slug.clone());
        }
        matched_slugs.sort();

        if matched_slugs.is_empty() {
            let res = json!({
                "status": "no_matching_endpoints",
                "tenant_id": tenant_id,
                "event_type": event_type,
                "matched_endpoints": 0,
                "delivery_ids": []
            });
            resp.set_dynamic(202, "application/json", serde_json::to_vec(&res).unwrap());
            return;
        }

        let mut events_to_commit: Vec<(CapturedEvent, Option<String>)> =
            Vec::with_capacity(matched_slugs.len());
        let mut wal_encoded: Vec<Vec<u8>> = Vec::with_capacity(matched_slugs.len());
        let mut delivery_ids: Vec<String> = Vec::with_capacity(matched_slugs.len());

        for slug in &matched_slugs {
            let rt = routes.get(slug).unwrap();
            let mut dedupe_k = None;
            if !body.idempotency_key.trim().is_empty() && rt.policy.dedupe_window_sec > 0 {
                if let Some(existing) = self.dedupe.check(
                    slug,
                    body.idempotency_key.trim(),
                    now_unix - rt.policy.dedupe_window_sec,
                ) {
                    self.webhooks_deduplicated.fetch_add(1, Ordering::Relaxed);
                    delivery_ids.push(existing);
                    continue;
                }
                dedupe_k = Some(body.idempotency_key.trim().to_owned());
            }

            let ev_id = fast_random_hex(12);
            let mut hdrs = BTreeMap::new();
            hdrs.insert("Content-Type".into(), vec!["application/json".into()]);
            hdrs.insert("X-Hookguard-Event-Type".into(), vec![event_type.clone()]);
            let ev = CapturedEvent {
                id: ev_id.clone(),
                method: "POST".into(),
                path: format!("/o/publish/{slug}"),
                slug: slug.clone(),
                tenant_id: rt.policy.tenant_id.clone(),
                event_type: event_type.clone(),
                direction: "outbound".into(),
                traceparent: trace_ctx.to_traceparent(),
                headers: hdrs,
                payload: payload_str.clone(),
                payload_bytes: payload_bytes.len(),
                verified: true,
                verify_reason: "outbound_publish".into(),
                verify_details: "Published via Bidirectional WaaS API".into(),
                filtered: false,
                filter_reason: String::new(),
                delivery_state: "PENDING".into(),
                received_at: Utc::now().to_rfc3339(),
                attempts: Vec::new(),
            };
            if self.wal.is_some() {
                if let Ok(enc) = serde_json::to_vec(&ev) {
                    wal_encoded.push(enc);
                }
            }
            delivery_ids.push(ev_id);
            events_to_commit.push((ev, dedupe_k));
        }

        if let Some(ref w) = self.wal {
            if !wal_encoded.is_empty() {
                let refs: Vec<&[u8]> = wal_encoded.iter().map(|v| v.as_slice()).collect();
                if w.append_batch(RecordType::Event, &refs).is_err() {
                    resp.set_static(503, br#"{"error":"wal_durability_error"}"#);
                    return;
                }
            }
        }

        for (ev, dk) in events_to_commit {
            self.outbound_published.fetch_add(1, Ordering::Relaxed);
            self.finalize_accepted_event(ev, &routes, dk, now_unix);
        }

        if let Some(ref tr) = self.tracer {
            tr.record_simple(
                &trace_ctx,
                "hookguard.publish",
                4,
                span_start,
                true,
                "accepted",
                vec![
                    ("hookguard.tenant_id".into(), tenant_id.clone()),
                    ("hookguard.event_type".into(), event_type.clone()),
                    ("hookguard.matched_endpoints".into(), delivery_ids.len().to_string()),
                ],
            );
        }

        let res = json!({
            "status": "accepted",
            "tenant_id": tenant_id,
            "event_type": event_type,
            "matched_endpoints": delivery_ids.len(),
            "delivery_ids": delivery_ids,
            "traceparent": trace_ctx.to_traceparent(),
        });
        resp.set_dynamic(202, "application/json", serde_json::to_vec(&res).unwrap());
    }

    /// Issues a signed, short-lived, tenant-scoped session token and iframe URL
    /// for the White-Label Embeddable Customer Portal (`POST /api/portal-sessions`).
    fn handle_create_portal_session(&self, req: &RequestView<'_>, resp: &mut Response) {
        if !self.cfg.portal_admin_key.trim().is_empty() {
            let supplied = extract_bearer_or_key(req, "X-Hookguard-Admin-Key");
            if !ct_str_eq(&supplied, self.cfg.portal_admin_key.trim()) {
                resp.set_static(401, br#"{"error":"unauthorized_portal_admin"}"#);
                return;
            }
        }

        #[derive(Deserialize)]
        struct SessionReq {
            tenant_id: String,
            #[serde(default)]
            brand_name: String,
            #[serde(default)]
            accent_color: String,
            #[serde(default)]
            ttl_sec: i64,
            #[serde(default)]
            read_only: bool,
        }

        let body: SessionReq = match serde_json::from_slice(req.body) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({"error": format!("invalid portal session request: {e}")});
                resp.set_dynamic(400, "application/json", serde_json::to_vec(&err).unwrap());
                return;
            }
        };
        if body.tenant_id.trim().is_empty() {
            resp.set_static(400, br#"{"error":"tenant_id is required"}"#);
            return;
        }
        let now = now_unix_secs();
        let ttl = if body.ttl_sec > 0 {
            body.ttl_sec.clamp(60, 86_400)
        } else {
            3600
        };
        let claims = PortalClaims {
            tenant_id: body.tenant_id.trim().to_owned(),
            iat: now,
            exp: now + ttl,
            brand_name: if body.brand_name.trim().is_empty() {
                "Webhook Portal".to_owned()
            } else {
                body.brand_name.trim().to_owned()
            },
            accent_color: if body.accent_color.trim().is_empty() {
                "#a3e635".to_owned()
            } else {
                body.accent_color.trim().to_owned()
            },
            can_write: !body.read_only,
        };
        match self.portal_signer.issue(&claims) {
            Ok(token) => {
                let portal_url = format!("http://localhost:{}/portal?token={token}", self.cfg.ui_port);
                let out = json!({
                    "token": token,
                    "tenant_id": claims.tenant_id,
                    "expires_at": claims.exp,
                    "portal_url": portal_url,
                    "iframe_html": format!(r#"<iframe src="{portal_url}" width="100%" height="760" frameborder="0"></iframe>"#),
                });
                resp.set_dynamic(201, "application/json", serde_json::to_vec(&out).unwrap());
            }
            Err(e) => {
                let out = json!({"error": e});
                resp.set_dynamic(400, "application/json", serde_json::to_vec(&out).unwrap());
            }
        }
    }

    /// Strict tenant-isolated self-service API powering the Embeddable Customer Portal.
    fn handle_portal_api(&self, method: &str, path: &str, req: &RequestView<'_>, resp: &mut Response) {
        let token = extract_portal_token(req);
        let claims = match self.portal_signer.verify(&token, now_unix_secs()) {
            Ok(c) => c,
            Err(e) => {
                let out = json!({"error": e});
                resp.set_dynamic(401, "application/json", serde_json::to_vec(&out).unwrap());
                return;
            }
        };

        match (method, path) {
            ("GET", "/api/portal/me") => {
                resp.set_dynamic(200, "application/json", serde_json::to_vec(&claims).unwrap());
            }
            ("GET", "/api/portal/endpoints") => {
                let routes = self.routes.read().unwrap().clone();
                let mut list: Vec<Value> = routes
                    .values()
                    .filter(|r| r.policy.tenant_id == claims.tenant_id)
                    .map(|r| {
                        let preview = if r.policy.outbound_secret.len() > 10 {
                            format!(
                                "{}••••{}",
                                &r.policy.outbound_secret[..6],
                                &r.policy.outbound_secret[r.policy.outbound_secret.len() - 4..]
                            )
                        } else if !r.policy.outbound_secret.is_empty() {
                            "••••••".to_owned()
                        } else {
                            String::new()
                        };
                        json!({
                            "slug": r.policy.slug,
                            "targets": r.policy.targets,
                            "active": r.policy.active,
                            "auto_disabled": r.auto_disabled.load(Ordering::Relaxed),
                            "event_types": r.policy.filter_rules.as_ref().map(|f| f.event_types.clone()).unwrap_or_default(),
                            "delivery_rate_per_sec": r.policy.delivery_rate_per_sec,
                            "max_in_flight": r.policy.max_in_flight,
                            "signing_secret_preview": preview,
                            "circuit": r.breaker.snapshot(),
                        })
                    })
                    .collect();
                list.sort_by(|a, b| a["slug"].as_str().cmp(&b["slug"].as_str()));
                let out = json!({"tenant_id": claims.tenant_id, "endpoints": list});
                resp.set_dynamic(200, "application/json", serde_json::to_vec(&out).unwrap());
            }
            ("POST", "/api/portal/endpoints") => {
                if !claims.can_write {
                    resp.set_static(403, br#"{"error":"read_only_portal_session"}"#);
                    return;
                }
                #[derive(Deserialize)]
                struct CreateEpReq {
                    target_url: String,
                    #[serde(default)]
                    slug: String,
                    #[serde(default)]
                    event_types: Vec<String>,
                    #[serde(default)]
                    delivery_rate_per_sec: f64,
                    #[serde(default)]
                    max_in_flight: usize,
                }
                let body: CreateEpReq = match serde_json::from_slice(req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        let out = json!({"error": format!("invalid endpoint payload: {e}")});
                        resp.set_dynamic(400, "application/json", serde_json::to_vec(&out).unwrap());
                        return;
                    }
                };
                if let Err(e) = validate_sink_target(&body.target_url, !self.cfg.strict_ssrf) {
                    let out = json!({"error": format!("invalid destination target: {e}")});
                    resp.set_dynamic(400, "application/json", serde_json::to_vec(&out).unwrap());
                    return;
                }

                let slug = if body.slug.trim().is_empty() {
                    format!("{}-{}", sanitize_slug(&claims.tenant_id), fast_random_hex(4))
                } else {
                    format!("{}-{}", sanitize_slug(&claims.tenant_id), sanitize_slug(&body.slug))
                };
                let raw_secret = fast_random_hex(24);
                let signing_secret = format!("whsec_{}", STANDARD.encode(raw_secret.as_bytes()));
                let filter_rules = if body.event_types.is_empty() {
                    None
                } else {
                    Some(FilterRules {
                        event_types: body.event_types,
                        ..Default::default()
                    })
                };
                let policy = RoutePolicy {
                    slug: slug.clone(),
                    tenant_id: claims.tenant_id.clone(),
                    direction: "outbound".into(),
                    targets: vec![body.target_url.trim().to_owned()],
                    provider: Provider::StandardWebhooks,
                    secret: String::new(),
                    outbound_secret: signing_secret.clone(),
                    dedupe_window_sec: 300,
                    filter_rules,
                    transform_rules: None,
                    custom_headers: BTreeMap::new(),
                    rate_limit_per_sec: 0.0,
                    rate_limit_burst: 0,
                    delivery_rate_per_sec: body.delivery_rate_per_sec.max(0.0),
                    max_in_flight: body.max_in_flight,
                    auto_disable_after: 50,
                    retry_strategy: "exponential".into(),
                    retry_base_delay_ms: 1000,
                    cb_threshold: 5,
                    cb_cooldown_sec: 30,
                    max_retries: self.cfg.max_retries,
                    timeout_ms: 5000,
                    active: true,
                };
                let compiled_rt = compile_single_route(policy, self.cfg.tolerance_sec, &self.default_signer);
                {
                    let mut guard = self.routes.write().unwrap();
                    let mut next = (**guard).clone_map_shallow();
                    next.insert(slug.clone(), compiled_rt);
                    *guard = Arc::new(next);
                }
                self.sync_routes_to_cluster();
                let out = json!({
                    "slug": slug,
                    "tenant_id": claims.tenant_id,
                    "target_url": body.target_url.trim(),
                    "outbound_signing_secret": signing_secret,
                });
                resp.set_dynamic(201, "application/json", serde_json::to_vec(&out).unwrap());
            }
            ("POST", p) if p.starts_with("/api/portal/endpoints/") && p.ends_with("/toggle") => {
                if !claims.can_write {
                    resp.set_static(403, br#"{"error":"read_only_portal_session"}"#);
                    return;
                }
                let slug = &p["/api/portal/endpoints/".len()..p.len() - "/toggle".len()];
                let mut guard = self.routes.write().unwrap();
                let mut next = (**guard).clone_map_shallow();
                let Some(rt) = next.get_mut(slug) else {
                    resp.set_static(404, br#"{"error":"endpoint_not_found"}"#);
                    return;
                };
                if rt.policy.tenant_id != claims.tenant_id {
                    resp.set_static(403, br#"{"error":"tenant_scope_denied"}"#);
                    return;
                }
                if rt.auto_disabled.load(Ordering::Relaxed) {
                    rt.auto_disabled.store(false, Ordering::SeqCst);
                    rt.consecutive_dlq.store(0, Ordering::Relaxed);
                    rt.policy.active = true;
                } else {
                    rt.policy.active = !rt.policy.active;
                }
                let active = rt.policy.active;
                *guard = Arc::new(next);
                drop(guard);
                self.sync_routes_to_cluster();
                let out = json!({"slug": slug, "active": active, "auto_disabled": false});
                resp.set_dynamic(200, "application/json", serde_json::to_vec(&out).unwrap());
            }
            ("POST", p) if p.starts_with("/api/portal/endpoints/") && p.ends_with("/rotate-secret") => {
                if !claims.can_write {
                    resp.set_static(403, br#"{"error":"read_only_portal_session"}"#);
                    return;
                }
                let slug = &p["/api/portal/endpoints/".len()..p.len() - "/rotate-secret".len()];
                let mut guard = self.routes.write().unwrap();
                let mut next = (**guard).clone_map_shallow();
                let Some(rt) = next.get_mut(slug) else {
                    resp.set_static(404, br#"{"error":"endpoint_not_found"}"#);
                    return;
                };
                if rt.policy.tenant_id != claims.tenant_id {
                    resp.set_static(403, br#"{"error":"tenant_scope_denied"}"#);
                    return;
                }
                let new_secret = format!("whsec_{}", STANDARD.encode(fast_random_hex(24).as_bytes()));
                rt.policy.outbound_secret = new_secret.clone();
                rt.outbound_signer = OutboundSigner::new(&new_secret);
                *guard = Arc::new(next);
                drop(guard);
                self.sync_routes_to_cluster();
                let out = json!({"slug": slug, "outbound_signing_secret": new_secret});
                resp.set_dynamic(200, "application/json", serde_json::to_vec(&out).unwrap());
            }
            ("POST", p) if p.starts_with("/api/portal/endpoints/") && p.ends_with("/test") => {
                if !claims.can_write {
                    resp.set_static(403, br#"{"error":"read_only_portal_session"}"#);
                    return;
                }
                let slug = &p["/api/portal/endpoints/".len()..p.len() - "/test".len()];
                let routes = self.routes.read().unwrap().clone();
                let Some(rt) = routes.get(slug) else {
                    resp.set_static(404, br#"{"error":"endpoint_not_found"}"#);
                    return;
                };
                if rt.policy.tenant_id != claims.tenant_id {
                    resp.set_static(403, br#"{"error":"tenant_scope_denied"}"#);
                    return;
                }
                let ev_id = fast_random_hex(12);
                let payload = json!({
                    "id": format!("evt_test_{ev_id}"),
                    "type": "hookguard.portal.test",
                    "tenant_id": claims.tenant_id,
                    "created_at": Utc::now().to_rfc3339(),
                    "data": {"message": "Synthetic test delivery from HookGuard Customer Portal"}
                })
                .to_string();
                let mut hdrs = BTreeMap::new();
                hdrs.insert("Content-Type".into(), vec!["application/json".into()]);
                let ev = CapturedEvent {
                    id: ev_id.clone(),
                    method: "POST".into(),
                    path: format!("/o/portal-test/{slug}"),
                    slug: slug.to_owned(),
                    tenant_id: claims.tenant_id.clone(),
                    event_type: "hookguard.portal.test".into(),
                    direction: "outbound".into(),
                    traceparent: TraceContext::from_traceparent_or_new("").to_traceparent(),
                    headers: hdrs,
                    payload_bytes: payload.len(),
                    payload,
                    verified: true,
                    verify_reason: "portal_test".into(),
                    verify_details: "Synthetic test triggered via Customer Portal".into(),
                    filtered: false,
                    filter_reason: String::new(),
                    delivery_state: "PENDING".into(),
                    received_at: Utc::now().to_rfc3339(),
                    attempts: Vec::new(),
                };
                self.finalize_accepted_event(ev, &routes, None, now_unix_secs());
                let out = json!({"status": "queued", "delivery_id": ev_id, "slug": slug});
                resp.set_dynamic(202, "application/json", serde_json::to_vec(&out).unwrap());
            }
            ("DELETE", p) if p.starts_with("/api/portal/endpoints/") => {
                if !claims.can_write {
                    resp.set_static(403, br#"{"error":"read_only_portal_session"}"#);
                    return;
                }
                let slug = &p["/api/portal/endpoints/".len()..];
                let mut guard = self.routes.write().unwrap();
                let mut next = (**guard).clone_map_shallow();
                match next.get(slug) {
                    Some(rt) if rt.policy.tenant_id == claims.tenant_id => {
                        next.remove(slug);
                        *guard = Arc::new(next);
                        drop(guard);
                        self.sync_routes_to_cluster();
                        let out = json!({"deleted": slug});
                        resp.set_dynamic(200, "application/json", serde_json::to_vec(&out).unwrap());
                    }
                    Some(_) => resp.set_static(403, br#"{"error":"tenant_scope_denied"}"#),
                    None => resp.set_static(404, br#"{"error":"endpoint_not_found"}"#),
                }
            }
            ("GET", "/api/portal/events") => {
                let events: Vec<CapturedEvent> = self
                    .history
                    .read()
                    .unwrap()
                    .snapshot()
                    .into_iter()
                    .filter(|e| e.tenant_id == claims.tenant_id)
                    .collect();
                let out = json!({"tenant_id": claims.tenant_id, "events": events});
                resp.set_dynamic(200, "application/json", serde_json::to_vec(&out).unwrap());
            }
            ("POST", p) if p.starts_with("/api/portal/events/") && p.ends_with("/replay") => {
                if !claims.can_write {
                    resp.set_static(403, br#"{"error":"read_only_portal_session"}"#);
                    return;
                }
                let id = &p["/api/portal/events/".len()..p.len() - "/replay".len()];
                let belongs = {
                    let h = self.history.read().unwrap();
                    h.events
                        .get(id)
                        .or_else(|| h.dlq.get(id).map(|d| &d.event))
                        .map(|e| e.tenant_id == claims.tenant_id)
                        .unwrap_or(false)
                };
                if !belongs {
                    resp.set_static(404, br#"{"error":"event_not_found"}"#);
                    return;
                }
                match self.replay_event(id, None, None) {
                    Some(attempts) => {
                        let out = json!({"event_id": id, "attempts": attempts});
                        resp.set_dynamic(200, "application/json", serde_json::to_vec(&out).unwrap());
                    }
                    None => resp.set_static(404, br#"{"error":"event_not_found"}"#),
                }
            }
            _ => resp.set_static(404, br#"{"error":"portal_route_not_found"}"#),
        }
    }
}

trait CloneRouteMap {
    fn clone_map_shallow(&self) -> HashMap<String, CompiledRoute>;
}

impl CloneRouteMap for HashMap<String, CompiledRoute> {
    fn clone_map_shallow(&self) -> HashMap<String, CompiledRoute> {
        let mut out = HashMap::with_capacity(self.len() + 1);
        for (k, v) in self {
            out.insert(
                k.clone(),
                CompiledRoute {
                    policy: v.policy.clone(),
                    verifier: v.verifier.clone(),
                    outbound_signer: v.outbound_signer.clone(),
                    filter: v.filter.clone(),
                    limiter: TokenBucket::new(v.policy.rate_limit_per_sec, v.policy.rate_limit_burst),
                    pacer: v.pacer.clone(),
                    concurrency: v.concurrency.clone(),
                    breaker: Arc::clone(&v.breaker),
                    auto_disabled: Arc::clone(&v.auto_disabled),
                    consecutive_dlq: Arc::clone(&v.consecutive_dlq),
                },
            );
        }
        out
    }
}

fn compile_single_route(
    pol: RoutePolicy,
    tolerance_sec: i64,
    default_signer: &OutboundSigner,
) -> CompiledRoute {
    let verifier = Verifier::new(pol.provider, &pol.secret, tolerance_sec);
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
    let pacer = TokenBucket::new(pol.delivery_rate_per_sec, 0).map(Arc::new);
    let concurrency = ConcurrencyCap::new(pol.max_in_flight).map(Arc::new);
    let breaker = Arc::new(CircuitBreaker::new(
        pol.cb_threshold,
        Duration::from_secs(pol.cb_cooldown_sec),
    ));
    CompiledRoute {
        policy: pol,
        verifier,
        outbound_signer: signer,
        filter,
        limiter,
        pacer,
        concurrency,
        breaker,
        auto_disabled: Arc::new(AtomicBool::new(false)),
        consecutive_dlq: Arc::new(AtomicI64::new(0)),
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
                    tenant_id: String::new(),
                    direction: "inbound".into(),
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
                    delivery_rate_per_sec: 0.0,
                    max_in_flight: 0,
                    auto_disable_after: 0,
                    retry_strategy: "exponential".into(),
                    retry_base_delay_ms: 1000,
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
                pacer: None,
                concurrency: None,
                breaker: Arc::new(CircuitBreaker::new(5, Duration::from_secs(30))),
                auto_disabled: Arc::new(AtomicBool::new(false)),
                consecutive_dlq: Arc::new(AtomicI64::new(0)),
            },
        );
    }
    for (slug, pol) in &cfg.route_policies {
        map.insert(
            slug.clone(),
            compile_single_route(pol.clone(), cfg.tolerance_sec, default_signer),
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
    let traceparent = TraceContext::from_traceparent_or_new(req.header_str("traceparent")).to_traceparent();
    let event_type = extract_event_type_hdr_fast(req).to_owned();
    CapturedEvent {
        id,
        method: String::from_utf8_lossy(req.method).into_owned(),
        path: full_path,
        slug: slug.to_owned(),
        tenant_id: String::new(),
        event_type,
        direction: "inbound".into(),
        traceparent,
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

fn parse_retry_after_secs(hdr: Option<&str>) -> Option<u64> {
    hdr?.trim().parse::<u64>().ok()
}

fn extract_bearer_or_key(req: &RequestView<'_>, alt_hdr: &str) -> String {
    let auth = req.header_str("Authorization").trim();
    if let Some(rest) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
        return rest.trim().to_owned();
    }
    req.header_str(alt_hdr).trim().to_owned()
}

fn extract_portal_token(req: &RequestView<'_>) -> String {
    let from_hdr = extract_bearer_or_key(req, "X-Hookguard-Portal-Token");
    if !from_hdr.is_empty() {
        return from_hdr;
    }
    let query = std::str::from_utf8(req.query).unwrap_or("");
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "token" {
                return v.trim().to_owned();
            }
        }
    }
    String::new()
}

fn ct_str_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn sanitize_slug(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c.to_ascii_lowercase() } else { '-' })
        .take(24)
        .collect();
    if s.is_empty() { "tenant".into() } else { s }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v070_bidirectional_portal_sinks_otlp_and_auto_disable() {
        // 1. Spawn a local HTTP receiver capturing Standard Webhooks + W3C traceparent.
        let received: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_clone = Arc::clone(&received);
        let receiver = Server::new(
            ServerConfig::default(),
            Arc::new(move |reqs, resps| {
                for (req, resp) in reqs.iter().zip(resps.iter_mut()) {
                    let tp = req.header_str("traceparent").to_owned();
                    let sig = req.header_str("webhook-signature").to_owned();
                    let body = String::from_utf8_lossy(req.body).into_owned();
                    rec_clone.lock().unwrap().push((tp, sig, body));
                    resp.set_static(200, br#"{"ok":true}"#);
                }
            }),
        )
        .spawn("127.0.0.1:0")
        .unwrap();
        let receiver_url = format!("http://{}/customer-hook", receiver.addr());

        // 2. Spawn a dead receiver (always 500) to verify auto-disable after 1 DLQ.
        let bad_receiver = Server::new(
            ServerConfig::default(),
            Arc::new(|reqs, resps| {
                for (_, resp) in reqs.iter().zip(resps.iter_mut()) {
                    resp.set_static(500, br#"{"error":"boom"}"#);
                }
            }),
        )
        .spawn("127.0.0.1:0")
        .unwrap();
        let bad_url = format!("http://{}/dead", bad_receiver.addr());

        // 3. Configure Gateway with Portal, Publish Key, and an NDJSON File Sink + Poison Endpoint.
        let tmp_sink = std::env::temp_dir().join(format!("hg-v070-sink-{}.ndjson", fast_random_hex(4)));
        let sink_uri = format!("file://{}", tmp_sink.display());
        let mut policies = BTreeMap::new();
        policies.insert(
            "acme-file-sink".into(),
            RoutePolicy {
                slug: "acme-file-sink".into(),
                tenant_id: "org_acme".into(),
                direction: "outbound".into(),
                targets: vec![sink_uri],
                provider: Provider::StandardWebhooks,
                secret: String::new(),
                outbound_secret: String::new(),
                dedupe_window_sec: 0,
                filter_rules: Some(FilterRules {
                    event_types: vec!["invoice.*".into()],
                    ..Default::default()
                }),
                transform_rules: None,
                custom_headers: BTreeMap::new(),
                rate_limit_per_sec: 0.0,
                rate_limit_burst: 0,
                delivery_rate_per_sec: 0.0,
                max_in_flight: 4,
                auto_disable_after: 0,
                retry_strategy: "linear".into(),
                retry_base_delay_ms: 50,
                cb_threshold: 5,
                cb_cooldown_sec: 30,
                max_retries: 0,
                timeout_ms: 2000,
                active: true,
            },
        );
        policies.insert(
            "poison-ep".into(),
            RoutePolicy {
                slug: "poison-ep".into(),
                tenant_id: "org_poison".into(),
                direction: "outbound".into(),
                targets: vec![bad_url],
                provider: Provider::StandardWebhooks,
                secret: String::new(),
                outbound_secret: String::new(),
                dedupe_window_sec: 0,
                filter_rules: None,
                transform_rules: None,
                custom_headers: BTreeMap::new(),
                rate_limit_per_sec: 0.0,
                rate_limit_burst: 0,
                delivery_rate_per_sec: 0.0,
                max_in_flight: 1,
                auto_disable_after: 1,
                retry_strategy: "linear".into(),
                retry_base_delay_ms: 50,
                cb_threshold: 5,
                cb_cooldown_sec: 30,
                max_retries: 0,
                timeout_ms: 2000,
                active: true,
            },
        );

        let test_pub_key = fast_random_hex(12);
        let test_portal_sec = fast_random_hex(16);
        let test_admin_key = fast_random_hex(12);
        let gw = Gateway::new(GatewayConfig {
            route_policies: policies,
            strict_ssrf: false,
            publish_api_key: test_pub_key.clone(),
            portal_secret: test_portal_sec,
            portal_admin_key: test_admin_key.clone(),
            worker_count: 4,
            quiet: true,
            ..Default::default()
        })
        .unwrap();

        let ingress = Server::new_async(ServerConfig::default(), gw.ingress_async_handler())
            .spawn("127.0.0.1:0")
            .unwrap();
        let ui = gw.spawn_ui("127.0.0.1:0").unwrap();
        let ui_base = format!("http://{}", ui.addr());
        let ing_base = format!("http://{}", ingress.addr());
        let client = ureq::AgentBuilder::new().timeout(Duration::from_secs(3)).build();

        // 4. Issue signed Portal Session for tenant `org_acme` and another for `org_other`.
        let sess_acme: Value = client
            .post(&format!("{ui_base}/api/portal-sessions"))
            .set("Authorization", &format!("Bearer {test_admin_key}"))
            .send_json(json!({"tenant_id": "org_acme", "brand_name": "Acme Cloud"}))
            .unwrap()
            .into_json()
            .unwrap();
        let tok_acme = sess_acme["token"].as_str().unwrap().to_owned();

        let sess_other: Value = client
            .post(&format!("{ui_base}/api/portal-sessions"))
            .set("Authorization", &format!("Bearer {test_admin_key}"))
            .send_json(json!({"tenant_id": "org_other"}))
            .unwrap()
            .into_json()
            .unwrap();
        let tok_other = sess_other["token"].as_str().unwrap().to_owned();

        // 5. Tenant `org_acme` creates a self-service HTTP webhook endpoint via Portal API.
        let created: Value = client
            .post(&format!("{ui_base}/api/portal/endpoints"))
            .set("Authorization", &format!("Bearer {tok_acme}"))
            .send_json(json!({
                "target_url": receiver_url,
                "event_types": ["invoice.*"],
                "delivery_rate_per_sec": 100
            }))
            .unwrap()
            .into_json()
            .unwrap();
        assert!(created["outbound_signing_secret"].as_str().unwrap().starts_with("whsec_"));

        // Verify strict tenant isolation: `org_other` sees 0 endpoints!
        let other_eps: Value = client
            .get(&format!("{ui_base}/api/portal/endpoints"))
            .set("Authorization", &format!("Bearer {tok_other}"))
            .call()
            .unwrap()
            .into_json()
            .unwrap();
        assert_eq!(other_eps["endpoints"].as_array().unwrap().len(), 0);

        // 6. Publish a Bidirectional WaaS event to `org_acme` (`invoice.paid`) with W3C traceparent!
        let pub_res: Value = client
            .post(&format!("{ing_base}/o/publish"))
            .set("Authorization", &format!("Bearer {test_pub_key}"))
            .set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .send_json(json!({
                "tenant_id": "org_acme",
                "event_type": "invoice.paid",
                "payload": {"invoice_id": "inv_999", "amount": 49900}
            }))
            .unwrap()
            .into_json()
            .unwrap();
        assert_eq!(pub_res["matched_endpoints"].as_u64(), Some(2));

        // 7. Publish to `org_poison` and confirm automatic endpoint disable after 1 DLQ.
        let _ = client
            .post(&format!("{ing_base}/o/publish"))
            .set("Authorization", &format!("Bearer {test_pub_key}"))
            .send_json(json!({
                "tenant_id": "org_poison",
                "event_type": "test.fail",
                "payload": {"fail": true}
            }))
            .unwrap();

        // Wait up to 2s for async worker deliveries.
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if !received.lock().unwrap().is_empty()
                && tmp_sink.exists()
                && gw.endpoints_auto_disabled.load(Ordering::Relaxed) >= 1
            {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }

        // Assert HTTP delivery got Standard Webhooks v1 signature AND propagated traceparent!
        let got = received.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert!(got[0].0.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));
        assert!(got[0].1.starts_with("v1,"));
        assert!(got[0].2.contains("inv_999"));

        // Assert NDJSON File Sink received the event!
        let ndjson = fs::read_to_string(&tmp_sink).unwrap();
        assert!(ndjson.contains("inv_999"));

        // Assert Poison Endpoint auto-disabled!
        assert_eq!(gw.endpoints_auto_disabled.load(Ordering::Relaxed), 1);

        // Clean up
        ingress.close();
        ui.close();
        receiver.close();
        bad_receiver.close();
        gw.close();
        let _ = fs::remove_file(&tmp_sink);
    }
}
