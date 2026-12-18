use hookguard_core::crypto::{sample_payload, sign_request, Provider};
use hookguard_core::wal::{SyncMode, WalStats};
use hookguard_core::{fast_random_hex, now_unix_secs};
use hookguard_edge::{build_wire_request, run_pipelined_load_mio, PipeConn, Server, ServerConfig};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::gateway::{Gateway, GatewayConfig};

#[derive(Debug, Clone)]
pub struct BenchOptions {
    pub target_url: String,
    pub mode: String,
    pub provider: Provider,
    pub secret: String,
    pub concurrency: usize,
    pub pipeline: usize,
    pub shards: usize,
    pub duration: Duration,
    pub payload_bytes: usize,
    pub chaos: bool,
    pub chaos_events: usize,
    pub json_output: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScenarioResult {
    pub name: String,
    pub mode: String,
    pub provider: String,
    pub concurrency: usize,
    pub pipeline: usize,
    pub payload_bytes: usize,
    pub duration_sec: f64,
    pub total_requests: i64,
    pub accepted_2xx: i64,
    pub errors: i64,
    pub req_per_sec: f64,
    pub mb_per_sec: f64,
    pub min_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub p999_ms: f64,
    pub max_ms: f64,
    pub crypto_sanity_passed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wal_stats: Option<WalStats>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChaosResult {
    pub total_sent: usize,
    pub accepted_202: usize,
    pub delivered_before_kill: usize,
    pub in_flight_at_kill: usize,
    pub killed_pid: u32,
    pub delivered_after_recovery: usize,
    pub lost_events: usize,
    pub recovery_duration_ms: u64,
    pub encrypted_wal: bool,
    pub zero_loss_verified: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BenchReport {
    pub engine: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
    pub num_cpu: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scenarios: Vec<ScenarioResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chaos: Option<ChaosResult>,
}

pub fn run_bench(mut opts: BenchOptions) -> Result<BenchReport, String> {
    let cpus = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    if opts.concurrency == 0 {
        opts.concurrency = (cpus * 8).clamp(16, 64);
    }
    opts.pipeline = opts.pipeline.clamp(1, 128);
    if opts.duration.is_zero() {
        opts.duration = Duration::from_secs(2);
    }
    if opts.payload_bytes == 0 {
        opts.payload_bytes = 512;
    }
    if opts.secret.trim().is_empty() && opts.target_url.trim().is_empty() {
        if opts.provider == Provider::StandardWebhooks {
            use base64::engine::general_purpose::STANDARD;
            use base64::Engine;
            let raw = fast_random_hex(16);
            opts.secret = format!("whsec_{}", STANDARD.encode(raw.as_bytes()));
        } else {
            opts.secret = format!("bench_{}", fast_random_hex(16));
        }
    }

    let mut report = BenchReport {
        engine: "rust-zero-gc",
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        num_cpu: cpus,
        scenarios: Vec::new(),
        chaos: None,
    };

    if opts.chaos {
        let chaos = run_chaos(opts.chaos_events.max(20))?;
        report.chaos = Some(chaos);
        if opts.json_output {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
        } else {
            print_report(&report);
        }
        return Ok(report);
    }

    if !opts.target_url.trim().is_empty() {
        let res = run_live_target(&opts)?;
        report.scenarios.push(res);
    } else {
        let mode = opts.mode.trim().to_ascii_lowercase();
        let modes: Vec<&str> = match mode.as_str() {
            "" | "all" => vec!["keepalive", "pipelined", "wal-sync", "wal-encrypted"],
            "keepalive" => vec!["keepalive"],
            "memory" | "pipelined" => vec!["pipelined"],
            "wal-sync" => vec!["wal-sync"],
            "wal-encrypted" => vec!["wal-encrypted"],
            "wal-fullfsync" => vec!["wal-fullfsync"],
            "wal-async" => vec!["wal-async"],
            other => {
                return Err(format!(
                    "unsupported --mode {other:?} (expected all|keepalive|pipelined|wal-sync|wal-encrypted|wal-fullfsync|wal-async)"
                ));
            }
        };
        for m in modes {
            let res = run_self_contained(m, &opts)?;
            report.scenarios.push(res);
        }
    }

    if opts.json_output {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        print_report(&report);
    }
    Ok(report)
}

fn run_self_contained(mode: &str, opts: &BenchOptions) -> Result<ScenarioResult, String> {
    let mut tmp_dir: Option<PathBuf> = None;
    let mut pipeline = opts.pipeline;
    let mut cfg = GatewayConfig {
        provider: opts.provider,
        ingress_secret: opts.secret.clone(),
        disable_history: true,
        quiet: true,
        worker_count: 1,
        wal_shards: opts.shards,
        ..Default::default()
    };

    let label = match mode {
        "keepalive" => {
            pipeline = 1;
            "Verified Edge (Rust Zero-GC Keep-Alive, P=1)".to_owned()
        }
        "pipelined" => {
            format!("Verified Edge (Rust Zero-GC Pipelined, P={pipeline})")
        }
        "wal-sync" => {
            let dir = std::env::temp_dir().join(format!("hg-rust-bench-wal-{}", fast_random_hex(6)));
            tmp_dir = Some(dir.clone());
            cfg.wal_dir = Some(dir);
            cfg.wal_sync_mode = SyncMode::GroupCommit;
            format!("Verified Edge + Hardware-CRC32C WAL (strict fsync before 202, P={pipeline})")
        }
        "wal-encrypted" => {
            let dir = std::env::temp_dir().join(format!("hg-rust-bench-ewal-{}", fast_random_hex(6)));
            tmp_dir = Some(dir.clone());
            let mut key = [0u8; 32];
            let _ = getrandom::getrandom(&mut key);
            cfg.wal_dir = Some(dir);
            cfg.wal_sync_mode = SyncMode::GroupCommit;
            cfg.wal_encryption_key = Some(key);
            format!("Verified Edge + AES-256-GCM CRC32C WAL (strict fsync before 202, P={pipeline})")
        }
        "wal-fullfsync" => {
            let dir = std::env::temp_dir().join(format!("hg-rust-bench-fwal-{}", fast_random_hex(6)));
            tmp_dir = Some(dir.clone());
            cfg.wal_dir = Some(dir);
            cfg.wal_sync_mode = SyncMode::FullFsync;
            format!("Verified Edge + Hardware-CRC32C WAL (F_FULLFSYNC / sync_all before 202, P={pipeline})")
        }
        "wal-async" => {
            let dir = std::env::temp_dir().join(format!("hg-rust-bench-awal-{}", fast_random_hex(6)));
            tmp_dir = Some(dir.clone());
            cfg.wal_dir = Some(dir);
            cfg.wal_sync_mode = SyncMode::Async;
            format!("Verified Edge + Hardware-CRC32C WAL (async page-cache, P={pipeline})")
        }
        _ => unreachable!(),
    };

    let gw = Gateway::new(cfg)?;
    let handle = Server::new_async(
        ServerConfig {
            max_pipeline_batch: pipeline.max(64),
            ..Default::default()
        },
        gw.ingress_async_handler(),
    )
    .spawn("127.0.0.1:0")
    .map_err(|e| format!("spawn edge server: {e}"))?;

    let addr = handle.addr().to_string();
    let res = run_tcp_bench(&label, mode, &addr, "/i/bench", pipeline, opts, Some(&gw));

    handle.close();
    gw.close();
    if let Some(dir) = tmp_dir {
        let _ = fs::remove_dir_all(dir);
    }
    res
}

fn run_live_target(opts: &BenchOptions) -> Result<ScenarioResult, String> {
    let url = opts.target_url.trim();
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| "live --url benchmark currently expects http:// target".to_owned())?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let addr = if host_port.contains(':') {
        host_port.to_owned()
    } else {
        format!("{host_port}:80")
    };
    run_tcp_bench(
        &format!("Live Target ({url})"),
        "live",
        &addr,
        path,
        opts.pipeline,
        opts,
        None,
    )
}

fn build_sized_payload(provider: Provider, target_bytes: usize) -> Vec<u8> {
    let base = sample_payload(provider, now_unix_secs());
    if base.len() >= target_bytes {
        return base;
    }
    let pad_need = target_bytes - base.len();
    if pad_need > 16 && base.ends_with(b"}") {
        let mut out = Vec::with_capacity(target_bytes + 16);
        out.extend_from_slice(&base[..base.len() - 1]);
        out.extend_from_slice(br#","pad":""#);
        out.resize(out.len() + (pad_need - 10), b'x');
        out.extend_from_slice(br#""}"#);
        return out;
    }
    base
}

fn run_tcp_bench(
    name: &str,
    mode: &str,
    addr: &str,
    path: &str,
    pipeline: usize,
    opts: &BenchOptions,
    local_gw: Option<&Arc<Gateway>>,
) -> Result<ScenarioResult, String> {
    let payload = build_sized_payload(opts.provider, opts.payload_bytes);
    let signed = sign_request(opts.provider, &opts.secret, payload.clone(), now_unix_secs())?;
    let wire_valid = build_wire_request("POST", path, addr, &signed.headers, &signed.payload);

    let mut crypto_sanity = false;
    if local_gw.is_some() && !opts.secret.trim().is_empty() {
        let mut pc = PipeConn::connect(addr, Duration::from_secs(3))
            .map_err(|e| format!("sanity dial {addr}: {e}"))?;
        let ok_code = pc
            .do_one(&wire_valid)
            .map_err(|e| format!("sanity valid request failed: {e}"))?;
        let mut bad_hdrs = signed.headers.clone();
        bad_hdrs.insert(
            signed.signature_header.clone(),
            "t=1700000000,v1=0000000000000000000000000000000000000000000000000000000000000000"
                .into(),
        );
        let wire_bad = build_wire_request("POST", path, addr, &bad_hdrs, &signed.payload);
        let bad_code = pc
            .do_one(&wire_bad)
            .map_err(|e| format!("sanity tampered request failed: {e}"))?;
        if ok_code != 202 || bad_code != 401 {
            return Err(format!(
                "cryptographic sanity check failed: valid={ok_code}, tampered={bad_code}"
            ));
        }
        crypto_sanity = true;
    }

    let mut burst = Vec::with_capacity(wire_valid.len() * pipeline);
    for _ in 0..pipeline {
        burst.extend_from_slice(&wire_valid);
    }
    let burst = Arc::new(burst);

    let load = run_pipelined_load_mio(addr, burst, pipeline, opts.concurrency, opts.duration)?;
    let mut merged = load.latency_samples_ns;
    merged.sort_unstable();
    let total = load.total_requests;
    let secs = load.elapsed.as_secs_f64().max(0.001);
    let rps = (total as f64) / secs;
    let mbps = ((total as f64) * (signed.payload.len() as f64)) / (1024.0 * 1024.0) / secs;

    Ok(ScenarioResult {
        name: name.to_owned(),
        mode: mode.to_owned(),
        provider: opts.provider.as_str().to_owned(),
        concurrency: opts.concurrency,
        pipeline,
        payload_bytes: signed.payload.len(),
        duration_sec: secs,
        total_requests: total,
        accepted_2xx: load.accepted_2xx,
        errors: load.errors,
        req_per_sec: rps,
        mb_per_sec: mbps,
        min_ms: pct_ms(&merged, 0.0),
        p50_ms: pct_ms(&merged, 0.50),
        p95_ms: pct_ms(&merged, 0.95),
        p99_ms: pct_ms(&merged, 0.99),
        p999_ms: pct_ms(&merged, 0.999),
        max_ms: pct_ms(&merged, 1.0),
        crypto_sanity_passed: crypto_sanity,
        wal_stats: local_gw.and_then(|g| g.wal_stats()),
    })
}

/// Spawns the real `hookguard` OS process in `serve` mode with AES-256-GCM
/// strict-fsync WAL, blasts `total_events` signed Stripe webhooks against a
/// throttled local receiver, sends `SIGKILL` (`kill -9`) mid-flight, restarts
/// on the same WAL, and proves 0 lost events.
pub fn run_chaos(total_events: usize) -> Result<ChaosResult, String> {
    let exe = std::env::current_exe().map_err(|e| format!("locate current exe: {e}"))?;
    let tmp_dir = std::env::temp_dir().join(format!("hg-rust-chaos-{}", fast_random_hex(6)));
    let wal_dir = tmp_dir.join("wal");
    fs::create_dir_all(&wal_dir).map_err(|e| format!("mkdir chaos wal: {e}"))?;

    let mut enc_key = [0u8; 32];
    let _ = getrandom::getrandom(&mut enc_key);
    let enc_hex = hex::encode(enc_key);
    let secret = format!("chaos_{}", fast_random_hex(12));

    let ingress_port = alloc_free_port()?;
    let ingress_addr = format!("127.0.0.1:{ingress_port}");

    let delivered_ids: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let throttle_ms = Arc::new(AtomicU64::new(50));

    let rec_ids = Arc::clone(&delivered_ids);
    let rec_delay = Arc::clone(&throttle_ms);
    let receiver = Server::new(
        ServerConfig::default(),
        Arc::new(move |reqs, resps| {
            let d = rec_delay.load(Ordering::Relaxed);
            if d > 0 {
                thread::sleep(Duration::from_millis(d));
            }
            for (req, resp) in reqs.iter().zip(resps.iter_mut()) {
                let ev_id = req.header_str("X-Hookguard-Event");
                if !ev_id.is_empty() {
                    rec_ids.lock().unwrap().insert(ev_id.to_owned());
                }
                resp.set_static(200, br#"{"ok":true}"#);
            }
        }),
    )
    .spawn("127.0.0.1:0")
    .map_err(|e| format!("spawn chaos receiver: {e}"))?;
    let receiver_url = format!("http://{}/hook", receiver.addr());

    let start_child = || -> Result<std::process::Child, String> {
        let mut child = Command::new(&exe)
            .args([
                "serve",
                "--port",
                &ingress_port.to_string(),
                "--no-ui",
                "--quiet",
                "--allow-localhost",
                "--provider",
                "stripe",
                "--secret",
                &secret,
                "--forward",
                &receiver_url,
                "--data",
                wal_dir.to_str().unwrap(),
                "--sync",
                "group-commit",
                "--encryption-key",
                &enc_hex,
                "--workers",
                "4",
                "--max-retries",
                "3",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn hookguard serve: {e}"))?;

        if let Err(e) = wait_healthy(&ingress_addr, Duration::from_secs(5)) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        Ok(child)
    };

    let mut proc1 = start_child()?;
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(3))
        .build();
    let mut accepted_ids = Vec::with_capacity(total_events);
    let now = now_unix_secs();

    for i in 0..total_events {
        let payload = format!(
            r#"{{"id":"evt_chaos_{i:04}","type":"payment_intent.succeeded","amount":{}}}"#,
            1000 + i
        )
        .into_bytes();
        let signed = sign_request(Provider::Stripe, &secret, payload, now)?;
        let mut req = agent.post(&format!("http://{ingress_addr}/i/stripe"));
        for (k, v) in &signed.headers {
            req = req.set(k, v);
        }
        match req.send_bytes(&signed.payload) {
            Ok(resp) if resp.status() == 202 => {
                if let Ok(v) = resp.into_json::<Value>() {
                    if let Some(id) = v.get("delivery_id").and_then(|x| x.as_str()) {
                        accepted_ids.push(id.to_owned());
                    }
                }
            }
            Ok(resp) => {
                let _ = proc1.kill();
                let _ = proc1.wait();
                let _ = fs::remove_dir_all(&tmp_dir);
                return Err(format!("chaos POST {i} returned status {}", resp.status()));
            }
            Err(e) => {
                let _ = proc1.kill();
                let _ = proc1.wait();
                let _ = fs::remove_dir_all(&tmp_dir);
                return Err(format!("chaos POST {i} failed: {e}"));
            }
        }
    }

    // Allow a subset of events to deliver before firing SIGKILL so we prove both
    // partial-progress deduplication and full in-flight WAL recovery.
    let settle_deadline = Instant::now() + Duration::from_millis(250);
    while Instant::now() < settle_deadline {
        if delivered_ids.lock().unwrap().len() >= 12 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let delivered_before = delivered_ids.lock().unwrap().len();
    let killed_pid = proc1.id();

    // Real SIGKILL (kill -9) right in the middle of delivery!
    let _ = proc1.kill();
    let _ = proc1.wait();

    // Remove receiver throttle and restart hookguard serve on the exact same WAL.
    throttle_ms.store(0, Ordering::Relaxed);
    let rec_start = Instant::now();
    let mut proc2 = start_child()?;

    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if delivered_ids.lock().unwrap().len() >= accepted_ids.len() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let rec_ms = rec_start.elapsed().as_millis() as u64;

    let _ = proc2.kill();
    let _ = proc2.wait();
    receiver.close();
    let _ = fs::remove_dir_all(&tmp_dir);

    let got_set = delivered_ids.lock().unwrap();
    let missing = accepted_ids
        .iter()
        .filter(|id| !got_set.contains(*id))
        .count();

    Ok(ChaosResult {
        total_sent: total_events,
        accepted_202: accepted_ids.len(),
        delivered_before_kill: delivered_before,
        in_flight_at_kill: accepted_ids.len().saturating_sub(delivered_before),
        killed_pid,
        delivered_after_recovery: got_set.len(),
        lost_events: missing,
        recovery_duration_ms: rec_ms,
        encrypted_wal: true,
        zero_loss_verified: missing == 0 && accepted_ids.len() == total_events,
    })
}

fn alloc_free_port() -> Result<u16, String> {
    let ln = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind ephemeral port: {e}"))?;
    let port = ln.local_addr().map_err(|e| e.to_string())?.port();
    drop(ln);
    Ok(port)
}

fn wait_healthy(addr: &str, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_millis(300))
        .build();
    let url = format!("http://{addr}/healthz");
    while Instant::now() < deadline {
        if let Ok(resp) = agent.get(&url).call() {
            if resp.status() == 200 {
                return Ok(());
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    Err(format!("timed out waiting for {addr}/healthz"))
}

fn pct_ms(sorted_ns: &[u64], p: f64) -> f64 {
    if sorted_ns.is_empty() {
        return 0.0;
    }
    let idx = if p <= 0.0 {
        0
    } else if p >= 1.0 {
        sorted_ns.len() - 1
    } else {
        ((sorted_ns.len() - 1) as f64 * p) as usize
    };
    (sorted_ns[idx] as f64) / 1_000_000.0
}

fn print_report(r: &BenchReport) {
    println!(
        "\n  \x1b[32;1mHookGuard Rust Zero-GC Engine Benchmark\x1b[0m  ({}/{} · {} CPUs · {})",
        r.os, r.arch, r.num_cpu, r.engine
    );
    println!("  {}", "─".repeat(78));

    for s in &r.scenarios {
        println!("\n  \x1b[1m{}\x1b[0m", s.name);
        let sanity = if s.crypto_sanity_passed {
            "  \x1b[32m✓ crypto verified (valid=202, tampered=401)\x1b[0m"
        } else {
            ""
        };
        println!(
            "  Provider: {:<12}  Payload: {} B  Conns: {}  Pipeline: {}  Dur: {:.2}s{}",
            s.provider, s.payload_bytes, s.concurrency, s.pipeline, s.duration_sec, sanity
        );
        println!(
            "  Throughput : \x1b[32;1m{:12.0} req/s\x1b[0m  ({:.2} MB/s)   Accepted: {}   Errors: {}",
            s.req_per_sec, s.mb_per_sec, s.accepted_2xx, s.errors
        );
        let lat_kind = if s.pipeline > 1 {
            format!("Burst({})", s.pipeline)
        } else {
            "Req Latency".to_owned()
        };
        println!(
            "  {:<11}: min={:.2}ms  p50={:.2}ms  p95={:.2}ms  p99={:.2}ms  p99.9={:.2}ms  max={:.2}ms",
            lat_kind, s.min_ms, s.p50_ms, s.p95_ms, s.p99_ms, s.p999_ms, s.max_ms
        );
        if let Some(ref st) = s.wal_stats {
            let enc = if st.encrypted {
                "AES-256-GCM + CRC32C"
            } else {
                "CRC32C"
            };
            let unit = if st.sync_mode == "group_commit" || st.sync_mode == "full_fsync" {
                "recs/fsync"
            } else {
                "recs/write"
            };
            println!(
                "  WAL Durable: records={}  fsyncs={}  avg_batch={:.1} {}  last_fsync={}µs  ({})",
                st.records_written, st.fsync_count, st.avg_batch_size, unit, st.last_fsync_micros, enc
            );
        }
    }

    if let Some(ref c) = r.chaos {
        println!("\n  \x1b[33;1m⚡ CHAOS PROOF — Real SIGKILL (kill -9) Mid-Flight Crash Recovery\x1b[0m");
        println!(
            "  Signed Webhooks Accepted (202) : {} / {} (AES-256-GCM CRC32C WAL, strict fsync)",
            c.accepted_202, c.total_sent
        );
        println!(
            "  Delivered Before SIGKILL       : {}  ({} still in-flight in WAL when PID {} was killed)",
            c.delivered_before_kill, c.in_flight_at_kill, c.killed_pid
        );
        println!(
            "  Delivered After Restart        : {} / {} (recovery completed in {}ms)",
            c.delivered_after_recovery, c.accepted_202, c.recovery_duration_ms
        );
        if c.zero_loss_verified {
            println!("  Lost Webhooks                  : \x1b[32;1m0  ✓ ZERO-LOSS DURABILITY PROVEN\x1b[0m");
        } else {
            println!(
                "  Lost Webhooks                  : \x1b[31;1m{}  ✗ LOSS DETECTED\x1b[0m",
                c.lost_events
            );
        }
    }
    println!();
}
