mod bench;
mod control_plane;
mod gateway;
mod tls;
mod tunnel;

use bench::{run_bench, BenchOptions};
use control_plane::ApiClient;
use gateway::{decode_wal_key, load_manifest_file, Gateway, GatewayConfig};
use hookguard_core::cluster::ClusterRole;
use hookguard_core::crypto::{sample_payload, sign_request, Provider, Verifier};
use hookguard_core::now_unix_secs;
use hookguard_core::wal::SyncMode;
use hookguard_edge::{Server, ServerConfig};
use serde_json::json;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tls::OutboundTransportConfig;
use tunnel::PublicTunnel;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(unix)]
static RELOAD_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_sighup(_: libc::c_int) {
    RELOAD_REQUESTED.store(true, Ordering::SeqCst);
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Err(err) = dispatch(&args) {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn dispatch(args: &[String]) -> Result<(), String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return Ok(());
    }

    match args[0].as_str() {
        "version" | "--version" | "-v" => {
            println!("hookguard {VERSION} (rust-zero-gc)");
            Ok(())
        }
        "serve" => run_serve(&args[1..]),
        "dev" => run_dev(&args[1..]),
        "bench" => run_bench_cmd(&args[1..]),
        "trigger" => run_trigger(&args[1..]),
        "verify" => run_verify(&args[1..]),
        "status" => run_status(&args[1..]),
        "endpoints" => run_endpoints(&args[1..]),
        "events" => run_events(&args[1..]),
        "dlq" => run_dlq(&args[1..]),
        "export" => run_export(&args[1..]),
        "apply" => run_apply(&args[1..]),
        "test-delivery" => run_test_delivery(&args[1..]),
        other => {
            print_usage();
            Err(format!("unknown command {other:?}"))
        }
    }
}

fn print_usage() {
    print!(
        r#"HookGuard CLI {VERSION} (Zero-GC Rust) — Self-hosted webhook gateway & control plane

Usage:
  hookguard <command> [flags]

Single-Binary & Local Commands (zero Docker / Postgres / Redis required):
  serve           Run Zero-GC single-binary or Active-Active HA cluster gateway (--cluster-redis, 16 providers,
                  12 Event Sinks, Outbound WaaS, embeddable /portal, mTLS/CA/proxy, OTLP, AES-GCM WAL & /metrics)
  dev             Start local webhook gateway, Obsidian inspector UI & instant public HTTPS tunnel (--public)
  bench           Run Zero-GC TCP + crypto + strict fsync WAL benchmark & live SIGKILL chaos proof (--chaos)
  trigger         Send a cryptographically signed webhook (16 providers incl. Stripe, Discord Ed25519, Vercel, Twilio)
  verify          Verify a webhook signature offline from stdin

Control-Plane Commands (uses HOOKGUARD_URL & HOOKGUARD_API_KEY):
  status          Show management health, SLOs, queue lag, and DLQ depth
  endpoints       Manage endpoints (list, get, create, pause, resume, delete, rotate-secret)
  events          List or inspect persisted webhook events (list, inspect)
  dlq             Triage and safely replay Dead-Letter Queue items (list, diagnose, replay)
  export          Export endpoints as a declarative GitOps JSON manifest
  apply           Apply a declarative GitOps manifest (--dry-run supported, expands ${{ENV_VAR}})
  test-delivery   Queue a synthetic test webhook to an endpoint
  version         Print CLI version

Quick Examples:
  hookguard bench
  hookguard bench --chaos
  hookguard dev --public --route stripe=http://localhost:4001/billing --provider stripe --secret dev_secret
  hookguard serve --config hookguard.endpoints.json --data ./hookguard-wal
  hookguard trigger --url http://localhost:8080/i/stripe --provider stripe --secret dev_secret
"#
    );
}

fn parse_duration(raw: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if let Some(ms) = s.strip_suffix("ms") {
        return ms
            .parse::<u64>()
            .map(Duration::from_millis)
            .map_err(|_| format!("invalid duration {raw:?}"));
    }
    if let Some(sec) = s.strip_suffix('s') {
        return sec
            .parse::<u64>()
            .map(Duration::from_secs)
            .map_err(|_| format!("invalid duration {raw:?}"));
    }
    if let Some(min) = s.strip_suffix('m') {
        return min
            .parse::<u64>()
            .map(|v| Duration::from_secs(v * 60))
            .map_err(|_| format!("invalid duration {raw:?}"));
    }
    s.parse::<u64>()
        .map(Duration::from_secs)
        .map_err(|_| format!("invalid duration {raw:?}"))
}

fn run_serve(args: &[String]) -> Result<(), String> {
    let mut config_path: Option<PathBuf> = None;
    let mut data_dir = PathBuf::from("./hookguard-wal");
    let mut sync_str = "group-commit".to_owned();
    let mut shards = 0usize;
    let mut enc_key_raw = env::var("HOOKGUARD_ENCRYPTION_KEY").unwrap_or_default();
    let mut port: u16 = 8080;
    let mut ui_port: u16 = 4040;
    let mut no_ui = false;
    let mut allow_localhost = false;
    let mut alert_webhook = env::var("HOOKGUARD_ALERT_WEBHOOK").unwrap_or_default();
    let mut otlp_endpoint = env::var("OTEL_EXPORTER_OTLP_ENDPOINT").unwrap_or_default();
    let mut publish_api_key = env::var("HOOKGUARD_PUBLISH_KEY").unwrap_or_default();
    let mut portal_secret = env::var("HOOKGUARD_PORTAL_SECRET").unwrap_or_default();
    let mut portal_admin_key = env::var("HOOKGUARD_PORTAL_ADMIN_KEY").unwrap_or_default();
    let mut ca_cert_path = env::var("HOOKGUARD_CA_CERT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let mut mtls_cert_path = env::var("HOOKGUARD_MTLS_CERT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let mut mtls_key_path = env::var("HOOKGUARD_MTLS_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let mut outbound_proxy = env::var("HOOKGUARD_OUTBOUND_PROXY")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut cluster_redis_url = env::var("HOOKGUARD_CLUSTER_REDIS").unwrap_or_default();
    let mut cluster_mode_str = env::var("HOOKGUARD_CLUSTER_MODE").unwrap_or_else(|_| "all".into());
    let mut cluster_node_id = env::var("HOOKGUARD_NODE_ID").unwrap_or_default();
    let mut cluster_claim_idle_ms: u64 = env::var("HOOKGUARD_CLUSTER_CLAIM_IDLE_MS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(30_000);
    let mut quiet = false;
    let mut workers = 64usize;
    let mut forward_urls: Vec<String> = Vec::new();
    let mut simple_routes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut provider_str = "generic".to_owned();
    let mut secret = String::new();
    let mut outbound_secret = String::new();
    let mut tolerance_sec = 300i64;
    let mut max_retries = 5usize;
    let mut dedupe_window = 300i64;
    let mut filter_events: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match a {
            "--config" => config_path = Some(PathBuf::from(next(&mut i, "--config")?)),
            "--data" => data_dir = PathBuf::from(next(&mut i, "--data")?),
            "--sync" => sync_str = next(&mut i, "--sync")?,
            "--shards" => shards = next(&mut i, "--shards")?.parse().map_err(|_| "invalid --shards")?,
            "--encryption-key" => enc_key_raw = next(&mut i, "--encryption-key")?,
            "--port" => port = next(&mut i, "--port")?.parse().map_err(|_| "invalid --port")?,
            "--ui-port" => ui_port = next(&mut i, "--ui-port")?.parse().map_err(|_| "invalid --ui-port")?,
            "--no-ui" => no_ui = true,
            "--allow-localhost" => allow_localhost = true,
            "--alert-webhook" => alert_webhook = next(&mut i, "--alert-webhook")?,
            "--otlp-endpoint" => otlp_endpoint = next(&mut i, "--otlp-endpoint")?,
            "--publish-key" => publish_api_key = next(&mut i, "--publish-key")?,
            "--portal-secret" => portal_secret = next(&mut i, "--portal-secret")?,
            "--portal-admin-key" => portal_admin_key = next(&mut i, "--portal-admin-key")?,
            "--ca-cert" => ca_cert_path = Some(PathBuf::from(next(&mut i, "--ca-cert")?)),
            "--mtls-cert" => mtls_cert_path = Some(PathBuf::from(next(&mut i, "--mtls-cert")?)),
            "--mtls-key" => mtls_key_path = Some(PathBuf::from(next(&mut i, "--mtls-key")?)),
            "--outbound-proxy" => outbound_proxy = Some(next(&mut i, "--outbound-proxy")?),
            "--cluster-redis" => cluster_redis_url = next(&mut i, "--cluster-redis")?,
            "--cluster-mode" => cluster_mode_str = next(&mut i, "--cluster-mode")?,
            "--node-id" => cluster_node_id = next(&mut i, "--node-id")?,
            "--cluster-claim-idle-ms" => {
                cluster_claim_idle_ms = next(&mut i, "--cluster-claim-idle-ms")?
                    .parse()
                    .map_err(|_| "invalid --cluster-claim-idle-ms")?;
            }
            "--quiet" => quiet = true,
            "--workers" => workers = next(&mut i, "--workers")?.parse().map_err(|_| "invalid --workers")?,
            "--forward" => {
                for p in next(&mut i, "--forward")?.split(',') {
                    if !p.trim().is_empty() {
                        forward_urls.push(p.trim().to_owned());
                    }
                }
            }
            "--route" => {
                let raw = next(&mut i, "--route")?;
                let Some((slug, targets)) = raw.split_once('=') else {
                    return Err(format!("invalid --route {raw:?} (expected <slug>=<target_url>)"));
                };
                let entry = simple_routes.entry(slug.trim().to_owned()).or_default();
                for t in targets.split(',') {
                    if !t.trim().is_empty() {
                        entry.push(t.trim().to_owned());
                    }
                }
            }
            "--provider" => provider_str = next(&mut i, "--provider")?,
            "--secret" => secret = next(&mut i, "--secret")?,
            "--outbound-secret" => outbound_secret = next(&mut i, "--outbound-secret")?,
            "--tolerance-sec" => tolerance_sec = next(&mut i, "--tolerance-sec")?.parse().map_err(|_| "invalid --tolerance-sec")?,
            "--max-retries" => max_retries = next(&mut i, "--max-retries")?.parse().map_err(|_| "invalid --max-retries")?,
            "--dedupe-window" => dedupe_window = next(&mut i, "--dedupe-window")?.parse().map_err(|_| "invalid --dedupe-window")?,
            "--filter-events" => {
                for p in next(&mut i, "--filter-events")?.split(',') {
                    if !p.trim().is_empty() {
                        filter_events.push(p.trim().to_owned());
                    }
                }
            }
            "--fast-edge" => {}
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            other => return Err(format!("unknown flag for serve: {other}")),
        }
        i += 1;
    }

    let sync_mode = SyncMode::parse(&sync_str)?;
    let enc_key = decode_wal_key(&enc_key_raw)?;
    let cluster_role = ClusterRole::parse(&cluster_mode_str)?;
    let provider =
        Provider::parse(&provider_str).ok_or_else(|| format!("unsupported provider {provider_str:?}"))?;

    let mut route_policies = BTreeMap::new();
    let mut strict_routes = false;
    if let Some(ref p) = config_path {
        route_policies = load_manifest_file(p, max_retries)?;
        strict_routes = true;
    }

    let is_clustered = !cluster_redis_url.trim().is_empty();
    let cfg = GatewayConfig {
        ingress_port: port,
        ui_port,
        config_path: config_path.clone(),
        forward_urls,
        simple_routes,
        route_policies: route_policies.clone(),
        strict_routes,
        strict_ssrf: !allow_localhost,
        provider,
        ingress_secret: secret,
        outbound_secret,
        tolerance_sec,
        max_retries,
        dedupe_window_sec: dedupe_window,
        filter_event_types: filter_events,
        alert_webhook_url: alert_webhook,
        otlp_endpoint: otlp_endpoint.clone(),
        publish_api_key,
        portal_secret,
        portal_admin_key,
        wal_dir: Some(data_dir.clone()),
        wal_sync_mode: sync_mode,
        wal_shards: shards,
        wal_encryption_key: enc_key,
        transport: OutboundTransportConfig {
            ca_cert_path,
            mtls_cert_path,
            mtls_key_path,
            outbound_proxy,
        },
        cluster_redis_url: cluster_redis_url.clone(),
        cluster_node_id,
        cluster_role,
        cluster_claim_idle_ms,
        worker_count: workers,
        ring_capacity: 500,
        disable_history: false,
        quiet,
        mode_label: if is_clustered {
            format!("rust-ha-cluster-{}", cluster_role.as_str())
        } else {
            "rust-standalone-wal".into()
        },
    };

    let gw = Gateway::new(cfg)?;
    let ingress_handle = Server::new_async(ServerConfig::default(), gw.ingress_async_handler())
        .spawn(&format!("0.0.0.0:{port}"))
        .map_err(|e| format!("bind ingress :{port}: {e}"))?;

    let ui_handle = if !no_ui {
        Some(
            gw.spawn_ui(&format!("0.0.0.0:{ui_port}"))
                .map_err(|e| format!("bind UI :{ui_port}: {e}"))?,
        )
    } else {
        None
    };

    if !quiet {
        let enc_label = if enc_key.is_some() {
            "AES-256-GCM + CRC32C"
        } else {
            "CRC32C"
        };
        let ssrf_label = if allow_localhost {
            "relaxed (--allow-localhost)"
        } else {
            "strict (RFC1918/loopback/metadata blocked)"
        };
        println!(
            "\n  \x1b[32;1mHookGuard Standalone Gateway\x1b[0m (v{VERSION} · Zero-GC Rust · zero Postgres/Redis)\n"
        );
        println!("  Ingress URL   : http://localhost:{port}/i/<slug>  [Zero-GC HTTP/1.1 SO_REUSEPORT]");
        println!("  Outbound WaaS : http://localhost:{port}/o/publish  [Bidirectional Topic Fanout + Sinks]");
        if ui_handle.is_some() {
            println!("  Control Plane : http://localhost:{ui_port}");
            println!("  Embed Portal  : http://localhost:{ui_port}/portal?token=<signed>  (POST /api/portal-sessions)");
            println!("  Metrics       : http://localhost:{ui_port}/metrics");
        } else {
            println!("  Metrics       : http://localhost:{port}/metrics");
        }
        if !otlp_endpoint.trim().is_empty() {
            println!("  OpenTelemetry : OTLP/HTTP -> {}", otlp_endpoint.trim());
        }
        if let Some(st) = gw.wal_stats() {
            println!(
                "  WAL Storage   : {} (sync={}, lanes={}, {})",
                data_dir.display(),
                st.sync_mode,
                st.shards,
                enc_label
            );
            let rec_pend = gw.recovered_pending.load(Ordering::Relaxed);
            if st.recovered_records > 0 || st.truncated_tail_bytes > 0 || rec_pend > 0 {
                println!(
                    "  WAL Recovery  : recovered={} records, healed_tail={}B, auto_redelivering={} pending",
                    st.recovered_records, st.truncated_tail_bytes, rec_pend
                );
            }
        }
        println!("  SSRF Guard    : {ssrf_label}");
        let ts = gw.transport_summary();
        if ts.mtls_enabled || ts.custom_ca_certs > 0 || ts.proxy_enabled {
            println!(
                "  Enterprise TLS: mTLS={}, custom_CAs={}, outbound_proxy={}",
                ts.mtls_enabled, ts.custom_ca_certs, ts.proxy_enabled
            );
        }
        if let Some(nid) = gw.cluster_node_id() {
            println!(
                "  HA Cluster    : Active-Active Redis Streams (node={nid}, role={}, XAUTOCLAIM={}ms)",
                cluster_role.as_str(),
                cluster_claim_idle_ms
            );
        }
        if let Some(ref cp) = config_path {
            println!(
                "  GitOps Config : {} ({} endpoints, SIGHUP hot-reload enabled)",
                cp.display(),
                route_policies.len()
            );
        }
        println!("  Workers       : {workers} outbound workers (max_retries={max_retries})\n");
    }

    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGHUP, handle_sighup as *const () as libc::sighandler_t);
    }

    let running = Arc::new(AtomicBool::new(true));
    let r_flag = Arc::clone(&running);
    let _ = ctrlc::set_handler(move || {
        r_flag.store(false, Ordering::SeqCst);
    });

    while running.load(Ordering::Relaxed) {
        #[cfg(unix)]
        if RELOAD_REQUESTED.swap(false, Ordering::SeqCst) {
            match gw.reload_config() {
                Ok(n) => println!("  \x1b[32m[RELOAD OK]\x1b[0m Hot-reloaded {n} endpoints with zero downtime"),
                Err(e) => eprintln!("  \x1b[31m[RELOAD FAILED]\x1b[0m {e} (keeping previous route table)"),
            }
        }
        thread::sleep(Duration::from_millis(100));
    }

    if !quiet {
        println!("\nGracefully shutting down HookGuard Rust gateway...");
    }
    ingress_handle.close();
    if let Some(ui) = ui_handle {
        ui.close();
    }
    gw.close();
    Ok(())
}

fn run_dev(args: &[String]) -> Result<(), String> {
    let mut port: u16 = 8080;
    let mut ui_port: u16 = 4040;
    let mut public_tunnel = false;
    let mut forward_urls: Vec<String> = Vec::new();
    let mut simple_routes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut provider_str = "generic".to_owned();
    let mut secret = String::new();
    let mut outbound_secret = String::new();
    let mut max_retries = 2usize;
    let mut dedupe_window = 0i64;
    let mut filter_events: Vec<String> = Vec::new();
    let mut wal_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match a {
            "--port" => port = next(&mut i, "--port")?.parse().map_err(|_| "invalid --port")?,
            "--ui-port" => ui_port = next(&mut i, "--ui-port")?.parse().map_err(|_| "invalid --ui-port")?,
            "--public" => public_tunnel = true,
            "--forward" => {
                for p in next(&mut i, "--forward")?.split(',') {
                    if !p.trim().is_empty() {
                        forward_urls.push(p.trim().to_owned());
                    }
                }
            }
            "--route" => {
                let raw = next(&mut i, "--route")?;
                let Some((slug, targets)) = raw.split_once('=') else {
                    return Err(format!("invalid --route {raw:?}"));
                };
                let entry = simple_routes.entry(slug.trim().to_owned()).or_default();
                for t in targets.split(',') {
                    if !t.trim().is_empty() {
                        entry.push(t.trim().to_owned());
                    }
                }
            }
            "--provider" => provider_str = next(&mut i, "--provider")?,
            "--secret" => secret = next(&mut i, "--secret")?,
            "--outbound-secret" => outbound_secret = next(&mut i, "--outbound-secret")?,
            "--max-retries" => max_retries = next(&mut i, "--max-retries")?.parse().map_err(|_| "invalid --max-retries")?,
            "--dedupe-window" => dedupe_window = next(&mut i, "--dedupe-window")?.parse().map_err(|_| "invalid --dedupe-window")?,
            "--filter-events" => {
                for p in next(&mut i, "--filter-events")?.split(',') {
                    if !p.trim().is_empty() {
                        filter_events.push(p.trim().to_owned());
                    }
                }
            }
            "--wal" => wal_dir = Some(PathBuf::from(next(&mut i, "--wal")?)),
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            other => return Err(format!("unknown flag for dev: {other}")),
        }
        i += 1;
    }

    let provider =
        Provider::parse(&provider_str).ok_or_else(|| format!("unsupported provider {provider_str:?}"))?;

    let cfg = GatewayConfig {
        ingress_port: port,
        ui_port,
        forward_urls: forward_urls.clone(),
        simple_routes: simple_routes.clone(),
        strict_routes: false,
        strict_ssrf: false,
        provider,
        ingress_secret: secret.clone(),
        outbound_secret,
        max_retries,
        dedupe_window_sec: dedupe_window,
        filter_event_types: filter_events,
        wal_dir,
        wal_sync_mode: SyncMode::GroupCommit,
        worker_count: 16,
        mode_label: "rust-local-dev".into(),
        ..Default::default()
    };

    let gw = Gateway::new(cfg)?;
    let ingress_handle = Server::new(ServerConfig::default(), gw.ingress_handler())
        .spawn(&format!("127.0.0.1:{port}"))
        .map_err(|e| format!("bind ingress :{port}: {e}"))?;
    let ui_handle = gw
        .spawn_ui(&format!("127.0.0.1:{ui_port}"))
        .map_err(|e| format!("bind UI :{ui_port}: {e}"))?;

    let mut active_tunnel: Option<PublicTunnel> = None;
    if public_tunnel {
        println!("  Opening instant public HTTPS tunnel...");
        match PublicTunnel::start(port) {
            Ok(t) => active_tunnel = Some(t),
            Err(e) => eprintln!("  \x1b[33m[TUNNEL WARNING]\x1b[0m {e} (continuing on localhost)"),
        }
    }

    println!("\n  \x1b[32;1mHookGuard Local Dev Gateway\x1b[0m (v{VERSION} · Zero-GC Rust · zero dependencies)\n");
    println!("  Local Ingress : http://localhost:{port}/i/<slug>");
    if let Some(ref t) = active_tunnel {
        println!(
            "  \x1b[32;1mPublic HTTPS  : {}/i/<slug>\x1b[0m  ({})",
            t.public_url, t.provider
        );
    }
    println!("  Control Plane : http://localhost:{ui_port}");
    for (slug, targets) in &simple_routes {
        println!("  Route /i/{:<10} -> {}", slug, targets.join(", "));
    }
    if !forward_urls.is_empty() {
        println!("  Forwarding to : {}", forward_urls.join(", "));
    }
    println!("\n  Waiting for webhooks (Ctrl+C to stop)...\n");

    let running = Arc::new(AtomicBool::new(true));
    let r_flag = Arc::clone(&running);
    let _ = ctrlc::set_handler(move || {
        r_flag.store(false, Ordering::SeqCst);
    });
    while running.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(100));
    }

    println!("\nShutting down HookGuard dev server...");
    if let Some(mut t) = active_tunnel {
        t.close();
    }
    ingress_handle.close();
    ui_handle.close();
    gw.close();
    Ok(())
}

fn run_bench_cmd(args: &[String]) -> Result<(), String> {
    let mut opts = BenchOptions {
        target_url: String::new(),
        mode: "all".into(),
        provider: Provider::Stripe,
        secret: String::new(),
        concurrency: 0,
        pipeline: 64,
        shards: 0,
        duration: Duration::from_secs(2),
        payload_bytes: 512,
        chaos: false,
        chaos_events: 200,
        json_output: false,
    };

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match a {
            "--url" => opts.target_url = next(&mut i, "--url")?,
            "--mode" => opts.mode = next(&mut i, "--mode")?,
            "--provider" => {
                let p = next(&mut i, "--provider")?;
                opts.provider =
                    Provider::parse(&p).ok_or_else(|| format!("unsupported provider {p:?}"))?;
            }
            "--secret" => opts.secret = next(&mut i, "--secret")?,
            "--concurrency" => opts.concurrency = next(&mut i, "--concurrency")?.parse().map_err(|_| "invalid --concurrency")?,
            "--pipeline" => opts.pipeline = next(&mut i, "--pipeline")?.parse().map_err(|_| "invalid --pipeline")?,
            "--shards" => opts.shards = next(&mut i, "--shards")?.parse().map_err(|_| "invalid --shards")?,
            "--duration" => opts.duration = parse_duration(&next(&mut i, "--duration")?)?,
            "--payload-bytes" => opts.payload_bytes = next(&mut i, "--payload-bytes")?.parse().map_err(|_| "invalid --payload-bytes")?,
            "--chaos" => opts.chaos = true,
            "--chaos-events" => opts.chaos_events = next(&mut i, "--chaos-events")?.parse().map_err(|_| "invalid --chaos-events")?,
            "--json" => opts.json_output = true,
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            other => return Err(format!("unknown flag for bench: {other}")),
        }
        i += 1;
    }

    let report = run_bench(opts)?;
    if let Some(ref c) = report.chaos {
        if !c.zero_loss_verified {
            return Err(format!("chaos durability proof failed: lost {} events", c.lost_events));
        }
    }
    Ok(())
}

fn run_trigger(args: &[String]) -> Result<(), String> {
    let mut url = String::new();
    let mut slug = String::new();
    let mut ingress_url = env::var("HOOKGUARD_INGRESS_URL").unwrap_or_else(|_| "http://localhost:8080".into());
    let mut provider_str = "generic".to_owned();
    let mut secret = String::new();
    let mut payload_file: Option<String> = None;
    let mut count = 1usize;
    let mut dry_run = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match a {
            "--url" => url = next(&mut i, "--url")?,
            "--slug" => slug = next(&mut i, "--slug")?,
            "--ingress-url" => ingress_url = next(&mut i, "--ingress-url")?,
            "--provider" => provider_str = next(&mut i, "--provider")?,
            "--secret" => secret = next(&mut i, "--secret")?,
            "--payload-file" => payload_file = Some(next(&mut i, "--payload-file")?),
            "--count" => count = next(&mut i, "--count")?.parse().map_err(|_| "invalid --count")?,
            "--dry-run" => dry_run = true,
            other => return Err(format!("unknown flag for trigger: {other}")),
        }
        i += 1;
    }

    if url.trim().is_empty() {
        if slug.trim().is_empty() {
            return Err("either --url or --slug is required".into());
        }
        url = format!("{}/i/{}", ingress_url.trim_end_matches('/'), slug.trim());
    }
    let provider =
        Provider::parse(&provider_str).ok_or_else(|| format!("unsupported provider {provider_str:?}"))?;
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(10)).build();

    for idx in 0..count.max(1) {
        let now = now_unix_secs();
        let payload = if let Some(ref pf) = payload_file {
            fs::read(pf).map_err(|e| format!("read payload file {pf}: {e}"))?
        } else {
            sample_payload(provider, now)
        };
        let signed = sign_request(provider, &secret, payload, now)?;
        if dry_run {
            println!("POST {url}");
            for (k, v) in &signed.headers {
                println!("{k}: {v}");
            }
            println!("\n{}", String::from_utf8_lossy(&signed.payload));
            continue;
        }
        let mut req = agent.post(&url);
        for (k, v) in &signed.headers {
            req = req.set(k, v);
        }
        match req.send_bytes(&signed.payload) {
            Ok(resp) => {
                let code = resp.status();
                let body = resp.into_string().unwrap_or_default();
                println!("[{}/{}] HTTP {} {}", idx + 1, count, code, body.trim());
            }
            Err(ureq::Error::Status(code, resp)) => {
                let body = resp.into_string().unwrap_or_default();
                return Err(format!("HTTP {code}: {}", body.trim()));
            }
            Err(e) => return Err(format!("request failed: {e}")),
        }
    }
    Ok(())
}

fn run_verify(args: &[String]) -> Result<(), String> {
    let mut provider_str = "generic".to_owned();
    let mut secret = String::new();
    let mut sig = String::new();
    let mut ts = String::new();
    let mut msg_id = String::new();
    let mut tolerance_sec = 300i64;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match a {
            "--provider" => provider_str = next(&mut i, "--provider")?,
            "--secret" => secret = next(&mut i, "--secret")?,
            "--signature" => sig = next(&mut i, "--signature")?,
            "--timestamp" => ts = next(&mut i, "--timestamp")?,
            "--webhook-id" => msg_id = next(&mut i, "--webhook-id")?,
            "--tolerance-sec" => tolerance_sec = next(&mut i, "--tolerance-sec")?.parse().map_err(|_| "invalid --tolerance-sec")?,
            other => return Err(format!("unknown flag for verify: {other}")),
        }
        i += 1;
    }

    let provider =
        Provider::parse(&provider_str).ok_or_else(|| format!("unsupported provider {provider_str:?}"))?;
    let mut payload = Vec::new();
    std::io::stdin()
        .read_to_end(&mut payload)
        .map_err(|e| format!("read stdin: {e}"))?;

    let verifier = Verifier::new(provider, &secret, tolerance_sec);
    let res = verifier.verify_fast(&sig, &ts, &msg_id, &payload, now_unix_secs());
    println!("{}", serde_json::to_string_pretty(&res).unwrap());
    if res.valid {
        Ok(())
    } else {
        Err(format!("verification failed: {} ({})", res.reason, res.details))
    }
}

fn run_status(_args: &[String]) -> Result<(), String> {
    let client = ApiClient::from_env_or(None, None)?;
    let res = client.request("GET", "/api/health", None)?;
    println!("{}", serde_json::to_string_pretty(&res).unwrap());
    Ok(())
}

fn run_endpoints(args: &[String]) -> Result<(), String> {
    let client = ApiClient::from_env_or(None, None)?;
    let sub = args.first().map(|s| s.as_str()).unwrap_or("list");
    let res = match sub {
        "list" => client.request("GET", "/api/endpoints", None)?,
        "get" => {
            let id = args.get(1).ok_or("usage: hookguard endpoints get <id>")?;
            client.request("GET", &format!("/api/endpoints/{id}"), None)?
        }
        "pause" => {
            let id = args.get(1).ok_or("usage: hookguard endpoints pause <id>")?;
            client.request("PATCH", &format!("/api/endpoints/{id}"), Some(json!({"is_active": false})))?
        }
        "resume" => {
            let id = args.get(1).ok_or("usage: hookguard endpoints resume <id>")?;
            client.request("PATCH", &format!("/api/endpoints/{id}"), Some(json!({"is_active": true})))?
        }
        "delete" => {
            let id = args.get(1).ok_or("usage: hookguard endpoints delete <id>")?;
            client.request("DELETE", &format!("/api/endpoints/{id}"), None)?
        }
        other => return Err(format!("unsupported endpoints subcommand {other:?}")),
    };
    println!("{}", serde_json::to_string_pretty(&res).unwrap());
    Ok(())
}

fn run_events(args: &[String]) -> Result<(), String> {
    let client = ApiClient::from_env_or(None, None)?;
    let sub = args.first().map(|s| s.as_str()).unwrap_or("list");
    let res = match sub {
        "list" => {
            let id = args.get(1).ok_or("usage: hookguard events list <endpoint-id>")?;
            client.request("GET", &format!("/api/endpoints/{id}/events"), None)?
        }
        "inspect" => {
            let id = args.get(1).ok_or("usage: hookguard events inspect <delivery-id>")?;
            client.request("GET", &format!("/api/deliveries/{id}"), None)?
        }
        other => return Err(format!("unsupported events subcommand {other:?}")),
    };
    println!("{}", serde_json::to_string_pretty(&res).unwrap());
    Ok(())
}

fn run_dlq(args: &[String]) -> Result<(), String> {
    let client = ApiClient::from_env_or(None, None)?;
    let sub = args.first().map(|s| s.as_str()).unwrap_or("list");
    let res = match sub {
        "list" => client.request("GET", "/api/dlq", None)?,
        "diagnose" => {
            let id = args.get(1).ok_or("usage: hookguard dlq diagnose <delivery-id>")?;
            client.request("POST", &format!("/api/dlq/{id}/diagnose"), Some(json!({"mode": "auto"})))?
        }
        "replay" => {
            let id = args.get(1).ok_or("usage: hookguard dlq replay <delivery-id>")?;
            client.request("POST", &format!("/api/dlq/{id}/replay"), Some(json!({})))?
        }
        other => return Err(format!("unsupported dlq subcommand {other:?}")),
    };
    println!("{}", serde_json::to_string_pretty(&res).unwrap());
    Ok(())
}

fn run_export(args: &[String]) -> Result<(), String> {
    let client = ApiClient::from_env_or(None, None)?;
    let mut out_file: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-o" || args[i] == "--output" {
            i += 1;
            out_file = args.get(i).cloned();
        }
        i += 1;
    }
    client.export_config(out_file.as_deref())
}

fn run_apply(args: &[String]) -> Result<(), String> {
    let client = ApiClient::from_env_or(None, None)?;
    let mut file = String::new();
    let mut dry_run = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-f" | "--file" => {
                i += 1;
                file = args.get(i).cloned().ok_or("missing -f manifest path")?;
            }
            "--dry-run" => dry_run = true,
            _ => {}
        }
        i += 1;
    }
    if file.is_empty() {
        return Err("usage: hookguard apply -f <manifest.json> [--dry-run]".into());
    }
    client.apply_config(&file, dry_run)
}

fn run_test_delivery(args: &[String]) -> Result<(), String> {
    let client = ApiClient::from_env_or(None, None)?;
    let id = args
        .first()
        .ok_or("usage: hookguard test-delivery <endpoint-id>")?;
    let res = client.request("POST", &format!("/api/endpoints/{id}/test"), Some(json!({})))?;
    println!("{}", serde_json::to_string_pretty(&res).unwrap());
    Ok(())
}
