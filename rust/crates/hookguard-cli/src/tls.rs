use rustls::crypto::ring as rustls_ring;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Enterprise outbound transport security settings:
/// custom enterprise Root CA bundle, mutual TLS (mTLS) client certificate/key,
/// and corporate HTTP/HTTPS/SOCKS outbound proxy.
#[derive(Debug, Clone, Default)]
pub struct OutboundTransportConfig {
    pub ca_cert_path: Option<PathBuf>,
    pub mtls_cert_path: Option<PathBuf>,
    pub mtls_key_path: Option<PathBuf>,
    pub outbound_proxy: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct OutboundTransportSummary {
    pub custom_ca_certs: usize,
    pub mtls_enabled: bool,
    pub proxy_enabled: bool,
}

/// Parses PEM bytes into an explicit `rustls::ClientConfig` backed by `ring`
/// with WebPKI root certificates, optional additional enterprise Root CA certs,
/// and optional mTLS client certificate + private key.
pub fn build_rustls_client_config(
    extra_ca_pem: Option<&[u8]>,
    client_cert_pem: Option<&[u8]>,
    client_key_pem: Option<&[u8]>,
) -> Result<(Arc<ClientConfig>, usize, bool), String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let mut custom_ca_count = 0usize;
    if let Some(ca_bytes) = extra_ca_pem {
        let mut parsed = Vec::new();
        for item in CertificateDer::pem_slice_iter(ca_bytes) {
            let cert = item.map_err(|e| format!("invalid custom CA PEM certificate: {e}"))?;
            parsed.push(cert);
        }
        if parsed.is_empty() {
            return Err("custom CA PEM file contains no certificates".to_owned());
        }
        let (added, _) = roots.add_parsable_certificates(parsed);
        if added == 0 {
            return Err("custom CA PEM certificates could not be parsed by rustls".to_owned());
        }
        custom_ca_count = added;
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls_ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("rustls protocol versions error: {e}"))?
        .with_root_certificates(roots);

    let (cfg, mtls_enabled) = match (client_cert_pem, client_key_pem) {
        (Some(cert_bytes), Some(key_bytes)) => {
            let mut chain = Vec::new();
            for item in CertificateDer::pem_slice_iter(cert_bytes) {
                let cert =
                    item.map_err(|e| format!("invalid mTLS client certificate PEM: {e}"))?;
                chain.push(cert);
            }
            if chain.is_empty() {
                return Err("mTLS client certificate PEM contains no certificates".to_owned());
            }
            let key = PrivateKeyDer::from_pem_slice(key_bytes)
                .map_err(|e| format!("invalid mTLS client key PEM: {e}"))?;
            let client_cfg = builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| format!("failed to configure mTLS client identity: {e}"))?;
            (client_cfg, true)
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(
                "mTLS requires both --mtls-cert and --mtls-key (or HOOKGUARD_MTLS_CERT and HOOKGUARD_MTLS_KEY)"
                    .to_owned(),
            );
        }
        (None, None) => (builder.with_no_client_auth(), false),
    };

    Ok((Arc::new(cfg), custom_ca_count, mtls_enabled))
}

/// Builds a pooled `ureq::Agent` honoring enterprise custom Root CA, mTLS client
/// credentials, and corporate outbound proxy URLs.
pub fn build_outbound_agent(
    cfg: &OutboundTransportConfig,
) -> Result<(ureq::Agent, OutboundTransportSummary), String> {
    let ca_bytes = match cfg.ca_cert_path {
        Some(ref p) => Some(
            fs::read(p).map_err(|e| format!("failed to read --ca-cert {}: {e}", p.display()))?,
        ),
        None => None,
    };
    let cert_bytes = match cfg.mtls_cert_path {
        Some(ref p) => Some(
            fs::read(p)
                .map_err(|e| format!("failed to read --mtls-cert {}: {e}", p.display()))?,
        ),
        None => None,
    };
    let key_bytes = match cfg.mtls_key_path {
        Some(ref p) => Some(
            fs::read(p).map_err(|e| format!("failed to read --mtls-key {}: {e}", p.display()))?,
        ),
        None => None,
    };

    let mut summary = OutboundTransportSummary::default();
    let mut builder = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(10))
        .timeout_write(Duration::from_secs(10));

    if ca_bytes.is_some() || cert_bytes.is_some() || key_bytes.is_some() {
        let (tls_cfg, ca_cnt, mtls) = build_rustls_client_config(
            ca_bytes.as_deref(),
            cert_bytes.as_deref(),
            key_bytes.as_deref(),
        )?;
        summary.custom_ca_certs = ca_cnt;
        summary.mtls_enabled = mtls;
        builder = builder.tls_config(tls_cfg);
    }

    if let Some(proxy_raw) = cfg
        .outbound_proxy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let proxy = ureq::Proxy::new(proxy_raw)
            .map_err(|e| format!("invalid --outbound-proxy {proxy_raw:?}: {e}"))?;
        builder = builder.proxy(proxy);
        summary.proxy_enabled = true;
    }

    Ok((builder.build(), summary))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_mtls_and_proxy_transport_config() {
        // Default config builds cleanly
        let (_, summary) = build_outbound_agent(&OutboundTransportConfig::default()).unwrap();
        assert!(!summary.mtls_enabled);
        assert!(!summary.proxy_enabled);
        assert_eq!(summary.custom_ca_certs, 0);

        // Proxy URL config builds cleanly
        let (_, p_sum) = build_outbound_agent(&OutboundTransportConfig {
            outbound_proxy: Some("http://127.0.0.1:8888".to_owned()),
            ..Default::default()
        })
        .unwrap();
        assert!(p_sum.proxy_enabled);

        // Half-configured mTLS must fail clearly
        let err = build_rustls_client_config(None, Some(b"not-a-cert"), None).unwrap_err();
        assert!(err.contains("--mtls-cert") && err.contains("--mtls-key"));

        // Invalid CA PEM fails clearly
        let ca_err = build_rustls_client_config(Some(b"not-valid-pem"), None, None).unwrap_err();
        assert!(ca_err.contains("no certificates"));

        // Default rustls ClientConfig with WebPKI roots builds with ring provider
        let (_, cnt, mtls) = build_rustls_client_config(None, None, None).unwrap();
        assert_eq!(cnt, 0);
        assert!(!mtls);
    }
}
