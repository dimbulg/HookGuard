//! Official Rust SDK & Standard Webhooks v1 verifier for **HookGuard**.
//!
//! - Offline, constant-time Standard Webhooks v1 verification & signing (`ring` + `subtle`)
//! - Optional zero-async-bloat HTTP client (`client` feature, enabled by default) for
//!   Outbound WaaS publishing (`POST /o/publish`), White-Label Portal session minting
//!   (`POST /api/portal-sessions`), endpoint management, DLQ replay, and HA cluster status.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

/// Decodes a `whsec_<base64>` secret or falls back to raw UTF-8 key bytes.
pub fn decode_signing_secret(secret: &str) -> Result<Vec<u8>, String> {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return Err("signing secret cannot be empty".to_owned());
    }
    if let Some(b64) = trimmed.strip_prefix("whsec_") {
        STANDARD
            .decode(b64)
            .or_else(|_| STANDARD_NO_PAD.decode(b64))
            .map_err(|e| format!("invalid base64 whsec_ secret: {e}"))
    } else {
        Ok(trimmed.as_bytes().to_vec())
    }
}

/// Computes a Standard Webhooks v1 signature header (`v1,<base64-hmac-sha256>`).
pub fn sign_standard_webhook(
    secret: &str,
    webhook_id: &str,
    timestamp_unix: i64,
    payload: &[u8],
) -> Result<String, String> {
    let key_bytes = decode_signing_secret(secret)?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &key_bytes);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(webhook_id.as_bytes());
    ctx.update(b".");
    ctx.update(timestamp_unix.to_string().as_bytes());
    ctx.update(b".");
    ctx.update(payload);
    let tag = ctx.sign();
    Ok(format!("v1,{}", STANDARD.encode(tag.as_ref())))
}

/// Verifies a Standard Webhooks v1 delivery (`webhook-id`, `webhook-timestamp`,
/// `webhook-signature`) in constant time with replay-window enforcement and
/// multi-signature space-separated key rotation support.
pub fn verify_standard_webhook(
    secret: &str,
    webhook_id: &str,
    timestamp_header: &str,
    signature_header: &str,
    payload: &[u8],
    tolerance_sec: i64,
    now_unix: Option<i64>,
) -> Result<(), String> {
    if webhook_id.trim().is_empty() {
        return Err("missing webhook-id header".to_owned());
    }
    let ts: i64 = timestamp_header
        .trim()
        .parse()
        .map_err(|_| "invalid webhook-timestamp header".to_owned())?;
    let now = now_unix.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    });
    if tolerance_sec > 0 && (now - ts).abs() > tolerance_sec {
        return Err(format!(
            "webhook timestamp outside replay tolerance ({}s > {}s)",
            (now - ts).abs(),
            tolerance_sec
        ));
    }

    let key_bytes = decode_signing_secret(secret)?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &key_bytes);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(webhook_id.trim().as_bytes());
    ctx.update(b".");
    ctx.update(timestamp_header.trim().as_bytes());
    ctx.update(b".");
    ctx.update(payload);
    let expected = ctx.sign();

    for token in signature_header.split_whitespace() {
        let Some(b64_sig) = token.strip_prefix("v1,") else {
            continue;
        };
        let Ok(candidate) = STANDARD
            .decode(b64_sig)
            .or_else(|_| STANDARD_NO_PAD.decode(b64_sig))
        else {
            continue;
        };
        if candidate.len() == expected.as_ref().len()
            && bool::from(candidate.ct_eq(expected.as_ref()))
        {
            return Ok(());
        }
    }
    Err("no matching v1 webhook signature".to_owned())
}

/// Request payload for `POST /o/publish` (Outbound Webhooks-as-a-Service).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishEventRequest {
    pub tenant_id: String,
    pub event_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub idempotency_key: String,
    pub payload: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishEventResponse {
    pub status: String,
    #[serde(default)]
    pub matched_endpoints: u64,
    #[serde(default)]
    pub delivery_ids: Vec<String>,
}

/// Request payload for `POST /api/portal-sessions` (White-Label Embeddable Customer Portal).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortalSessionRequest {
    pub tenant_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_sec: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortalSessionResponse {
    pub token: String,
    pub portal_url: String,
    #[serde(default)]
    pub expires_at: i64,
}

#[cfg(feature = "client")]
pub struct HookGuardClient {
    base_url: String,
    api_key: String,
    agent: ureq::Agent,
}

#[cfg(feature = "client")]
impl HookGuardClient {
    pub fn new(base_url: impl Into<String>, api_key: impl Into<String>) -> Self {
        let base = base_url.into().trim_end_matches('/').to_owned();
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(std::time::Duration::from_secs(5))
            .timeout_read(std::time::Duration::from_secs(15))
            .build();
        Self {
            base_url: base,
            api_key: api_key.into(),
            agent,
        }
    }

    fn auth_header(&self) -> String {
        format!("Bearer {}", self.api_key)
    }

    /// Publishes an outbound event to all matching tenant subscriptions (`POST /o/publish`).
    pub fn publish_event(
        &self,
        req: &PublishEventRequest,
    ) -> Result<PublishEventResponse, String> {
        let url = format!("{}/o/publish", self.base_url);
        let resp = self
            .agent
            .post(&url)
            .set("Authorization", &self.auth_header())
            .send_json(req)
            .map_err(|e| format!("publish_event error: {e}"))?;
        resp.into_json()
            .map_err(|e| format!("publish_event decode error: {e}"))
    }

    /// Mints a short-lived HMAC-signed customer portal session (`POST /api/portal-sessions`).
    pub fn create_portal_session(
        &self,
        req: &PortalSessionRequest,
    ) -> Result<PortalSessionResponse, String> {
        let url = format!("{}/api/portal-sessions", self.base_url);
        let resp = self
            .agent
            .post(&url)
            .set("Authorization", &self.auth_header())
            .send_json(req)
            .map_err(|e| format!("create_portal_session error: {e}"))?;
        resp.into_json()
            .map_err(|e| format!("create_portal_session decode error: {e}"))
    }

    /// Lists active routes/endpoints (`GET /api/routes` or `/api/endpoints`).
    pub fn list_routes(&self) -> Result<Value, String> {
        let url = format!("{}/api/routes", self.base_url);
        let resp = self
            .agent
            .get(&url)
            .set("Authorization", &self.auth_header())
            .call()
            .map_err(|e| format!("list_routes error: {e}"))?;
        resp.into_json()
            .map_err(|e| format!("list_routes decode error: {e}"))
    }

    /// Lists Active-Active HA cluster peers (`GET /api/cluster/nodes`).
    pub fn cluster_nodes(&self) -> Result<Value, String> {
        let url = format!("{}/api/cluster/nodes", self.base_url);
        let resp = self
            .agent
            .get(&url)
            .set("Authorization", &self.auth_header())
            .call()
            .map_err(|e| format!("cluster_nodes error: {e}"))?;
        resp.into_json()
            .map_err(|e| format!("cluster_nodes decode error: {e}"))
    }

    /// Replays a single Dead-Letter Queue item (`POST /api/dlq/{id}/replay`).
    pub fn replay_dlq(&self, event_id: &str) -> Result<Value, String> {
        let url = format!("{}/api/dlq/{event_id}/replay", self.base_url);
        let resp = self
            .agent
            .post(&url)
            .set("Authorization", &self.auth_header())
            .send_string("")
            .map_err(|e| format!("replay_dlq error: {e}"))?;
        resp.into_json()
            .map_err(|e| format!("replay_dlq decode error: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "client")]
    use serde_json::json;

    #[test]
    fn verifies_standard_webhook_with_rotation_tamper_and_replay_guards() {
        let secret = format!("whsec_{}", STANDARD.encode(b"0123456789abcdef0123456789abcdef"));
        let msg_id = "msg_01JTEST123";
        let ts = 1_750_000_000i64;
        let body = br#"{"type":"invoice.paid","amount":49900}"#;

        let sig = sign_standard_webhook(&secret, msg_id, ts, body).unwrap();
        assert!(sig.starts_with("v1,"));

        // Valid single signature
        verify_standard_webhook(&secret, msg_id, &ts.to_string(), &sig, body, 300, Some(ts + 5))
            .unwrap();

        // Key-rotation space-separated header
        let rotated = format!("v1,AAAA {sig}");
        verify_standard_webhook(
            &secret,
            msg_id,
            &ts.to_string(),
            &rotated,
            body,
            300,
            Some(ts + 5),
        )
        .unwrap();

        // 1-byte tamper rejected
        let tampered = br#"{"type":"invoice.paid","amount":49901}"#;
        assert!(verify_standard_webhook(
            &secret,
            msg_id,
            &ts.to_string(),
            &sig,
            tampered,
            300,
            Some(ts + 5)
        )
        .is_err());

        // Expired timestamp rejected
        assert!(verify_standard_webhook(
            &secret,
            msg_id,
            &ts.to_string(),
            &sig,
            body,
            300,
            Some(ts + 600)
        )
        .is_err());
    }

    #[cfg(feature = "client")]
    #[test]
    fn client_publishes_and_mints_portal_session_over_http() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = ln.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            for idx in 0..2 {
                let (mut s, _) = ln.accept().unwrap();
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.contains("Authorization: Bearer test-sdk-key"));
                let body = if idx == 0 {
                    assert!(req.starts_with("POST /o/publish"));
                    r#"{"status":"accepted","matched_endpoints":2,"delivery_ids":["d1","d2"]}"#
                } else {
                    assert!(req.starts_with("POST /api/portal-sessions"));
                    r#"{"token":"hg_ptl_demo","portal_url":"/portal?token=hg_ptl_demo","expires_at":1800000000}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                s.write_all(resp.as_bytes()).unwrap();
            }
        });

        let client = HookGuardClient::new(format!("http://127.0.0.1:{port}"), "test-sdk-key");
        let pub_res = client
            .publish_event(&PublishEventRequest {
                tenant_id: "org_acme".into(),
                event_type: "invoice.paid".into(),
                idempotency_key: "idem_1".into(),
                payload: json!({"amount": 49900}),
            })
            .unwrap();
        assert_eq!(pub_res.matched_endpoints, 2);
        assert_eq!(pub_res.delivery_ids.len(), 2);

        let portal = client
            .create_portal_session(&PortalSessionRequest {
                tenant_id: "org_acme".into(),
                brand_name: Some("Acme Cloud".into()),
                accent_color: None,
                ttl_sec: Some(3600),
                read_only: None,
            })
            .unwrap();
        assert_eq!(portal.token, "hg_ptl_demo");

        srv.join().unwrap();
    }
}
