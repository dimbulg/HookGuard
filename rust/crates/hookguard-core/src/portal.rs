use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::hmac;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

const TOKEN_PREFIX: &str = "hg_ptl_";

/// Claims embedded in a signed, short-lived, tenant-scoped Embeddable Customer
/// Portal session token (`GET /portal?token=...`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortalClaims {
    pub tenant_id: String,
    pub iat: i64,
    pub exp: i64,
    #[serde(default = "default_brand")]
    pub brand_name: String,
    #[serde(default = "default_accent")]
    pub accent_color: String,
    #[serde(default = "default_true")]
    pub can_write: bool,
}

fn default_brand() -> String {
    "HookGuard Portal".to_owned()
}
fn default_accent() -> String {
    "#a3e635".to_owned()
}
fn default_true() -> bool {
    true
}

/// Constant-time HMAC-SHA256 signer/verifier for Embeddable Customer Portal tokens.
#[derive(Clone)]
pub struct PortalTokenSigner {
    key: hmac::Key,
}

impl PortalTokenSigner {
    pub fn new(secret: &[u8]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, secret),
        }
    }

    pub fn issue(&self, claims: &PortalClaims) -> Result<String, String> {
        if claims.tenant_id.trim().is_empty() {
            return Err("portal: tenant_id is required".to_owned());
        }
        let raw_json = serde_json::to_vec(claims).map_err(|e| format!("portal encode: {e}"))?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(&raw_json);
        let sig = hmac::sign(&self.key, payload_b64.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
        Ok(format!("{TOKEN_PREFIX}{payload_b64}.{sig_b64}"))
    }

    pub fn verify(&self, token: &str, now_unix: i64) -> Result<PortalClaims, String> {
        let body = token
            .trim()
            .strip_prefix(TOKEN_PREFIX)
            .ok_or_else(|| "invalid portal token prefix".to_owned())?;
        let (payload_b64, sig_b64) = body
            .split_once('.')
            .ok_or_else(|| "malformed portal token".to_owned())?;
        let provided_sig = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| "malformed portal token signature".to_owned())?;
        if provided_sig.len() != 32 {
            return Err("invalid portal token signature length".to_owned());
        }
        let expected = hmac::sign(&self.key, payload_b64.as_bytes());
        if !bool::from(provided_sig.as_slice().ct_eq(expected.as_ref())) {
            return Err("portal token signature mismatch".to_owned());
        }
        let raw_json = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| "malformed portal token payload".to_owned())?;
        let claims: PortalClaims =
            serde_json::from_slice(&raw_json).map_err(|e| format!("invalid portal claims: {e}"))?;
        if claims.tenant_id.trim().is_empty() {
            return Err("portal token missing tenant_id".to_owned());
        }
        if claims.exp <= now_unix {
            return Err("portal token expired".to_owned());
        }
        Ok(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issues_verifies_and_rejects_tampered_or_expired_portal_tokens() {
        let signer = PortalTokenSigner::new(b"portal-signing-key-32-bytes-demo");
        let claims = PortalClaims {
            tenant_id: "org_acme".into(),
            iat: 1_700_000_000,
            exp: 1_700_003_600,
            brand_name: "Acme Webhooks".into(),
            accent_color: "#38bdf8".into(),
            can_write: true,
        };
        let tok = signer.issue(&claims).unwrap();
        assert!(tok.starts_with("hg_ptl_"));

        let decoded = signer.verify(&tok, 1_700_000_100).unwrap();
        assert_eq!(decoded, claims);

        assert!(signer.verify(&tok, 1_700_003_601).is_err());

        let mut tampered = tok.clone();
        tampered.replace_range(10..12, "XX");
        assert!(signer.verify(&tampered, 1_700_000_100).is_err());
    }
}
