use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use chrono::{DateTime, Utc};
use ring::digest::{self, SHA256};
use ring::hmac;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;

use crate::fast_random_hex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Generic,
    Stripe,
    Github,
    Shopify,
    Slack,
    StandardWebhooks,
    Linear,
    Discord,
    Paddle,
    Twitch,
    Gitlab,
    Sentry,
    Vercel,
    Twilio,
    Telegram,
    Bitbucket,
    Agent,
}

impl Provider {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "generic" => Some(Self::Generic),
            "stripe" => Some(Self::Stripe),
            "github" => Some(Self::Github),
            "shopify" => Some(Self::Shopify),
            "slack" => Some(Self::Slack),
            "standard_webhooks" | "standard-webhooks" | "svix" | "resend" | "clerk" | "openai"
            | "supabase" => Some(Self::StandardWebhooks),
            "linear" => Some(Self::Linear),
            "discord" => Some(Self::Discord),
            "paddle" => Some(Self::Paddle),
            "twitch" => Some(Self::Twitch),
            "gitlab" => Some(Self::Gitlab),
            "sentry" => Some(Self::Sentry),
            "vercel" => Some(Self::Vercel),
            "twilio" => Some(Self::Twilio),
            "telegram" => Some(Self::Telegram),
            "bitbucket" => Some(Self::Bitbucket),
            "agent" => Some(Self::Agent),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Generic => "generic",
            Self::Stripe => "stripe",
            Self::Github => "github",
            Self::Shopify => "shopify",
            Self::Slack => "slack",
            Self::StandardWebhooks => "standard_webhooks",
            Self::Linear => "linear",
            Self::Discord => "discord",
            Self::Paddle => "paddle",
            Self::Twitch => "twitch",
            Self::Gitlab => "gitlab",
            Self::Sentry => "sentry",
            Self::Vercel => "vercel",
            Self::Twilio => "twilio",
            Self::Telegram => "telegram",
            Self::Bitbucket => "bitbucket",
            Self::Agent => "agent",
        }
    }

    pub fn signature_header(self) -> &'static str {
        match self {
            Self::Stripe => "Stripe-Signature",
            Self::Github => "X-Hub-Signature-256",
            Self::Shopify => "X-Shopify-Hmac-Sha256",
            Self::Slack => "X-Slack-Signature",
            Self::StandardWebhooks => "webhook-signature",
            Self::Linear => "Linear-Signature",
            Self::Discord => "X-Signature-Ed25519",
            Self::Paddle => "Paddle-Signature",
            Self::Twitch => "Twitch-Eventsub-Message-Signature",
            Self::Gitlab => "X-Gitlab-Token",
            Self::Sentry => "Sentry-Hook-Signature",
            Self::Vercel => "x-vercel-signature",
            Self::Twilio => "X-Twilio-Signature",
            Self::Telegram => "X-Telegram-Bot-Api-Secret-Token",
            Self::Bitbucket => "X-Hub-Signature",
            Self::Generic | Self::Agent => "X-HookGuard-Signature-256",
        }
    }

    pub fn secondary_headers(self) -> (&'static str, &'static str) {
        match self {
            Self::Slack => ("X-Slack-Request-Timestamp", ""),
            Self::StandardWebhooks => ("webhook-timestamp", "webhook-id"),
            Self::Discord => ("X-Signature-Timestamp", ""),
            Self::Twitch => (
                "Twitch-Eventsub-Message-Timestamp",
                "Twitch-Eventsub-Message-Id",
            ),
            _ => ("", ""),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyResult {
    pub valid: bool,
    pub reason: &'static str,
    pub details: &'static str,
}

impl VerifyResult {
    #[inline]
    pub const fn ok(reason: &'static str, details: &'static str) -> Self {
        Self {
            valid: true,
            reason,
            details,
        }
    }

    #[inline]
    pub const fn err(reason: &'static str, details: &'static str) -> Self {
        Self {
            valid: false,
            reason,
            details,
        }
    }
}

pub fn decode_standard_webhook_key(secret: &str) -> Result<Vec<u8>, String> {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return Err("empty signing secret".to_owned());
    }
    if let Some(encoded) = trimmed.strip_prefix("whsec_") {
        let raw = STANDARD
            .decode(encoded)
            .or_else(|_| STANDARD_NO_PAD.decode(encoded))
            .map_err(|e| format!("invalid whsec_ base64 key: {e}"))?;
        if raw.is_empty() {
            return Err("decoded whsec_ key is empty".to_owned());
        }
        return Ok(raw);
    }
    Ok(trimmed.as_bytes().to_vec())
}

fn derive_ed25519_seed(raw: &str) -> [u8; 32] {
    let trimmed = raw.trim().strip_prefix("0x").unwrap_or(raw.trim());
    if let Ok(decoded) = hex::decode(trimmed) {
        if decoded.len() == 64 || decoded.len() == 32 {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&decoded[..32]);
            return seed;
        }
    }
    let d = digest::digest(&SHA256, raw.trim().as_bytes());
    let mut seed = [0u8; 32];
    seed.copy_from_slice(d.as_ref());
    seed
}

/// Precompiled zero-allocation webhook verifier powered by hardware-assembly
/// `ring` (ARMv8 SHA-256 / x86-64 AVX2+SHA-NI + Curve25519).
#[derive(Clone)]
pub struct Verifier {
    provider: Provider,
    has_secret: bool,
    tolerance_sec: i64,
    hmac_key: Option<hmac::Key>,
    hmac_sha1_key: Option<hmac::Key>,
    ed_pub: Option<[u8; 32]>,
    ed_fallback_pub: Option<[u8; 32]>,
    gitlab_digest: [u8; 32],
}

impl Verifier {
    pub fn new(provider: Provider, secret: &str, tolerance_sec: i64) -> Self {
        let trimmed = secret.trim();
        let tol = if tolerance_sec <= 0 { 300 } else { tolerance_sec };
        if trimmed.is_empty() {
            return Self {
                provider,
                has_secret: false,
                tolerance_sec: tol,
                hmac_key: None,
                hmac_sha1_key: None,
                ed_pub: None,
                ed_fallback_pub: None,
                gitlab_digest: [0u8; 32],
            };
        }

        let mut hmac_key = None;
        let mut hmac_sha1_key = None;
        let mut ed_pub = None;
        let mut ed_fallback_pub = None;
        let mut gitlab_digest = [0u8; 32];

        match provider {
            Provider::StandardWebhooks => {
                if let Ok(key) = decode_standard_webhook_key(trimmed) {
                    hmac_key = Some(hmac::Key::new(hmac::HMAC_SHA256, &key));
                }
            }
            Provider::Discord => {
                let hex_part = trimmed.strip_prefix("0x").unwrap_or(trimmed);
                if let Ok(raw) = hex::decode(hex_part) {
                    if raw.len() == 32 {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(&raw);
                        ed_pub = Some(arr);
                    }
                }
                let seed = derive_ed25519_seed(trimmed);
                if let Ok(kp) = Ed25519KeyPair::from_seed_unchecked(&seed) {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(kp.public_key().as_ref());
                    ed_fallback_pub = Some(arr);
                }
            }
            Provider::Gitlab | Provider::Telegram => {
                let d = digest::digest(&SHA256, trimmed.as_bytes());
                gitlab_digest.copy_from_slice(d.as_ref());
            }
            Provider::Vercel | Provider::Twilio => {
                hmac_sha1_key = Some(hmac::Key::new(
                    hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
                    trimmed.as_bytes(),
                ));
            }
            _ => {
                hmac_key = Some(hmac::Key::new(hmac::HMAC_SHA256, trimmed.as_bytes()));
            }
        }

        Self {
            provider,
            has_secret: true,
            tolerance_sec: tol,
            hmac_key,
            hmac_sha1_key,
            ed_pub,
            ed_fallback_pub,
            gitlab_digest,
        }
    }

    #[inline]
    pub fn provider(&self) -> Provider {
        self.provider
    }

    #[inline]
    pub fn has_secret(&self) -> bool {
        self.has_secret
    }

    #[inline]
    fn compute_mac(
        &self,
        s1: &[u8],
        sep1: u8,
        s2: &[u8],
        sep2: u8,
        payload: &[u8],
    ) -> Option<hmac::Tag> {
        let key = self.hmac_key.as_ref()?;
        let mut ctx = hmac::Context::with_key(key);
        if !s1.is_empty() {
            ctx.update(s1);
        }
        if sep1 != 0 {
            ctx.update(&[sep1]);
        }
        if !s2.is_empty() {
            ctx.update(s2);
        }
        if sep2 != 0 {
            ctx.update(&[sep2]);
        }
        if !payload.is_empty() {
            ctx.update(payload);
        }
        Some(ctx.sign())
    }

    #[inline]
    fn check_unix_ts(&self, raw: &str, now_unix: i64) -> bool {
        let ts = match parse_i64_ascii(raw.trim().as_bytes()) {
            Some(v) if v > 0 => v,
            _ => return false,
        };
        (now_unix - ts).abs() <= self.tolerance_sec
    }

    /// Zero-allocation hardware-assembly signature verification.
    #[inline]
    pub fn verify_fast(
        &self,
        raw_sig: &str,
        ts_hdr: &str,
        msg_id_hdr: &str,
        payload: &[u8],
        now_unix: i64,
    ) -> VerifyResult {
        if !self.has_secret {
            return VerifyResult::ok("unconfigured", "No signing secret configured");
        }
        let raw_sig = raw_sig.trim();
        if raw_sig.is_empty() {
            return VerifyResult::err("signature_missing", "Missing signature header");
        }

        match self.provider {
            Provider::Stripe => {
                let mut ts_raw = "";
                let mut candidates = [[0u8; 32]; 8];
                let mut cand_count = 0usize;
                for part in raw_sig.split(',') {
                    let part = part.trim();
                    if let Some((k, v)) = part.split_once('=') {
                        let k = k.trim();
                        let v = v.trim();
                        if k == "t" {
                            ts_raw = v;
                        } else if k == "v1" && cand_count < candidates.len() {
                            if decode_hex_32(v.as_bytes(), &mut candidates[cand_count]) {
                                cand_count += 1;
                            }
                        }
                    }
                }
                if ts_raw.is_empty() || cand_count == 0 {
                    return VerifyResult::err("signature_invalid", "Malformed Stripe-Signature header");
                }
                if !self.check_unix_ts(ts_raw, now_unix) {
                    return VerifyResult::err(
                        "signature_timestamp_expired",
                        "Stripe timestamp outside tolerance window",
                    );
                }
                let Some(expected) = self.compute_mac(ts_raw.as_bytes(), b'.', b"", 0, payload) else {
                    return VerifyResult::err("invalid_secret", "Invalid Stripe signing secret");
                };
                let exp_bytes = expected.as_ref();
                for c in &candidates[..cand_count] {
                    if bool::from(c.as_slice().ct_eq(exp_bytes)) {
                        return VerifyResult::ok("verified", "Valid Stripe v1 HMAC-SHA256 signature");
                    }
                }
                VerifyResult::err("signature_invalid", "Stripe HMAC digest mismatch")
            }

            Provider::Shopify => {
                let mut dec = [0u8; 32];
                if !decode_b64_32(raw_sig.as_bytes(), &mut dec) {
                    return VerifyResult::err("signature_invalid", "Invalid Shopify base64 signature");
                }
                let Some(expected) = self.compute_mac(b"", 0, b"", 0, payload) else {
                    return VerifyResult::err("invalid_secret", "Invalid Shopify signing secret");
                };
                if bool::from(dec.as_slice().ct_eq(expected.as_ref())) {
                    VerifyResult::ok("verified", "Valid Shopify Base64 HMAC-SHA256 signature")
                } else {
                    VerifyResult::err("signature_invalid", "Shopify HMAC digest mismatch")
                }
            }

            Provider::Slack => {
                let ts_raw = ts_hdr.trim();
                if ts_raw.is_empty() {
                    return VerifyResult::err(
                        "signature_missing",
                        "Missing X-Slack-Request-Timestamp header",
                    );
                }
                if !self.check_unix_ts(ts_raw, now_unix) {
                    return VerifyResult::err(
                        "signature_timestamp_expired",
                        "Slack timestamp outside tolerance window",
                    );
                }
                let Some(hex_sig) = raw_sig.strip_prefix("v0=") else {
                    return VerifyResult::err("signature_invalid", "Slack signature must start with v0=");
                };
                let mut dec = [0u8; 32];
                if !decode_hex_32(hex_sig.as_bytes(), &mut dec) {
                    return VerifyResult::err("signature_invalid", "Malformed Slack hex digest");
                }
                let Some(expected) =
                    self.compute_mac(b"v0", b':', ts_raw.as_bytes(), b':', payload)
                else {
                    return VerifyResult::err("invalid_secret", "Invalid Slack signing secret");
                };
                if bool::from(dec.as_slice().ct_eq(expected.as_ref())) {
                    VerifyResult::ok("verified", "Valid Slack v0 HMAC-SHA256 signature")
                } else {
                    VerifyResult::err("signature_invalid", "Slack HMAC digest mismatch")
                }
            }

            Provider::StandardWebhooks => {
                let msg_id = msg_id_hdr.trim();
                let ts_raw = ts_hdr.trim();
                if msg_id.is_empty() || ts_raw.is_empty() {
                    return VerifyResult::err(
                        "signature_missing",
                        "Missing webhook-id or webhook-timestamp header",
                    );
                }
                if !self.check_unix_ts(ts_raw, now_unix) {
                    return VerifyResult::err(
                        "signature_timestamp_expired",
                        "Standard Webhooks timestamp outside tolerance window",
                    );
                }
                let Some(expected) =
                    self.compute_mac(msg_id.as_bytes(), b'.', ts_raw.as_bytes(), b'.', payload)
                else {
                    return VerifyResult::err(
                        "invalid_secret",
                        "Invalid Standard Webhooks signing secret",
                    );
                };
                let exp_bytes = expected.as_ref();
                for tok in raw_sig.split_ascii_whitespace() {
                    if let Some(b64) = tok.strip_prefix("v1,") {
                        let mut dec = [0u8; 32];
                        if decode_b64_32(b64.as_bytes(), &mut dec)
                            && bool::from(dec.as_slice().ct_eq(exp_bytes))
                        {
                            return VerifyResult::ok(
                                "verified",
                                "Valid Standard Webhooks v1 signature",
                            );
                        }
                    }
                }
                VerifyResult::err("signature_invalid", "Standard Webhooks signature mismatch")
            }

            Provider::Discord => {
                let ts_raw = ts_hdr.trim();
                if ts_raw.is_empty() {
                    return VerifyResult::err(
                        "signature_missing",
                        "Missing X-Signature-Timestamp header",
                    );
                }
                if !self.check_unix_ts(ts_raw, now_unix) {
                    return VerifyResult::err(
                        "signature_timestamp_expired",
                        "Discord timestamp outside tolerance window",
                    );
                }
                let mut sig_bytes = [0u8; 64];
                if !decode_hex_64(raw_sig.as_bytes(), &mut sig_bytes) {
                    return VerifyResult::err("signature_invalid", "Malformed Ed25519 signature");
                }
                let mut msg = Vec::with_capacity(ts_raw.len() + payload.len());
                msg.extend_from_slice(ts_raw.as_bytes());
                msg.extend_from_slice(payload);
                let ok = self
                    .ed_pub
                    .as_ref()
                    .map(|k| UnparsedPublicKey::new(&ED25519, k).verify(&msg, &sig_bytes).is_ok())
                    .unwrap_or(false)
                    || self
                        .ed_fallback_pub
                        .as_ref()
                        .map(|k| UnparsedPublicKey::new(&ED25519, k).verify(&msg, &sig_bytes).is_ok())
                        .unwrap_or(false);
                if ok {
                    VerifyResult::ok("verified", "Valid Discord Ed25519 signature")
                } else {
                    VerifyResult::err("signature_invalid", "Discord Ed25519 signature mismatch")
                }
            }

            Provider::Paddle => {
                let mut ts_raw = "";
                let mut candidates = [[0u8; 32]; 8];
                let mut cand_count = 0usize;
                for part in raw_sig.split(|c| c == ';' || c == ',') {
                    let part = part.trim();
                    if let Some((k, v)) = part.split_once('=') {
                        let k = k.trim();
                        let v = v.trim();
                        if k == "ts" {
                            ts_raw = v;
                        } else if k == "h1" && cand_count < candidates.len() {
                            if decode_hex_32(v.as_bytes(), &mut candidates[cand_count]) {
                                cand_count += 1;
                            }
                        }
                    }
                }
                if ts_raw.is_empty() || cand_count == 0 {
                    return VerifyResult::err("signature_invalid", "Malformed Paddle-Signature header");
                }
                if !self.check_unix_ts(ts_raw, now_unix) {
                    return VerifyResult::err(
                        "signature_timestamp_expired",
                        "Paddle timestamp outside tolerance window",
                    );
                }
                let Some(expected) = self.compute_mac(ts_raw.as_bytes(), b':', b"", 0, payload) else {
                    return VerifyResult::err("invalid_secret", "Invalid Paddle signing secret");
                };
                let exp_bytes = expected.as_ref();
                for c in &candidates[..cand_count] {
                    if bool::from(c.as_slice().ct_eq(exp_bytes)) {
                        return VerifyResult::ok("verified", "Valid Paddle HMAC-SHA256 signature");
                    }
                }
                VerifyResult::err("signature_invalid", "Paddle HMAC digest mismatch")
            }

            Provider::Twitch => {
                let msg_id = msg_id_hdr.trim();
                let ts_raw = ts_hdr.trim();
                if msg_id.is_empty() || ts_raw.is_empty() {
                    return VerifyResult::err(
                        "signature_missing",
                        "Missing Twitch EventSub ID or timestamp header",
                    );
                }
                let parsed = match DateTime::parse_from_rfc3339(ts_raw) {
                    Ok(dt) => dt.timestamp(),
                    Err(_) => {
                        return VerifyResult::err(
                            "signature_timestamp_expired",
                            "Invalid Twitch RFC3339 timestamp",
                        );
                    }
                };
                if (now_unix - parsed).abs() > self.tolerance_sec {
                    return VerifyResult::err(
                        "signature_timestamp_expired",
                        "Twitch timestamp outside tolerance window",
                    );
                }
                if raw_sig.len() < 7 || !raw_sig[..7].eq_ignore_ascii_case("sha256=") {
                    return VerifyResult::err(
                        "signature_invalid",
                        "Twitch signature must start with sha256=",
                    );
                }
                let mut dec = [0u8; 32];
                if !decode_hex_32(&raw_sig.as_bytes()[7..], &mut dec) {
                    return VerifyResult::err("signature_invalid", "Malformed Twitch signature hex");
                }
                let Some(expected) =
                    self.compute_mac(msg_id.as_bytes(), 0, ts_raw.as_bytes(), 0, payload)
                else {
                    return VerifyResult::err("invalid_secret", "Invalid Twitch signing secret");
                };
                if bool::from(dec.as_slice().ct_eq(expected.as_ref())) {
                    VerifyResult::ok("verified", "Valid Twitch EventSub HMAC-SHA256 signature")
                } else {
                    VerifyResult::err("signature_invalid", "Twitch HMAC digest mismatch")
                }
            }

            Provider::Gitlab | Provider::Telegram => {
                let cand = digest::digest(&SHA256, raw_sig.as_bytes());
                if bool::from(cand.as_ref().ct_eq(&self.gitlab_digest)) {
                    let msg = if self.provider == Provider::Telegram {
                        "Valid Telegram secret token"
                    } else {
                        "Valid GitLab webhook token"
                    };
                    VerifyResult::ok("verified", msg)
                } else {
                    VerifyResult::err("signature_invalid", "Secret token mismatch")
                }
            }

            Provider::Vercel => {
                let hex_part = match raw_sig.split_once('=') {
                    Some((_, rhs)) => rhs.trim(),
                    None => raw_sig,
                };
                let mut dec = [0u8; 20];
                if !decode_hex_20(hex_part.as_bytes(), &mut dec) {
                    return VerifyResult::err("signature_invalid", "Malformed Vercel HMAC-SHA1 hex");
                }
                let Some(key) = self.hmac_sha1_key.as_ref() else {
                    return VerifyResult::err("invalid_secret", "Invalid Vercel signing secret");
                };
                let expected = hmac::sign(key, payload);
                if bool::from(dec.as_slice().ct_eq(expected.as_ref())) {
                    VerifyResult::ok("verified", "Valid Vercel HMAC-SHA1 signature")
                } else {
                    VerifyResult::err("signature_invalid", "Vercel HMAC-SHA1 digest mismatch")
                }
            }

            Provider::Twilio => {
                let mut dec = [0u8; 20];
                if !decode_b64_20(raw_sig.as_bytes(), &mut dec) {
                    return VerifyResult::err("signature_invalid", "Malformed Twilio Base64 SHA-1 signature");
                }
                let Some(key) = self.hmac_sha1_key.as_ref() else {
                    return VerifyResult::err("invalid_secret", "Invalid Twilio auth token");
                };
                let expected = hmac::sign(key, payload);
                if bool::from(dec.as_slice().ct_eq(expected.as_ref())) {
                    VerifyResult::ok("verified", "Valid Twilio HMAC-SHA1 signature")
                } else {
                    VerifyResult::err("signature_invalid", "Twilio HMAC-SHA1 digest mismatch")
                }
            }

            Provider::Github
            | Provider::Linear
            | Provider::Sentry
            | Provider::Bitbucket
            | Provider::Generic
            | Provider::Agent => {
                let hex_part = match raw_sig.split_once('=') {
                    Some((_, rhs)) => rhs.trim(),
                    None => raw_sig,
                };
                let mut dec = [0u8; 32];
                if !decode_hex_32(hex_part.as_bytes(), &mut dec) {
                    return VerifyResult::err("signature_invalid", "Malformed hex SHA-256 signature");
                }
                let Some(expected) = self.compute_mac(b"", 0, b"", 0, payload) else {
                    return VerifyResult::err("invalid_secret", "Invalid signing secret");
                };
                if bool::from(dec.as_slice().ct_eq(expected.as_ref())) {
                    VerifyResult::ok("verified", "Valid HMAC-SHA256 signature")
                } else {
                    VerifyResult::err("signature_invalid", "HMAC-SHA256 digest mismatch")
                }
            }
        }
    }
}

/// Outbound Standard Webhooks v1.0 signer using hardware-accelerated `ring`.
#[derive(Clone)]
pub struct OutboundSigner {
    hmac_key: Option<hmac::Key>,
}

impl OutboundSigner {
    pub fn new(secret: &str) -> Self {
        let hmac_key = decode_standard_webhook_key(secret)
            .ok()
            .map(|k| hmac::Key::new(hmac::HMAC_SHA256, &k));
        Self { hmac_key }
    }

    pub fn enabled(&self) -> bool {
        self.hmac_key.is_some()
    }

    pub fn sign_headers(
        &self,
        delivery_id: &str,
        payload: &[u8],
        now_unix: i64,
    ) -> Option<Vec<(String, String)>> {
        let key = self.hmac_key.as_ref()?;
        let msg_id = format!("msg_{delivery_id}");
        let ts = now_unix.to_string();

        let mut c1 = hmac::Context::with_key(key);
        c1.update(msg_id.as_bytes());
        c1.update(b".");
        c1.update(ts.as_bytes());
        c1.update(b".");
        c1.update(payload);
        let std_sig = format!("v1,{}", STANDARD.encode(c1.sign().as_ref()));

        let tag2 = hmac::sign(key, payload);
        let hex_sig = format!("sha256={}", hex::encode(tag2.as_ref()));

        Some(vec![
            ("webhook-id".to_owned(), msg_id),
            ("webhook-timestamp".to_owned(), ts),
            ("webhook-signature".to_owned(), std_sig),
            ("X-Hookguard-Signature-256".to_owned(), hex_sig),
        ])
    }
}

pub struct SignedRequest {
    pub provider: Provider,
    pub signature_header: String,
    pub headers: BTreeMap<String, String>,
    pub payload: Vec<u8>,
}

pub fn sample_payload(provider: Provider, now_unix: i64) -> Vec<u8> {
    let id = fast_random_hex(8);
    let iso = DateTime::from_timestamp(now_unix, 0)
        .unwrap_or_else(Utc::now)
        .to_rfc3339();
    let s = match provider {
        Provider::Stripe => format!(
            r#"{{"id":"evt_{id}","object":"event","api_version":"2024-06-20","created":{now_unix},"type":"payment_intent.succeeded","data":{{"object":{{"id":"pi_{id}","amount":4900,"currency":"usd","status":"succeeded"}}}}}}"#
        ),
        Provider::Github => format!(
            r#"{{"ref":"refs/heads/main","after":"{id}","repository":{{"full_name":"acme/hookguard-demo","private":false}},"pusher":{{"name":"octocat"}},"head_commit":{{"id":"{id}","timestamp":"{iso}","message":"chore: verify webhook delivery pipeline"}}}}"#
        ),
        Provider::Shopify => format!(
            r#"{{"id":{now_unix},"order_number":1042,"created_at":"{iso}","currency":"USD","total_price":"129.00","financial_status":"paid","email":"buyer@example.com"}}"#
        ),
        Provider::Slack => format!(
            r#"{{"type":"event_callback","team_id":"T01HOOKGUARD","event_id":"Ev{id}","event_time":{now_unix},"event":{{"type":"app_mention","user":"U01DEV","channel":"C01OPS","text":"inspect failed webhooks"}}}}"#
        ),
        Provider::StandardWebhooks => format!(
            r#"{{"type":"invoice.paid","timestamp":"{iso}","data":{{"id":"inv_{id}","customer_id":"cus_demo","amount_cents":9900,"currency":"USD"}}}}"#
        ),
        Provider::Linear => format!(
            r#"{{"action":"create","type":"Issue","createdAt":"{iso}","webhookTimestamp":{},"data":{{"id":"lin_{id}","identifier":"ENG-404","title":"Verify billing webhook idempotency","priority":1}}}}"#,
            now_unix * 1000
        ),
        Provider::Discord => format!(
            r#"{{"id":"12457890{now_unix}","type":2,"application_id":"100000000000000000","data":{{"name":"deploy-status","options":[{{"name":"env","value":"production"}}]}}}}"#
        ),
        Provider::Paddle => format!(
            r#"{{"event_id":"evt_{id}","event_type":"transaction.completed","occurred_at":"{iso}","data":{{"id":"txn_{id}","currency_code":"USD","status":"completed"}}}}"#
        ),
        Provider::Twitch => format!(
            r#"{{"subscription":{{"id":"sub_{id}","type":"channel.follow","version":"2"}},"event":{{"user_login":"hookguard_dev","broadcaster_user_login":"acme_live"}}}}"#
        ),
        Provider::Gitlab => format!(
            r#"{{"object_kind":"pipeline","object_attributes":{{"id":{now_unix},"ref":"main","status":"success"}},"project":{{"path_with_namespace":"acme/hookguard"}}}}"#
        ),
        Provider::Sentry => format!(
            r#"{{"action":"created","data":{{"issue":{{"id":"iss_{id}","title":"TimeoutError in billing webhook","level":"error"}}}}}}"#
        ),
        Provider::Vercel => format!(
            r#"{{"id":"uev_{id}","type":"deployment.succeeded","createdAt":{},"payload":{{"deployment":{{"id":"dpl_{id}","url":"hookguard-demo.vercel.app"}}}}}}"#,
            now_unix * 1000
        ),
        Provider::Twilio => format!(
            r#"{{"MessageSid":"SM{id}","AccountSid":"AC00000000000000000000000000000000","MessageStatus":"delivered","To":"+15550100","From":"+15550199"}}"#
        ),
        Provider::Telegram => format!(
            r#"{{"update_id":{now_unix},"message":{{"message_id":42,"date":{now_unix},"text":"/status hookguard","chat":{{"id":1001,"type":"private"}}}}}}"#
        ),
        Provider::Bitbucket => format!(
            r#"{{"push":{{"changes":[{{"new":{{"name":"main","target":{{"hash":"{id}"}}}}}}]}},"repository":{{"full_name":"acme/hookguard"}}}}"#
        ),
        Provider::Agent => format!(
            r#"{{"id":"evt_{id}","type":"agent.workflow.completed","created":"{iso}","source":"hookguard.cli","data":{{"run_id":"run_{id}","status":"completed"}}}}"#
        ),
        Provider::Generic => format!(
            r#"{{"id":"evt_{id}","type":"hookguard.sample","timestamp":"{iso}","data":{{"source":"hookguard-rust","ok":true}}}}"#
        ),
    };
    s.into_bytes()
}

pub fn sign_request(
    provider: Provider,
    secret: &str,
    payload: Vec<u8>,
    now_unix: i64,
) -> Result<SignedRequest, String> {
    let mut headers = BTreeMap::new();
    headers.insert("Content-Type".to_owned(), "application/json".to_owned());
    headers.insert("User-Agent".to_owned(), "HookGuard-CLI/0.7.0".to_owned());

    let sig_header = provider.signature_header().to_owned();
    let ts = now_unix.to_string();
    let id = fast_random_hex(8);

    let hmac_hex = |key_bytes: &[u8], parts: &[&[u8]]| -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, key_bytes);
        let mut ctx = hmac::Context::with_key(&key);
        for p in parts {
            ctx.update(p);
        }
        hex::encode(ctx.sign().as_ref())
    };
    let hmac_b64 = |key_bytes: &[u8], parts: &[&[u8]]| -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, key_bytes);
        let mut ctx = hmac::Context::with_key(&key);
        for p in parts {
            ctx.update(p);
        }
        STANDARD.encode(ctx.sign().as_ref())
    };

    match provider {
        Provider::Stripe => {
            headers.insert("Stripe-Event-Id".to_owned(), format!("evt_{id}"));
            headers.insert(
                "Stripe-Event-Type".to_owned(),
                "payment_intent.succeeded".to_owned(),
            );
            if !secret.is_empty() {
                let sig = hmac_hex(secret.as_bytes(), &[ts.as_bytes(), b".", &payload]);
                headers.insert(sig_header.clone(), format!("t={ts},v1={sig}"));
            }
        }
        Provider::Github => {
            headers.insert("X-GitHub-Event".to_owned(), "push".to_owned());
            headers.insert("X-GitHub-Delivery".to_owned(), id);
            if !secret.is_empty() {
                let sig = hmac_hex(secret.as_bytes(), &[&payload]);
                headers.insert(sig_header.clone(), format!("sha256={sig}"));
            }
        }
        Provider::Shopify => {
            headers.insert("X-Shopify-Topic".to_owned(), "orders/create".to_owned());
            headers.insert(
                "X-Shopify-Shop-Domain".to_owned(),
                "demo.myshopify.com".to_owned(),
            );
            if !secret.is_empty() {
                headers.insert(sig_header.clone(), hmac_b64(secret.as_bytes(), &[&payload]));
            }
        }
        Provider::Slack => {
            headers.insert("X-Slack-Request-Timestamp".to_owned(), ts.clone());
            if !secret.is_empty() {
                let sig = hmac_hex(secret.as_bytes(), &[b"v0:", ts.as_bytes(), b":", &payload]);
                headers.insert(sig_header.clone(), format!("v0={sig}"));
            }
        }
        Provider::StandardWebhooks => {
            let msg_id = format!("msg_{id}");
            headers.insert("webhook-id".to_owned(), msg_id.clone());
            headers.insert("webhook-timestamp".to_owned(), ts.clone());
            if !secret.is_empty() {
                let key = decode_standard_webhook_key(secret)?;
                let sig = hmac_b64(&key, &[msg_id.as_bytes(), b".", ts.as_bytes(), b".", &payload]);
                headers.insert(sig_header.clone(), format!("v1,{sig}"));
            }
        }
        Provider::Linear => {
            headers.insert("Linear-Event".to_owned(), "Issue".to_owned());
            headers.insert("Linear-Delivery".to_owned(), id);
            if !secret.is_empty() {
                headers.insert(sig_header.clone(), hmac_hex(secret.as_bytes(), &[&payload]));
            }
        }
        Provider::Discord => {
            headers.insert("X-Signature-Timestamp".to_owned(), ts.clone());
            headers.insert(
                "X-HookGuard-Event".to_owned(),
                "APPLICATION_COMMAND".to_owned(),
            );
            if !secret.is_empty() {
                let seed = derive_ed25519_seed(secret);
                let kp = Ed25519KeyPair::from_seed_unchecked(&seed)
                    .map_err(|_| "ed25519 keypair init failed".to_owned())?;
                let mut msg = Vec::with_capacity(ts.len() + payload.len());
                msg.extend_from_slice(ts.as_bytes());
                msg.extend_from_slice(&payload);
                headers.insert(sig_header.clone(), hex::encode(kp.sign(&msg).as_ref()));
            }
        }
        Provider::Paddle => {
            if !secret.is_empty() {
                let sig = hmac_hex(secret.as_bytes(), &[ts.as_bytes(), b":", &payload]);
                headers.insert(sig_header.clone(), format!("ts={ts};h1={sig}"));
            }
        }
        Provider::Twitch => {
            let msg_id = format!("tw_{id}");
            let iso = DateTime::from_timestamp(now_unix, 0)
                .unwrap_or_else(Utc::now)
                .to_rfc3339();
            headers.insert("Twitch-Eventsub-Message-Id".to_owned(), msg_id.clone());
            headers.insert("Twitch-Eventsub-Message-Timestamp".to_owned(), iso.clone());
            headers.insert(
                "Twitch-Eventsub-Subscription-Type".to_owned(),
                "channel.follow".to_owned(),
            );
            if !secret.is_empty() {
                let sig = hmac_hex(
                    secret.as_bytes(),
                    &[msg_id.as_bytes(), iso.as_bytes(), &payload],
                );
                headers.insert(sig_header.clone(), format!("sha256={sig}"));
            }
        }
        Provider::Gitlab => {
            headers.insert("X-Gitlab-Event".to_owned(), "Pipeline Hook".to_owned());
            headers.insert("X-Gitlab-Event-UUID".to_owned(), format!("gl-{id}"));
            if !secret.is_empty() {
                headers.insert(sig_header.clone(), secret.to_owned());
            }
        }
        Provider::Sentry => {
            headers.insert("Sentry-Hook-Resource".to_owned(), "issue".to_owned());
            headers.insert("Request-ID".to_owned(), format!("req_{id}"));
            if !secret.is_empty() {
                headers.insert(sig_header.clone(), hmac_hex(secret.as_bytes(), &[&payload]));
            }
        }
        Provider::Vercel => {
            headers.insert("x-vercel-event".to_owned(), "deployment.succeeded".to_owned());
            if !secret.is_empty() {
                let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret.as_bytes());
                let sig = hex::encode(hmac::sign(&key, &payload).as_ref());
                headers.insert(sig_header.clone(), sig);
            }
        }
        Provider::Twilio => {
            headers.insert("X-Twilio-Event".to_owned(), "message.delivered".to_owned());
            if !secret.is_empty() {
                let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret.as_bytes());
                let sig = STANDARD.encode(hmac::sign(&key, &payload).as_ref());
                headers.insert(sig_header.clone(), sig);
            }
        }
        Provider::Telegram => {
            headers.insert("X-HookGuard-Event".to_owned(), "telegram.message".to_owned());
            if !secret.is_empty() {
                headers.insert(sig_header.clone(), secret.to_owned());
            }
        }
        Provider::Bitbucket => {
            headers.insert("X-Event-Key".to_owned(), "repo:push".to_owned());
            headers.insert("X-Request-UUID".to_owned(), id);
            if !secret.is_empty() {
                let sig = hmac_hex(secret.as_bytes(), &[&payload]);
                headers.insert(sig_header.clone(), format!("sha256={sig}"));
            }
        }
        Provider::Agent => {
            headers.insert(
                "X-Agent-Event".to_owned(),
                "agent.workflow.completed".to_owned(),
            );
            headers.insert("X-Agent-Run-Id".to_owned(), format!("run_{id}"));
            if !secret.is_empty() {
                let sig = hmac_hex(secret.as_bytes(), &[&payload]);
                headers.insert(sig_header.clone(), format!("sha256={sig}"));
            }
        }
        Provider::Generic => {
            if !secret.is_empty() {
                let sig = hmac_hex(secret.as_bytes(), &[&payload]);
                headers.insert(sig_header.clone(), format!("sha256={sig}"));
            }
        }
    }

    Ok(SignedRequest {
        provider,
        signature_header: sig_header,
        headers,
        payload,
    })
}

#[inline]
fn from_hex_byte(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
fn decode_hex_20(src: &[u8], dst: &mut [u8; 20]) -> bool {
    if src.len() != 40 {
        return false;
    }
    for i in 0..20 {
        let Some(hi) = from_hex_byte(src[i * 2]) else {
            return false;
        };
        let Some(lo) = from_hex_byte(src[i * 2 + 1]) else {
            return false;
        };
        dst[i] = (hi << 4) | lo;
    }
    true
}

#[inline]
fn decode_b64_20(src: &[u8], dst: &mut [u8; 20]) -> bool {
    if src.len() < 26 || src.len() > 32 {
        return false;
    }
    let mut out = [0u8; 32];
    let dec = STANDARD
        .decode_slice(src, &mut out)
        .or_else(|_| STANDARD_NO_PAD.decode_slice(src, &mut out));
    match dec {
        Ok(20) => {
            dst.copy_from_slice(&out[..20]);
            true
        }
        _ => false,
    }
}

#[inline]
fn decode_hex_32(src: &[u8], dst: &mut [u8; 32]) -> bool {
    if src.len() != 64 {
        return false;
    }
    for i in 0..32 {
        let Some(hi) = from_hex_byte(src[i * 2]) else {
            return false;
        };
        let Some(lo) = from_hex_byte(src[i * 2 + 1]) else {
            return false;
        };
        dst[i] = (hi << 4) | lo;
    }
    true
}

#[inline]
fn decode_hex_64(src: &[u8], dst: &mut [u8; 64]) -> bool {
    if src.len() != 128 {
        return false;
    }
    for i in 0..64 {
        let Some(hi) = from_hex_byte(src[i * 2]) else {
            return false;
        };
        let Some(lo) = from_hex_byte(src[i * 2 + 1]) else {
            return false;
        };
        dst[i] = (hi << 4) | lo;
    }
    true
}

#[inline]
fn decode_b64_32(src: &[u8], dst: &mut [u8; 32]) -> bool {
    if src.len() < 42 || src.len() > 48 {
        return false;
    }
    let mut out = [0u8; 48];
    let dec = STANDARD
        .decode_slice(src, &mut out)
        .or_else(|_| STANDARD_NO_PAD.decode_slice(src, &mut out));
    match dec {
        Ok(32) => {
            dst.copy_from_slice(&out[..32]);
            true
        }
        _ => false,
    }
}

#[inline]
fn parse_i64_ascii(b: &[u8]) -> Option<i64> {
    if b.is_empty() || b.len() > 19 {
        return None;
    }
    let mut v: i64 = 0;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((c - b'0') as i64)?;
    }
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::now_unix_secs;

    #[test]
    fn verify_all_16_providers_roundtrip_and_tamper_reject() {
        let providers = [
            Provider::Stripe,
            Provider::Github,
            Provider::Shopify,
            Provider::Slack,
            Provider::StandardWebhooks,
            Provider::Linear,
            Provider::Discord,
            Provider::Paddle,
            Provider::Twitch,
            Provider::Gitlab,
            Provider::Sentry,
            Provider::Vercel,
            Provider::Twilio,
            Provider::Telegram,
            Provider::Bitbucket,
            Provider::Generic,
        ];
        let now = now_unix_secs();
        for p in providers {
            let secret = if p == Provider::StandardWebhooks {
                format!("whsec_{}", STANDARD.encode(b"0123456789abcdef0123456789abcdef"))
            } else {
                format!("test_secret_{}", p.as_str())
            };
            let payload = sample_payload(p, now);
            let signed = sign_request(p, &secret, payload.clone(), now).unwrap();
            let verifier = Verifier::new(p, &secret, 300);

            let sig = signed.headers.get(&signed.signature_header).map(|s| s.as_str()).unwrap_or("");
            let (ts_k, id_k) = p.secondary_headers();
            let ts = if ts_k.is_empty() { "" } else { signed.headers.get(ts_k).map(|s| s.as_str()).unwrap_or("") };
            let mid = if id_k.is_empty() { "" } else { signed.headers.get(id_k).map(|s| s.as_str()).unwrap_or("") };

            let ok = verifier.verify_fast(sig, ts, mid, &payload, now);
            assert!(ok.valid, "provider {} failed valid check: {:?}", p.as_str(), ok);

            let mut bad_payload = payload.clone();
            bad_payload.push(b' ');
            if p != Provider::Gitlab && p != Provider::Telegram {
                let bad = verifier.verify_fast(sig, ts, mid, &bad_payload, now);
                assert!(!bad.valid, "provider {} accepted tampered payload", p.as_str());
            } else {
                let bad = verifier.verify_fast("wrong-token", ts, mid, &payload, now);
                assert!(!bad.valid, "{} accepted wrong token", p.as_str());
            }
        }
    }
}
