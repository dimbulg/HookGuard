# Official HookGuard Rust SDK (`hookguard-sdk`)

Hardware-accelerated Standard Webhooks v1 verification & signing (`ring` + `subtle`) plus a lightweight synchronous client for HookGuard's Bidirectional Outbound WaaS (`POST /o/publish`), White-Label Embeddable Customer Portal (`POST /api/portal-sessions`), DLQ replay, and HA cluster inspection.

## Install

```toml
[dependencies]
hookguard-sdk = "0.8"

# Or verification-only with zero HTTP stack:
# hookguard-sdk = { version = "0.8", default-features = false }
```

## Verify Incoming Standard Webhooks

```rust
use hookguard_sdk::verify_standard_webhook;

verify_standard_webhook(
    &std::env::var("WEBHOOK_SECRET")?,
    webhook_id_header,
    webhook_timestamp_header,
    webhook_signature_header,
    raw_body_bytes,
    300,
    None,
)?;
```

## Publish Outbound Events & Mint Embeddable Portal Sessions

```rust
use hookguard_sdk::{HookGuardClient, PortalSessionRequest, PublishEventRequest};
use serde_json::json;

let client = HookGuardClient::new("http://localhost:8080", "your-api-key");

let res = client.publish_event(&PublishEventRequest {
    tenant_id: "org_acme".into(),
    event_type: "invoice.paid".into(),
    idempotency_key: "inv_991".into(),
    payload: json!({ "invoice_id": "inv_991", "amount": 49900 }),
})?;

let session = client.create_portal_session(&PortalSessionRequest {
    tenant_id: "org_acme".into(),
    brand_name: Some("Acme Cloud".into()),
    accent_color: Some("#a3e635".into()),
    ttl_sec: Some(3600),
    read_only: Some(false),
})?;
println!("Embed iframe URL: {}", session.portal_url);
```
