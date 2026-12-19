# Multi-Destination Event Sinks (12 Native Transports)

HookGuard `v0.8.0` routes any **inbound webhook** (`POST /i/{slug}`) or **outbound WaaS event** (`POST /o/publish`) to **12 native destination transports** — implemented directly in pure Rust with hardware `ring` cryptography and zero heavy third-party cloud/C SDK dependencies.

Every sink inherits HookGuard's **WAL crash durability**, **SSRF host/IP guard**, **11-operator JSON filtering**, **declarative edge payload transforms**, **circuit breaker**, **downstream pacing**, **retry scheduling**, **DLQ**, and **W3C `traceparent` / OpenTelemetry OTLP spans**.

| # | Sink | URI Scheme | Wire Protocol / Auth | Required Environment Variables |
| ---: | --- | --- | --- | --- |
| 1 | **HTTP / HTTPS Webhook** | `https://api.example.com/webhooks` | Standard Webhooks v1 (`webhook-id`, `webhook-timestamp`, `webhook-signature`), `Retry-After`, optional mTLS / Custom CA / Proxy | Optional `HOOKGUARD_MTLS_CERT`, `HOOKGUARD_MTLS_KEY`, `HOOKGUARD_CA_CERT` |
| 2 | **Apache Kafka / Redpanda** | `kafka://broker:9092/topic[/partition]` | Native Kafka Binary Wire Protocol `ProduceRequest` v1 + IEEE CRC32 + leader ack (`RequiredAcks=1`) | None (TCP wire) |
| 3 | **RabbitMQ / AMQP 0-9-1** | `amqp://[user:pass@]host:5672/[vhost/]exchange/routing_key` | Native AMQP 0-9-1 handshake (PLAIN SASL) + persistent `Basic.Publish` (`delivery_mode=2`) | Optional creds in URI (default `guest:guest`) |
| 4 | **AWS SQS** | `sqs+https://sqs.<region>.amazonaws.com/<acct>/<queue>` | Hardware `ring` AWS Signature Version 4 (`SendMessage`) | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN` |
| 5 | **AWS EventBridge** | `eventbridge+https://events.<region>.amazonaws.com/<bus>` | Hardware `ring` AWS Signature Version 4 (`AWSEvents.PutEvents`) | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN` |
| 6 | **Google Cloud Pub/Sub** | `pubsub+https://pubsub.googleapis.com/v1/projects/<p>/topics/<t>:publish` | REST `:publish` with base64 message data + `event_id`/`slug`/`traceparent` attributes | `GCP_PUBSUB_TOKEN` or `GOOGLE_OAUTH_ACCESS_TOKEN` |
| 7 | **Azure Service Bus** | `servicebus+https://<ns>.servicebus.windows.net/<entity>/messages` | Native `ring` HMAC-SHA256 `SharedAccessSignature` (SAS) or Bearer + `BrokerProperties` | `AZURE_SERVICEBUS_KEY_NAME` + `AZURE_SERVICEBUS_KEY` (or `AZURE_SERVICEBUS_TOKEN`) |
| 8 | **Redis Streams** | `redis://[pass@]host:6379/<stream_key>` | Native RESP2 `XADD <stream> * id ... slug ... event_type ... payload ...` | Optional password in URI |
| 9 | **NATS** | `nats://[token@]host:4222/<subject>` | Native NATS TCP `CONNECT` + `PUB <subject>` + `PING`/`PONG` flush verification | Optional token in URI |
| 10 | **Local NDJSON File** | `file:///var/log/hookguard/events.ndjson` | Atomic JSON-Lines append (ready for DuckDB / ClickHouse ingestion; requires `--allow-localhost`) | None |
| 11 | **Slack** | `slack://hooks.slack.com/services/T00/B00/XXX` | Formatted Slack Block Kit JSON message | None |
| 12 | **Discord** | `discord://discord.com/api/webhooks/<id>/<token>` | Formatted Discord Rich Embed JSON message | None |

## Multi-Sink Fanout Example (`hookguard.endpoints.json`)

Send every verified Stripe `invoice.paid` webhook simultaneously to Apache Kafka (for analytics), AWS EventBridge (for billing workflows), your internal HTTPS service, and Slack alerts:

```json
{
  "version": "0.8.0",
  "endpoints": [
    {
      "slug": "stripe-prod",
      "ingress_provider": "stripe",
      "ingress_hmac_secret": "${STRIPE_WEBHOOK_SECRET}",
      "target_url": "https://billing.internal/webhooks/stripe",
      "fanout_target_urls": [
        "kafka://redpanda.internal:9092/billing.stripe",
        "eventbridge+https://events.us-east-1.amazonaws.com/billing-bus",
        "slack://hooks.slack.com/services/${SLACK_WEBHOOK_PATH}"
      ],
      "delivery_filter_rules": {
        "event_types": ["invoice.paid", "charge.refunded"]
      },
      "delivery_rate_per_sec": 200,
      "max_in_flight": 16
    }
  ]
}
```
