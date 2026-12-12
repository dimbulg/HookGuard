from __future__ import annotations

import base64
import hashlib
import hmac
import time
from dataclasses import dataclass
from typing import Mapping, Sequence


class WebhookVerificationError(ValueError):
    """Raised when a Standard Webhooks signature or timestamp is invalid."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class VerifiedWebhook:
    webhook_id: str
    timestamp: int


def _decode_secret(secret: str) -> bytes:
    trimmed = secret.strip()
    if not trimmed:
        raise WebhookVerificationError("INVALID_SECRET", "Signing secret must not be empty")
    if trimmed.startswith("whsec_"):
        encoded = trimmed[len("whsec_") :]
        padding = "=" * ((4 - len(encoded) % 4) % 4)
        raw = base64.b64decode(encoded + padding)
        if not raw:
            raise WebhookVerificationError("INVALID_SECRET", "Decoded whsec_ secret is empty")
        return raw
    return trimmed.encode("utf-8")


def _lookup_header(headers: Mapping[str, str], target: str) -> str:
    lower = target.lower()
    for key, value in headers.items():
        if key.lower() == lower:
            return value.strip()
    return ""


def sign_standard_webhook(
    payload: bytes | str,
    secret: str,
    webhook_id: str,
    timestamp: int | None = None,
) -> dict[str, str]:
    """Generate Standard Webhooks v1.0 headers for a payload."""
    key = _decode_secret(secret)
    ts = int(time.time()) if timestamp is None else int(timestamp)
    raw_body = payload if isinstance(payload, bytes) else payload.encode("utf-8")
    signed = f"{webhook_id}.{ts}.".encode("utf-8") + raw_body
    digest = base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode("ascii")
    return {
        "webhook-id": webhook_id,
        "webhook-timestamp": str(ts),
        "webhook-signature": f"v1,{digest}",
    }


def verify_standard_webhook(
    payload: bytes | str,
    headers: Mapping[str, str],
    secret: str | Sequence[str],
    *,
    tolerance_seconds: int = 300,
    now_unix: int | None = None,
) -> VerifiedWebhook:
    """Verify HookGuard outbound Standard Webhooks v1.0 headers."""
    webhook_id = _lookup_header(headers, "webhook-id")
    ts_raw = _lookup_header(headers, "webhook-timestamp")
    sig_header = _lookup_header(headers, "webhook-signature")

    if not webhook_id or not ts_raw or not sig_header:
        raise WebhookVerificationError(
            "MISSING_HEADERS",
            "Missing required Standard Webhooks headers (webhook-id, webhook-timestamp, webhook-signature)",
        )

    try:
        ts = int(ts_raw)
    except ValueError as exc:
        raise WebhookVerificationError("INVALID_TIMESTAMP", "Invalid webhook-timestamp header") from exc

    if ts <= 0:
        raise WebhookVerificationError("INVALID_TIMESTAMP", "Invalid webhook-timestamp header")

    now = int(time.time()) if now_unix is None else int(now_unix)
    if abs(now - ts) > tolerance_seconds:
        raise WebhookVerificationError(
            "TIMESTAMP_EXPIRED",
            f"Webhook timestamp outside allowed {tolerance_seconds}s replay window",
        )

    candidates: list[bytes] = []
    for token in sig_header.split():
        if not token.startswith("v1,"):
            continue
        b64 = token[3:]
        padding = "=" * ((4 - len(b64) % 4) % 4)
        try:
            decoded = base64.b64decode(b64 + padding)
        except Exception:
            continue
        if len(decoded) == 32:
            candidates.append(decoded)

    if not candidates:
        raise WebhookVerificationError("INVALID_SIGNATURE", "No valid v1 signature found")

    secrets = [secret] if isinstance(secret, str) else list(secret)
    raw_body = payload if isinstance(payload, bytes) else payload.encode("utf-8")
    signed = f"{webhook_id}.{ts_raw}.".encode("utf-8") + raw_body

    for candidate_secret in secrets:
        key = _decode_secret(candidate_secret)
        expected = hmac.new(key, signed, hashlib.sha256).digest()
        for candidate in candidates:
            if hmac.compare_digest(candidate, expected):
                return VerifiedWebhook(webhook_id=webhook_id, timestamp=ts)

    raise WebhookVerificationError("INVALID_SIGNATURE", "Webhook signature verification failed")
