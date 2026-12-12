"use client";

import { useEffect, useState } from "react";
import { ChevronDown, KeyRound, Loader2, Shield, Sparkles, X } from "lucide-react";
import type { Endpoint } from "@/components/hookguard/types";
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME, readBrowserCookie } from "@/lib/csrf";
import {
  getProviderPreset,
  INGRESS_PROVIDERS,
  type IngressProvider,
} from "@/lib/providers";

interface EndpointFormModalProps {
  isOpen: boolean;
  endpoint?: Endpoint | null;
  canManage: boolean;
  onClose: () => void;
  onSaved: (saved: Endpoint) => void;
}

function generateWhsecSecret(): string {
  const bytes = new Uint8Array(24);
  if (typeof window !== "undefined" && window.crypto?.getRandomValues) {
    window.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return `whsec_${btoa(binary)}`;
}

function parseListInput(raw: string): string[] {
  return raw
    .split(/[\n,;]/g)
    .map((item) => item.trim())
    .filter(Boolean);
}

export function EndpointFormModal({
  isOpen,
  endpoint,
  canManage,
  onClose,
  onSaved,
}: EndpointFormModalProps) {
  const isEditing = Boolean(endpoint);

  const [targetUrl, setTargetUrl] = useState("");
  const [fanoutTargetsText, setFanoutTargetsText] = useState("");
  const [provider, setProvider] = useState<IngressProvider>("generic");
  const [hmacSecret, setHmacSecret] = useState("");
  const [signatureHeader, setSignatureHeader] = useState("X-HookGuard-Signature-256");
  const [timestampToleranceText, setTimestampToleranceText] = useState("300");
  const [outboundSigningSecret, setOutboundSigningSecret] = useState("");
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [ipAllowlistText, setIPAllowlistText] = useState("");
  const [contentTypeAllowlistText, setContentTypeAllowlistText] = useState("");
  const [methodAllowlistText, setMethodAllowlistText] = useState("");
  const [maxPayloadBytesText, setMaxPayloadBytesText] = useState("");
  const [rateLimitRPSText, setRateLimitRPSText] = useState("");
  const [cbThresholdText, setCbThresholdText] = useState("");
  const [cbOpenSecondsText, setCbOpenSecondsText] = useState("");
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    if (endpoint) {
      const preset = getProviderPreset(endpoint.ingress_provider);
      setTargetUrl(endpoint.target_url);
      setFanoutTargetsText((endpoint.fanout_target_urls ?? []).join("\n"));
      setProvider(preset.id);
      setHmacSecret("");
      setSignatureHeader(endpoint.ingress_signature_header ?? preset.defaultHeader);
      setTimestampToleranceText(String(endpoint.ingress_timestamp_tolerance_sec ?? 300));
      setOutboundSigningSecret("");
      setIPAllowlistText((endpoint.ingress_ip_allowlist ?? []).join(", "));
      setContentTypeAllowlistText((endpoint.ingress_content_type_allowlist ?? []).join(", "));
      setMethodAllowlistText((endpoint.ingress_method_allowlist ?? []).join(", "));
      setMaxPayloadBytesText(
        endpoint.ingress_max_payload_bytes != null ? String(endpoint.ingress_max_payload_bytes) : "",
      );
      setRateLimitRPSText(
        endpoint.ingress_rate_limit_rps != null ? String(endpoint.ingress_rate_limit_rps) : "",
      );
      setCbThresholdText(
        endpoint.delivery_circuit_breaker_threshold && endpoint.delivery_circuit_breaker_threshold > 0
          ? String(endpoint.delivery_circuit_breaker_threshold)
          : "",
      );
      setCbOpenSecondsText(
        endpoint.delivery_circuit_breaker_threshold && endpoint.delivery_circuit_breaker_threshold > 0
          ? String(endpoint.delivery_circuit_breaker_open_seconds ?? 60)
          : "",
      );
      setShowAdvanced(false);
      setError(null);
    } else {
      setTargetUrl("");
      setFanoutTargetsText("");
      setProvider("generic");
      setHmacSecret("");
      setSignatureHeader("X-HookGuard-Signature-256");
      setTimestampToleranceText("300");
      setOutboundSigningSecret("");
      setIPAllowlistText("");
      setContentTypeAllowlistText("");
      setMethodAllowlistText("");
      setMaxPayloadBytesText("");
      setRateLimitRPSText("");
      setCbThresholdText("");
      setCbOpenSecondsText("");
      setShowAdvanced(false);
      setError(null);
    }
  }, [isOpen, endpoint]);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !isSubmitting) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isOpen, isSubmitting, onClose]);

  if (!isOpen) {
    return null;
  }

  const activePreset = getProviderPreset(provider);

  const handleSelectProvider = (nextProvider: IngressProvider) => {
    setProvider(nextProvider);
    setSignatureHeader(getProviderPreset(nextProvider).defaultHeader);
  };

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!canManage || !targetUrl.trim()) return;
    setIsSubmitting(true);
    setError(null);

    try {
      const payload: Record<string, unknown> = {
        target_url: targetUrl.trim(),
        ingress_provider: provider,
        ingress_ip_allowlist: parseListInput(ipAllowlistText),
        ingress_content_type_allowlist: parseListInput(contentTypeAllowlistText).map((v) =>
          v.toLowerCase(),
        ),
        ingress_method_allowlist: parseListInput(methodAllowlistText).map((v) => v.toUpperCase()),
      };

      const fanoutList = parseListInput(fanoutTargetsText);
      if (isEditing || fanoutList.length > 0) {
        payload.fanout_target_urls = fanoutList;
      }

      if (activePreset.supportsTimestampTolerance && timestampToleranceText.trim()) {
        const tolerance = Number(timestampToleranceText.trim());
        if (!Number.isInteger(tolerance) || tolerance < 5 || tolerance > 86400) {
          setError("Replay tolerance must be an integer between 5 and 86400 seconds.");
          setIsSubmitting(false);
          return;
        }
        payload.ingress_timestamp_tolerance_sec = tolerance;
      }

      const trimmedSecret = hmacSecret.trim();
      if (trimmedSecret) {
        payload.ingress_hmac_secret = trimmedSecret;
        if (signatureHeader.trim()) {
          payload.ingress_signature_header = signatureHeader.trim();
        }
      } else if (isEditing && endpoint?.hmac_enabled && signatureHeader.trim()) {
        payload.ingress_signature_header = signatureHeader.trim();
      }

      const trimmedOutbound = outboundSigningSecret.trim();
      if (trimmedOutbound) {
        payload.outbound_signing_secret = trimmedOutbound;
      }

      if (maxPayloadBytesText.trim()) {
        const maxPayload = Number(maxPayloadBytesText.trim());
        if (!Number.isInteger(maxPayload) || maxPayload < 256 || maxPayload > 10 * 1024 * 1024) {
          setError("Max payload bytes must be between 256 and 10485760.");
          setIsSubmitting(false);
          return;
        }
        payload.ingress_max_payload_bytes = maxPayload;
      } else if (isEditing) {
        payload.ingress_max_payload_bytes = null;
      }

      if (rateLimitRPSText.trim()) {
        const rps = Number(rateLimitRPSText.trim());
        if (!Number.isInteger(rps) || rps < 0 || rps > 100000) {
          setError("Rate limit RPS must be between 0 and 100000.");
          setIsSubmitting(false);
          return;
        }
        payload.ingress_rate_limit_rps = rps;
      } else if (isEditing) {
        payload.ingress_rate_limit_rps = null;
      }

      let parsedCBThreshold: number | undefined;
      if (cbThresholdText.trim()) {
        parsedCBThreshold = Number(cbThresholdText.trim());
        if (!Number.isInteger(parsedCBThreshold) || parsedCBThreshold < 0 || parsedCBThreshold > 10000) {
          setError("Circuit breaker threshold must be between 0 and 10000.");
          setIsSubmitting(false);
          return;
        }
        payload.delivery_circuit_breaker_threshold = parsedCBThreshold;
      } else if (isEditing) {
        payload.delivery_circuit_breaker_threshold = 0;
      }

      if (cbOpenSecondsText.trim()) {
        const openSeconds = Number(cbOpenSecondsText.trim());
        if (!Number.isInteger(openSeconds) || openSeconds < 1 || openSeconds > 86400) {
          setError("Circuit breaker open window must be between 1 and 86400 seconds.");
          setIsSubmitting(false);
          return;
        }
        if (!parsedCBThreshold || parsedCBThreshold <= 0) {
          setError("Set circuit breaker threshold > 0 before configuring open seconds.");
          setIsSubmitting(false);
          return;
        }
        payload.delivery_circuit_breaker_open_seconds = openSeconds;
      }

      const headers: Record<string, string> = { "Content-Type": "application/json" };
      const csrfToken = readBrowserCookie(CSRF_COOKIE_NAME);
      if (csrfToken) {
        headers[CSRF_HEADER_NAME] = csrfToken;
      }

      const response = await fetch(
        isEditing && endpoint ? `/api/endpoints/${encodeURIComponent(endpoint.id)}` : "/api/endpoints",
        {
          method: isEditing ? "PATCH" : "POST",
          headers,
          body: JSON.stringify(payload),
        },
      );
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        setError(typeof data?.error === "string" ? data.error : "Failed to save endpoint");
        return;
      }
      onSaved(data as Endpoint);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Network error while saving endpoint");
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="endpoint-modal-title"
      onClick={() => {
        if (!isSubmitting) onClose();
      }}
    >
      <div
        className="relative max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-2xl border border-white/15 bg-[#0c111d] p-6 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="mb-5 flex items-start justify-between gap-4 border-b border-white/10 pb-4">
          <div>
            <h2 id="endpoint-modal-title" className="text-lg font-semibold text-white">
              {isEditing && endpoint ? `Edit /${endpoint.slug}` : "New Webhook Endpoint"}
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Configure provider edge verification, outbound Standard Webhooks signing, and resilience policies.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={isSubmitting}
            aria-label="Close modal"
            className="rounded-lg p-1.5 text-slate-400 transition-colors hover:bg-white/10 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-5">
          <div>
            <label htmlFor="endpoint-target-url" className="mb-1.5 block text-xs font-medium text-slate-200">
              Primary Target URL
            </label>
            <input
              id="endpoint-target-url"
              type="url"
              required
              autoFocus
              disabled={!canManage || isSubmitting}
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="https://api.yourapp.com/webhooks/payments"
              className="h-10 w-full rounded-lg border border-white/15 bg-[#060911] px-3 font-mono text-sm text-white placeholder:text-slate-500 outline-none focus:border-acid-green/60 focus:ring-2 focus:ring-acid-green/20"
            />
            <p className="mt-1 text-[11px] text-slate-400">
              SSRF-protected outbound destination. Private IPs and loopback addresses are blocked by default.
            </p>
          </div>

          <div className="rounded-xl border border-white/10 bg-[#080d17] p-4">
            <div className="mb-2.5 flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-white">
                <Shield className="h-3.5 w-3.5 text-acid-green" />
                Inbound Provider Signature Verification
              </span>
              <span className="font-mono text-[11px] text-slate-400">{activePreset.defaultHeader}</span>
            </div>

            <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4">
              {INGRESS_PROVIDERS.map((preset) => {
                const selected = preset.id === provider;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => handleSelectProvider(preset.id)}
                    className={`rounded-lg border px-2.5 py-2 text-left text-xs font-medium transition-colors ${
                      selected
                        ? "border-acid-green/60 bg-acid-green/15 text-acid-green"
                        : "border-white/10 bg-white/[0.03] text-slate-300 hover:border-white/20 hover:text-white"
                    }`}
                  >
                    {preset.shortLabel}
                  </button>
                );
              })}
            </div>
            <p className="mt-2 font-mono text-[11px] text-slate-400">{activePreset.signatureSpec}</p>

            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="endpoint-hmac-secret" className="mb-1 block text-xs text-slate-300">
                  {isEditing && endpoint?.hmac_enabled
                    ? "Replace Ingress Signing Secret (leave blank to keep)"
                    : "Ingress Signing Secret (optional)"}
                </label>
                <input
                  id="endpoint-hmac-secret"
                  type="password"
                  value={hmacSecret}
                  onChange={(e) => setHmacSecret(e.target.value)}
                  placeholder={activePreset.secretPlaceholder}
                  disabled={!canManage || isSubmitting}
                  className="h-9 w-full rounded-lg border border-white/15 bg-[#060911] px-3 font-mono text-xs text-white placeholder:text-slate-500 outline-none focus:border-acid-green/60"
                />
              </div>

              <div>
                <label htmlFor="endpoint-sig-header" className="mb-1 block text-xs text-slate-300">
                  Signature Header
                </label>
                <input
                  id="endpoint-sig-header"
                  type="text"
                  value={signatureHeader}
                  onChange={(e) => setSignatureHeader(e.target.value)}
                  disabled={!canManage || isSubmitting}
                  className="h-9 w-full rounded-lg border border-white/15 bg-[#060911] px-3 font-mono text-xs text-white outline-none focus:border-acid-green/60"
                />
              </div>
            </div>

            {activePreset.supportsTimestampTolerance ? (
              <div className="mt-3">
                <label htmlFor="endpoint-ts-tolerance" className="mb-1 block text-xs text-slate-300">
                  Replay-Attack Timestamp Tolerance (seconds)
                </label>
                <input
                  id="endpoint-ts-tolerance"
                  type="number"
                  min={5}
                  max={86400}
                  value={timestampToleranceText}
                  onChange={(e) => setTimestampToleranceText(e.target.value)}
                  disabled={!canManage || isSubmitting}
                  className="h-9 w-40 rounded-lg border border-white/15 bg-[#060911] px-3 font-mono text-xs text-white outline-none focus:border-acid-green/60"
                />
              </div>
            ) : null}
          </div>

          <div className="rounded-xl border border-white/10 bg-[#080d17] p-4">
            <div className="mb-2 flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-white">
                <KeyRound className="h-3.5 w-3.5 text-emerald-300" />
                Outbound Standard Webhooks Signing
              </span>
              <button
                type="button"
                onClick={() => setOutboundSigningSecret(generateWhsecSecret())}
                className="inline-flex items-center gap-1 rounded-md border border-emerald-400/30 bg-emerald-400/10 px-2 py-1 text-[11px] font-medium text-emerald-200 hover:bg-emerald-400/20"
              >
                <Sparkles className="h-3 w-3" />
                Generate whsec_ key
              </button>
            </div>
            <input
              id="endpoint-outbound-secret"
              type="text"
              value={outboundSigningSecret}
              onChange={(e) => setOutboundSigningSecret(e.target.value)}
              placeholder={
                isEditing && endpoint?.outbound_signing_enabled
                  ? "Enabled — enter new whsec_... key to rotate"
                  : "Optional whsec_... key to sign outbound webhook-id / webhook-timestamp / webhook-signature"
              }
              disabled={!canManage || isSubmitting}
              className="h-9 w-full rounded-lg border border-white/15 bg-[#060911] px-3 font-mono text-xs text-white placeholder:text-slate-500 outline-none focus:border-acid-green/60"
            />
            <p className="mt-1.5 text-[11px] text-slate-400">
              Signs every forwarded request with Standard Webhooks v1.0 headers so downstream services verify one format.
            </p>
          </div>

          <div>
            <button
              type="button"
              onClick={() => setShowAdvanced((v) => !v)}
              className="flex w-full items-center justify-between rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-white/[0.06]"
            >
              <span>Fanout Targets, Rate Limits &amp; Circuit Breaker</span>
              <ChevronDown className={`h-4 w-4 transition-transform ${showAdvanced ? "rotate-180" : ""}`} />
            </button>

            {showAdvanced ? (
              <div className="mt-3 space-y-3 rounded-xl border border-white/10 bg-[#080d17] p-4">
                <div>
                  <label htmlFor="endpoint-fanout" className="mb-1 block text-xs text-slate-300">
                    Additional Fanout Target URLs (one per line)
                  </label>
                  <textarea
                    id="endpoint-fanout"
                    rows={2}
                    value={fanoutTargetsText}
                    onChange={(e) => setFanoutTargetsText(e.target.value)}
                    placeholder="https://analytics.yourapp.com/webhooks"
                    className="w-full rounded-lg border border-white/15 bg-[#060911] p-2.5 font-mono text-xs text-white placeholder:text-slate-500 outline-none focus:border-acid-green/60"
                  />
                </div>
                <div className="grid gap-3 sm:grid-cols-2">
                  <div>
                    <label htmlFor="endpoint-ip-allow" className="mb-1 block text-xs text-slate-300">
                      IP / CIDR Allowlist
                    </label>
                    <input
                      id="endpoint-ip-allow"
                      type="text"
                      value={ipAllowlistText}
                      onChange={(e) => setIPAllowlistText(e.target.value)}
                      placeholder="54.187.174.169, 10.0.0.0/8"
                      className="h-9 w-full rounded-lg border border-white/15 bg-[#060911] px-2.5 font-mono text-xs text-white placeholder:text-slate-500 outline-none focus:border-acid-green/60"
                    />
                  </div>
                  <div>
                    <label htmlFor="endpoint-ct-allow" className="mb-1 block text-xs text-slate-300">
                      Content-Type Allowlist
                    </label>
                    <input
                      id="endpoint-ct-allow"
                      type="text"
                      value={contentTypeAllowlistText}
                      onChange={(e) => setContentTypeAllowlistText(e.target.value)}
                      placeholder="application/json"
                      className="h-9 w-full rounded-lg border border-white/15 bg-[#060911] px-2.5 font-mono text-xs text-white placeholder:text-slate-500 outline-none focus:border-acid-green/60"
                    />
                  </div>
                  <div>
                    <label htmlFor="endpoint-methods" className="mb-1 block text-xs text-slate-300">
                      HTTP Method Allowlist
                    </label>
                    <input
                      id="endpoint-methods"
                      type="text"
                      value={methodAllowlistText}
                      onChange={(e) => setMethodAllowlistText(e.target.value)}
                      placeholder="POST, PUT"
                      className="h-9 w-full rounded-lg border border-white/15 bg-[#060911] px-2.5 font-mono text-xs text-white placeholder:text-slate-500 outline-none focus:border-acid-green/60"
                    />
                  </div>
                  <div>
                    <label htmlFor="endpoint-rps" className="mb-1 block text-xs text-slate-300">
                      Ingress Rate Limit (req/s)
                    </label>
                    <input
                      id="endpoint-rps"
                      type="number"
                      min={0}
                      max={100000}
                      value={rateLimitRPSText}
                      onChange={(e) => setRateLimitRPSText(e.target.value)}
                      placeholder="100"
                      className="h-9 w-full rounded-lg border border-white/15 bg-[#060911] px-2.5 font-mono text-xs text-white placeholder:text-slate-500 outline-none focus:border-acid-green/60"
                    />
                  </div>
                  <div>
                    <label htmlFor="endpoint-max-bytes" className="mb-1 block text-xs text-slate-300">
                      Max Payload Bytes
                    </label>
                    <input
                      id="endpoint-max-bytes"
                      type="number"
                      min={256}
                      max={10485760}
                      value={maxPayloadBytesText}
                      onChange={(e) => setMaxPayloadBytesText(e.target.value)}
                      placeholder="2097152"
                      className="h-9 w-full rounded-lg border border-white/15 bg-[#060911] px-2.5 font-mono text-xs text-white placeholder:text-slate-500 outline-none focus:border-acid-green/60"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <div>
                      <label htmlFor="endpoint-cb-thresh" className="mb-1 block text-xs text-slate-300">
                        CB Threshold
                      </label>
                      <input
                        id="endpoint-cb-thresh"
                        type="number"
                        min={0}
                        max={10000}
                        value={cbThresholdText}
                        onChange={(e) => setCbThresholdText(e.target.value)}
                        placeholder="5"
                        className="h-9 w-full rounded-lg border border-white/15 bg-[#060911] px-2.5 font-mono text-xs text-white placeholder:text-slate-500 outline-none focus:border-acid-green/60"
                      />
                    </div>
                    <div>
                      <label htmlFor="endpoint-cb-open" className="mb-1 block text-xs text-slate-300">
                        CB Open (s)
                      </label>
                      <input
                        id="endpoint-cb-open"
                        type="number"
                        min={1}
                        max={86400}
                        value={cbOpenSecondsText}
                        onChange={(e) => setCbOpenSecondsText(e.target.value)}
                        placeholder="60"
                        className="h-9 w-full rounded-lg border border-white/15 bg-[#060911] px-2.5 font-mono text-xs text-white placeholder:text-slate-500 outline-none focus:border-acid-green/60"
                      />
                    </div>
                  </div>
                </div>
              </div>
            ) : null}
          </div>

          {error ? (
            <div className="rounded-lg border border-rose-400/35 bg-rose-500/15 px-3 py-2 text-xs text-rose-200">
              {error}
            </div>
          ) : null}

          <div className="flex items-center justify-end gap-2.5 border-t border-white/10 pt-4">
            <button
              type="button"
              onClick={onClose}
              disabled={isSubmitting}
              className="rounded-lg border border-white/15 bg-white/5 px-4 py-2 text-sm font-medium text-slate-200 hover:bg-white/10"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={!canManage || isSubmitting || !targetUrl.trim()}
              className="inline-flex items-center gap-2 rounded-lg bg-acid-green px-4 py-2 text-sm font-semibold text-[#060911] transition-colors hover:bg-[#d8ff33] disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isSubmitting ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
              {isEditing ? "Save Changes" : "Create Endpoint"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
