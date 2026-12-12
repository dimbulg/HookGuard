"use client";

import { useEffect, useState } from "react";
import { ChevronDown, Filter, KeyRound, Loader2, Plus, Shield, Sparkles, Trash2, X } from "lucide-react";
import type { Endpoint, EndpointFilterCondition } from "@/components/hookguard/types";
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME, readBrowserCookie } from "@/lib/csrf";
import {
  getProviderPreset,
  INGRESS_PROVIDERS,
  type IngressProvider,
} from "@/lib/providers";

const FILTER_OPS: EndpointFilterCondition["op"][] = [
  "eq",
  "neq",
  "exists",
  "not_exists",
  "prefix",
  "contains",
  "in",
  "gt",
  "gte",
  "lt",
  "lte",
];

type ConditionDraft = {
  path: string;
  op: EndpointFilterCondition["op"];
  value: string;
};

function parseConditionValue(op: EndpointFilterCondition["op"], raw: string): unknown {
  const trimmed = raw.trim();
  if (op === "exists" || op === "not_exists") return undefined;
  if (op === "in") {
    return trimmed
      .split(",")
      .map((item) => item.trim())
      .filter(Boolean);
  }
  if (op === "gt" || op === "gte" || op === "lt" || op === "lte") {
    const n = Number(trimmed);
    return Number.isFinite(n) ? n : trimmed;
  }
  if (trimmed === "true") return true;
  if (trimmed === "false") return false;
  if (trimmed !== "" && !Number.isNaN(Number(trimmed)) && /^-?\d+(\.\d+)?$/.test(trimmed)) {
    return Number(trimmed);
  }
  return trimmed;
}

function formatConditionValue(val: unknown): string {
  if (val === undefined || val === null) return "";
  if (Array.isArray(val)) return val.map((v) => String(v)).join(", ");
  return String(val);
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function generateEd25519KeypairHex(): Promise<{ publicHex: string; note: string }> {
  try {
    if (typeof window !== "undefined" && window.crypto?.subtle?.generateKey) {
      const pair = (await window.crypto.subtle.generateKey(
        { name: "Ed25519" } as AlgorithmIdentifier,
        true,
        ["sign", "verify"],
      )) as CryptoKeyPair;
      const rawPub = new Uint8Array(await window.crypto.subtle.exportKey("raw", pair.publicKey));
      return {
        publicHex: bytesToHex(rawPub),
        note: "Generated Ed25519 public key via Web Crypto.",
      };
    }
  } catch {
    // Fallback for browsers without Web Crypto Ed25519
  }
  const bytes = new Uint8Array(32);
  if (typeof window !== "undefined" && window.crypto?.getRandomValues) {
    window.crypto.getRandomValues(bytes);
  }
  return {
    publicHex: bytesToHex(bytes),
    note: "Generated 32-byte hex test key.",
  };
}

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

  const [customSlug, setCustomSlug] = useState("");
  const [targetUrl, setTargetUrl] = useState("");
  const [fanoutTargetsText, setFanoutTargetsText] = useState("");
  const [provider, setProvider] = useState<IngressProvider>("generic");
  const [hmacSecret, setHmacSecret] = useState("");
  const [signatureHeader, setSignatureHeader] = useState("X-HookGuard-Signature-256");
  const [timestampToleranceText, setTimestampToleranceText] = useState("300");
  const [dedupeWindowText, setDedupeWindowText] = useState("0");
  const [outboundSigningSecret, setOutboundSigningSecret] = useState("");
  const [filterEventTypesText, setFilterEventTypesText] = useState("");
  const [filterMatchMode, setFilterMatchMode] = useState<"all" | "any">("all");
  const [filterConditions, setFilterConditions] = useState<ConditionDraft[]>([]);
  const [customHeadersText, setCustomHeadersText] = useState("");
  const [deliveryTimeoutMsText, setDeliveryTimeoutMsText] = useState("");
  const [keyGenHint, setKeyGenHint] = useState<string | null>(null);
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
      setCustomSlug(endpoint.slug);
      setTargetUrl(endpoint.target_url);
      setFanoutTargetsText((endpoint.fanout_target_urls ?? []).join("\n"));
      setProvider(preset.id);
      setHmacSecret("");
      setSignatureHeader(endpoint.ingress_signature_header ?? preset.defaultHeader);
      setTimestampToleranceText(String(endpoint.ingress_timestamp_tolerance_sec ?? 300));
      setDedupeWindowText(String(endpoint.ingress_dedupe_window_sec ?? 0));
      setOutboundSigningSecret("");
      setFilterEventTypesText((endpoint.delivery_filter_rules?.event_types ?? []).join(", "));
      setFilterMatchMode(endpoint.delivery_filter_rules?.match_mode === "any" ? "any" : "all");
      setFilterConditions(
        (endpoint.delivery_filter_rules?.conditions ?? []).map((c) => ({
          path: c.path,
          op: c.op,
          value: formatConditionValue(c.value),
        })),
      );
      setCustomHeadersText("");
      setDeliveryTimeoutMsText(
        endpoint.delivery_timeout_ms != null ? String(endpoint.delivery_timeout_ms) : "",
      );
      setKeyGenHint(null);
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
      setCustomSlug("");
      setTargetUrl("");
      setFanoutTargetsText("");
      setProvider("generic");
      setHmacSecret("");
      setSignatureHeader("X-HookGuard-Signature-256");
      setTimestampToleranceText("300");
      setDedupeWindowText("0");
      setOutboundSigningSecret("");
      setFilterEventTypesText("");
      setFilterMatchMode("all");
      setFilterConditions([]);
      setCustomHeadersText("");
      setDeliveryTimeoutMsText("");
      setKeyGenHint(null);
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

      if (!isEditing && customSlug.trim()) {
        if (!/^[a-zA-Z0-9_-]{3,32}$/.test(customSlug.trim())) {
          setError("Custom slug must be 3-32 characters using letters, numbers, '-' or '_'.");
          setIsSubmitting(false);
          return;
        }
        payload.slug = customSlug.trim();
      }

      const dedupeSec = Number(dedupeWindowText.trim() || "0");
      if (!Number.isInteger(dedupeSec) || dedupeSec < 0 || dedupeSec > 86400) {
        setError("Deduplication window must be an integer between 0 and 86400 seconds.");
        setIsSubmitting(false);
        return;
      }
      payload.ingress_dedupe_window_sec = dedupeSec;

      const parsedEventTypes = parseListInput(filterEventTypesText);
      const parsedConditions: EndpointFilterCondition[] = [];
      for (const cond of filterConditions) {
        const path = cond.path.trim();
        if (!path) continue;
        const entry: EndpointFilterCondition = { path, op: cond.op };
        if (cond.op !== "exists" && cond.op !== "not_exists") {
          entry.value = parseConditionValue(cond.op, cond.value);
        }
        parsedConditions.push(entry);
      }
      if (parsedEventTypes.length > 0 || parsedConditions.length > 0) {
        payload.delivery_filter_rules = {
          match_mode: filterMatchMode,
          ...(parsedEventTypes.length > 0 ? { event_types: parsedEventTypes } : {}),
          ...(parsedConditions.length > 0 ? { conditions: parsedConditions } : {}),
        };
      } else if (isEditing) {
        payload.delivery_filter_rules = null;
      }

      if (deliveryTimeoutMsText.trim()) {
        const timeoutMs = Number(deliveryTimeoutMsText.trim());
        if (!Number.isInteger(timeoutMs) || timeoutMs < 500 || timeoutMs > 30000) {
          setError("Delivery timeout must be between 500 and 30000 ms.");
          setIsSubmitting(false);
          return;
        }
        payload.delivery_timeout_ms = timeoutMs;
      } else if (isEditing) {
        payload.delivery_timeout_ms = null;
      }

      if (customHeadersText.trim()) {
        const headerMap: Record<string, string> = {};
        for (const rawLine of customHeadersText.split("\n")) {
          const line = rawLine.trim();
          if (!line) continue;
          const colonIdx = line.indexOf(":");
          if (colonIdx <= 0) {
            setError(`Invalid custom header line "${line}". Use "Header-Name: value".`);
            setIsSubmitting(false);
            return;
          }
          const hName = line.slice(0, colonIdx).trim();
          const hVal = line.slice(colonIdx + 1).trim();
          if (!hName || !hVal) {
            setError(`Custom header "${line}" requires both name and value.`);
            setIsSubmitting(false);
            return;
          }
          headerMap[hName] = hVal;
        }
        payload.outbound_custom_headers = headerMap;
      }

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
          <div className="grid gap-3 sm:grid-cols-[1fr_200px]">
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
            </div>
            <div>
              <label htmlFor="endpoint-slug" className="mb-1.5 block text-xs font-medium text-slate-200">
                Custom Slug (optional)
              </label>
              <input
                id="endpoint-slug"
                type="text"
                disabled={isEditing || !canManage || isSubmitting}
                value={customSlug}
                onChange={(e) => setCustomSlug(e.target.value)}
                placeholder="stripe-billing"
                className="h-10 w-full rounded-lg border border-white/15 bg-[#060911] px-3 font-mono text-sm text-white placeholder:text-slate-500 outline-none focus:border-acid-green/60 disabled:opacity-60"
              />
            </div>
          </div>
          <p className="-mt-3 text-[11px] text-slate-400">
            SSRF-protected outbound destination. Leave slug blank to auto-generate a random route under <code className="font-mono text-slate-300">/i/{"{slug}"}</code>.
          </p>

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
                <div className="mb-1 flex items-center justify-between gap-2">
                  <label htmlFor="endpoint-hmac-secret" className="block text-xs text-slate-300">
                    {provider === "discord"
                      ? isEditing && endpoint?.hmac_enabled
                        ? "Replace Ed25519 Public Key (hex)"
                        : "Ed25519 Public Key (64-char hex)"
                      : isEditing && endpoint?.hmac_enabled
                        ? "Replace Ingress Signing Secret (leave blank to keep)"
                        : "Ingress Signing Secret (optional)"}
                  </label>
                  {provider === "discord" ? (
                    <button
                      type="button"
                      onClick={async () => {
                        const generated = await generateEd25519KeypairHex();
                        setHmacSecret(generated.publicHex);
                        setKeyGenHint(generated.note);
                      }}
                      className="inline-flex items-center gap-1 rounded border border-indigo-400/35 bg-indigo-500/15 px-1.5 py-0.5 text-[10px] font-medium text-indigo-200 hover:bg-indigo-500/25"
                    >
                      <Sparkles className="h-2.5 w-2.5" />
                      Gen Ed25519
                    </button>
                  ) : null}
                </div>
                <input
                  id="endpoint-hmac-secret"
                  type={provider === "discord" ? "text" : "password"}
                  value={hmacSecret}
                  onChange={(e) => setHmacSecret(e.target.value)}
                  placeholder={activePreset.secretPlaceholder}
                  disabled={!canManage || isSubmitting}
                  className="h-9 w-full rounded-lg border border-white/15 bg-[#060911] px-3 font-mono text-xs text-white placeholder:text-slate-500 outline-none focus:border-acid-green/60"
                />
                {keyGenHint ? <p className="mt-1 text-[10px] text-indigo-200">{keyGenHint}</p> : null}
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

          <div className="rounded-xl border border-white/10 bg-[#080d17] p-4">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-white">
                <Filter className="h-3.5 w-3.5 text-cyan-300" />
                Edge Deduplication &amp; Event Filtering
              </span>
              <div className="flex items-center gap-1">
                {[
                  { label: "Off", sec: "0" },
                  { label: "5m", sec: "300" },
                  { label: "1h", sec: "3600" },
                  { label: "24h", sec: "86400" },
                ].map((preset) => (
                  <button
                    key={preset.sec}
                    type="button"
                    onClick={() => setDedupeWindowText(preset.sec)}
                    className={`rounded border px-2 py-0.5 text-[11px] font-medium transition-colors ${
                      dedupeWindowText === preset.sec
                        ? "border-cyan-400/50 bg-cyan-400/15 text-cyan-200"
                        : "border-white/10 bg-white/[0.03] text-slate-400 hover:text-white"
                    }`}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="endpoint-dedupe-sec" className="mb-1 block text-xs text-slate-300">
                  Idempotency Dedupe Window (seconds)
                </label>
                <input
                  id="endpoint-dedupe-sec"
                  type="number"
                  min={0}
                  max={86400}
                  value={dedupeWindowText}
                  onChange={(e) => setDedupeWindowText(e.target.value)}
                  disabled={!canManage || isSubmitting}
                  className="h-9 w-full rounded-lg border border-white/15 bg-[#060911] px-2.5 font-mono text-xs text-white outline-none focus:border-acid-green/60"
                />
              </div>
              <div>
                <label htmlFor="endpoint-filter-events" className="mb-1 block text-xs text-slate-300">
                  Allowed Event Types (glob patterns)
                </label>
                <input
                  id="endpoint-filter-events"
                  type="text"
                  value={filterEventTypesText}
                  onChange={(e) => setFilterEventTypesText(e.target.value)}
                  placeholder="payment_intent.*, invoice.paid"
                  disabled={!canManage || isSubmitting}
                  className="h-9 w-full rounded-lg border border-white/15 bg-[#060911] px-2.5 font-mono text-xs text-white placeholder:text-slate-500 outline-none focus:border-acid-green/60"
                />
              </div>
            </div>

            <div className="mt-3">
              <div className="mb-1.5 flex items-center justify-between">
                <span className="text-xs text-slate-300">JSON Payload Filter Conditions</span>
                <div className="flex items-center gap-2">
                  <select
                    aria-label="Filter match mode"
                    value={filterMatchMode}
                    onChange={(e) => setFilterMatchMode(e.target.value as "all" | "any")}
                    className="h-6 rounded border border-white/15 bg-[#060911] px-1.5 text-[11px] text-slate-200"
                  >
                    <option value="all">Match ALL</option>
                    <option value="any">Match ANY</option>
                  </select>
                  <button
                    type="button"
                    onClick={() =>
                      setFilterConditions((cur) => [...cur, { path: "", op: "eq", value: "" }])
                    }
                    className="inline-flex items-center gap-1 rounded border border-white/15 bg-white/5 px-2 py-0.5 text-[11px] text-slate-200 hover:bg-white/10"
                  >
                    <Plus className="h-3 w-3" />
                    Add rule
                  </button>
                </div>
              </div>
              {filterConditions.length > 0 ? (
                <div className="space-y-1.5">
                  {filterConditions.map((cond, idx) => (
                    <div key={idx} className="grid grid-cols-[1fr_105px_1fr_auto] gap-1.5">
                      <input
                        type="text"
                        value={cond.path}
                        onChange={(e) =>
                          setFilterConditions((cur) =>
                            cur.map((c, i) => (i === idx ? { ...c, path: e.target.value } : c)),
                          )
                        }
                        placeholder="data.object.currency"
                        className="h-8 rounded border border-white/15 bg-[#060911] px-2 font-mono text-[11px] text-white"
                      />
                      <select
                        aria-label={`Condition ${idx + 1} operator`}
                        value={cond.op}
                        onChange={(e) =>
                          setFilterConditions((cur) =>
                            cur.map((c, i) =>
                              i === idx
                                ? { ...c, op: e.target.value as EndpointFilterCondition["op"] }
                                : c,
                            ),
                          )
                        }
                        className="h-8 rounded border border-white/15 bg-[#060911] px-1.5 font-mono text-[11px] text-slate-200"
                      >
                        {FILTER_OPS.map((op) => (
                          <option key={op} value={op}>
                            {op}
                          </option>
                        ))}
                      </select>
                      <input
                        type="text"
                        disabled={cond.op === "exists" || cond.op === "not_exists"}
                        value={cond.value}
                        onChange={(e) =>
                          setFilterConditions((cur) =>
                            cur.map((c, i) => (i === idx ? { ...c, value: e.target.value } : c)),
                          )
                        }
                        placeholder={cond.op === "in" ? "usd, eur" : "usd"}
                        className="h-8 rounded border border-white/15 bg-[#060911] px-2 font-mono text-[11px] text-white disabled:opacity-40"
                      />
                      <button
                        type="button"
                        aria-label={`Remove condition ${idx + 1}`}
                        onClick={() => setFilterConditions((cur) => cur.filter((_, i) => i !== idx))}
                        className="rounded border border-white/10 p-1.5 text-slate-400 hover:text-rose-300"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-[11px] text-slate-500">
                  Non-matching webhooks are stored in PostgreSQL and marked FILTERED without retries or DLQ noise.
                </p>
              )}
            </div>
          </div>

          <div>
            <button
              type="button"
              onClick={() => setShowAdvanced((v) => !v)}
              className="flex w-full items-center justify-between rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-white/[0.06]"
            >
              <span>Fanout Targets, Custom Headers, Timeout, Rate Limits &amp; Circuit Breaker</span>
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
                <div className="grid gap-3 sm:grid-cols-[1fr_160px]">
                  <div>
                    <label htmlFor="endpoint-custom-headers" className="mb-1 block text-xs text-slate-300">
                      Encrypted Outbound Custom Headers (Header-Name: value per line)
                    </label>
                    <textarea
                      id="endpoint-custom-headers"
                      rows={2}
                      value={customHeadersText}
                      onChange={(e) => setCustomHeadersText(e.target.value)}
                      placeholder={
                        endpoint?.outbound_custom_header_keys?.length
                          ? `Configured keys: ${endpoint.outbound_custom_header_keys.join(", ")} (enter lines to replace)`
                          : "X-Internal-Source: hookguard-edge"
                      }
                      className="w-full rounded-lg border border-white/15 bg-[#060911] p-2 font-mono text-xs text-white placeholder:text-slate-500 outline-none focus:border-acid-green/60"
                    />
                  </div>
                  <div>
                    <label htmlFor="endpoint-timeout-ms" className="mb-1 block text-xs text-slate-300">
                      Delivery Timeout (ms)
                    </label>
                    <input
                      id="endpoint-timeout-ms"
                      type="number"
                      min={500}
                      max={30000}
                      value={deliveryTimeoutMsText}
                      onChange={(e) => setDeliveryTimeoutMsText(e.target.value)}
                      placeholder="10000"
                      className="h-9 w-full rounded-lg border border-white/15 bg-[#060911] px-2.5 font-mono text-xs text-white placeholder:text-slate-500 outline-none focus:border-acid-green/60"
                    />
                  </div>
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
