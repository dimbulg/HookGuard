"use client";

import { useState } from "react";
import { motion, AnimatePresence } from "motion/react";
import { X, Globe, Loader2, Shield, ChevronDown } from "lucide-react";
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME, readBrowserCookie } from "@/lib/csrf";

interface NewEndpointModalProps {
  isOpen: boolean;
  canManage: boolean;
  disabledReason?: string;
  onClose: () => void;
  onSuccess: () => void;
}

export function NewEndpointModal({
  isOpen,
  canManage,
  disabledReason,
  onClose,
  onSuccess,
}: NewEndpointModalProps) {
  const [targetUrl, setTargetUrl] = useState("");
  const [fanoutTargetsText, setFanoutTargetsText] = useState("");
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [hmacSecret, setHmacSecret] = useState("");
  const [signatureHeader, setSignatureHeader] = useState("X-HookGuard-Signature-256");
  const [ipAllowlistText, setIPAllowlistText] = useState("");
  const [contentTypeAllowlistText, setContentTypeAllowlistText] = useState("");
  const [methodAllowlistText, setMethodAllowlistText] = useState("");
  const [maxPayloadBytesText, setMaxPayloadBytesText] = useState("");
  const [rateLimitRPSText, setRateLimitRPSText] = useState("");
  const [deliveryCircuitBreakerThresholdText, setDeliveryCircuitBreakerThresholdText] = useState("");
  const [deliveryCircuitBreakerOpenSecondsText, setDeliveryCircuitBreakerOpenSecondsText] = useState("");
  const [isCreating, setIsCreating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const parseListInput = (raw: string): string[] =>
    raw
      .split(/[\n,;]/g)
      .map((item) => item.trim())
      .filter(Boolean);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canManage) return;
    if (!targetUrl.trim()) return;
    setIsCreating(true);
    setError(null);
    try {
      const trimmedSecret = hmacSecret.trim();
      const payload: {
        target_url: string;
        fanout_target_urls?: string[];
        ingress_hmac_secret?: string;
        ingress_signature_header?: string;
        ingress_ip_allowlist: string[];
        ingress_content_type_allowlist: string[];
        ingress_method_allowlist: string[];
        ingress_max_payload_bytes?: number;
        ingress_rate_limit_rps?: number;
        delivery_circuit_breaker_threshold?: number;
        delivery_circuit_breaker_open_seconds?: number;
      } = {
        target_url: targetUrl,
        ingress_ip_allowlist: parseListInput(ipAllowlistText),
        ingress_content_type_allowlist: parseListInput(contentTypeAllowlistText).map((value) =>
          value.toLowerCase(),
        ),
        ingress_method_allowlist: parseListInput(methodAllowlistText).map((value) =>
          value.toUpperCase(),
        ),
      };
      const parsedFanoutTargets = parseListInput(fanoutTargetsText);
      if (parsedFanoutTargets.length > 0) {
        payload.fanout_target_urls = parsedFanoutTargets;
      }

      if (maxPayloadBytesText.trim()) {
        const parsedMaxPayload = Number(maxPayloadBytesText.trim());
        if (!Number.isInteger(parsedMaxPayload) || parsedMaxPayload < 256 || parsedMaxPayload > 10 * 1024 * 1024) {
          setError("Max payload bytes must be an integer between 256 and 10485760.");
          setIsCreating(false);
          return;
        }
        payload.ingress_max_payload_bytes = parsedMaxPayload;
      }

      if (rateLimitRPSText.trim()) {
        const parsedRPS = Number(rateLimitRPSText.trim());
        if (!Number.isInteger(parsedRPS) || parsedRPS < 0 || parsedRPS > 100000) {
          setError("Rate limit RPS must be an integer between 0 and 100000.");
          setIsCreating(false);
          return;
        }
        payload.ingress_rate_limit_rps = parsedRPS;
      }

      let parsedCircuitBreakerThreshold: number | undefined;
      if (deliveryCircuitBreakerThresholdText.trim()) {
        parsedCircuitBreakerThreshold = Number(deliveryCircuitBreakerThresholdText.trim());
        if (!Number.isInteger(parsedCircuitBreakerThreshold) || parsedCircuitBreakerThreshold < 0 || parsedCircuitBreakerThreshold > 10000) {
          setError("Circuit breaker threshold must be an integer between 0 and 10000.");
          setIsCreating(false);
          return;
        }
        payload.delivery_circuit_breaker_threshold = parsedCircuitBreakerThreshold;
      }

      if (deliveryCircuitBreakerOpenSecondsText.trim()) {
        const parsedOpenSeconds = Number(deliveryCircuitBreakerOpenSecondsText.trim());
        if (!Number.isInteger(parsedOpenSeconds) || parsedOpenSeconds < 1 || parsedOpenSeconds > 86400) {
          setError("Circuit breaker open seconds must be an integer between 1 and 86400.");
          setIsCreating(false);
          return;
        }
        if (!parsedCircuitBreakerThreshold || parsedCircuitBreakerThreshold <= 0) {
          setError("Set circuit breaker threshold > 0 before configuring open seconds.");
          setIsCreating(false);
          return;
        }
        payload.delivery_circuit_breaker_open_seconds = parsedOpenSeconds;
      }

      if (trimmedSecret) {
        payload.ingress_hmac_secret = trimmedSecret;
        const trimmedHeader = signatureHeader.trim();
        if (trimmedHeader) {
          payload.ingress_signature_header = trimmedHeader;
        }
      }

      const csrfToken = readBrowserCookie(CSRF_COOKIE_NAME);
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (csrfToken) {
        headers[CSRF_HEADER_NAME] = csrfToken;
      }
      const res = await fetch("/api/endpoints", {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        setError(data?.error ?? "Failed to create endpoint");
        return;
      }
      onSuccess();
      setTargetUrl("");
      setFanoutTargetsText("");
      setHmacSecret("");
      setSignatureHeader("X-HookGuard-Signature-256");
      setIPAllowlistText("");
      setContentTypeAllowlistText("");
      setMethodAllowlistText("");
      setMaxPayloadBytesText("");
      setRateLimitRPSText("");
      setDeliveryCircuitBreakerThresholdText("");
      setDeliveryCircuitBreakerOpenSecondsText("");
      setShowAdvanced(false);
    } finally {
      setIsCreating(false);
    }
  };

  const handleClose = () => {
    if (!isCreating) {
      setTargetUrl("");
      setFanoutTargetsText("");
      setHmacSecret("");
      setSignatureHeader("X-HookGuard-Signature-256");
      setIPAllowlistText("");
      setContentTypeAllowlistText("");
      setMethodAllowlistText("");
      setMaxPayloadBytesText("");
      setRateLimitRPSText("");
      setDeliveryCircuitBreakerThresholdText("");
      setDeliveryCircuitBreakerOpenSecondsText("");
      setShowAdvanced(false);
      setError(null);
      onClose();
    }
  };

  return (
    <AnimatePresence>
      {isOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          {/* Backdrop */}
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.2 }}
            className="absolute inset-0 bg-slate-900/20 backdrop-blur-md"
            onClick={handleClose}
          />

          {/* Modal */}
          <motion.div
            initial={{ opacity: 0, scale: 0.95, y: 10 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.95, y: 10 }}
            transition={{ duration: 0.25, ease: [0.16, 1, 0.3, 1] }}
            className="relative w-full max-w-md rounded-2xl border border-slate-200 bg-white p-6 shadow-[0_20px_60px_-15px_rgba(0,0,0,0.1)]"
          >
            {/* Glass accent */}
            <div className="absolute inset-x-0 -top-px h-px bg-gradient-to-r from-transparent via-acid-green to-transparent" />

            {/* Close button */}
            <button
              onClick={handleClose}
              className="absolute top-4 right-4 p-1.5 rounded-lg hover:bg-slate-100 transition-colors"
            >
              <X className="w-4 h-4 text-slate-400" />
            </button>

            {/* Header */}
            <div className="flex items-center gap-3 mb-6">
              <div className="flex items-center justify-center w-10 h-10 rounded-xl bg-acid-green/20 border border-acid-green/40 shadow-[0_0_10px_rgba(204,255,0,0.3)]">
                <Globe className="w-5 h-5 text-slate-900" />
              </div>
              <div>
                <h3 className="text-slate-900 font-bold">New Endpoint</h3>
                <p className="text-sm text-slate-500">
                  Where should we forward incoming webhooks?
                </p>
              </div>
            </div>

            {/* Form */}
            <form onSubmit={handleSubmit}>
              <div className="mb-6">
                <label className="block text-sm font-semibold text-slate-700 mb-2">
                  Target URL
                </label>
                <div className="relative">
                  <input
                    type="url"
                    value={targetUrl}
                    onChange={(e) => setTargetUrl(e.target.value)}
                    placeholder="https://api.yourapp.com/webhooks"
                    className="w-full h-11 px-4 rounded-xl bg-slate-50 border border-slate-200 text-slate-900 placeholder:text-slate-400 outline-none transition-all duration-200 focus:border-acid-green focus:ring-2 focus:ring-acid-green/30 font-mono text-sm shadow-sm"
                    required
                    autoFocus
                    disabled={!canManage}
                  />
                </div>
                <p className="text-xs text-slate-500 mt-2">
                  HookGuard will forward all incoming webhooks to this URL.
                </p>
                <div className="mt-3">
                  <label className="block text-sm font-semibold text-slate-700 mb-2">
                    Additional Fanout Targets (Optional)
                  </label>
                  <textarea
                    value={fanoutTargetsText}
                    onChange={(e) => setFanoutTargetsText(e.target.value)}
                    placeholder={"https://api.service-a.com/webhooks\nhttps://api.service-b.com/webhooks"}
                    rows={3}
                    className="w-full px-3 py-2 rounded-lg border border-slate-200 bg-white text-sm text-slate-900 outline-none focus:border-acid-green focus:ring-2 focus:ring-acid-green/20 font-mono disabled:opacity-60"
                    disabled={!canManage}
                  />
                  <p className="text-[11px] text-slate-500 mt-1">
                    One URL per line (or comma-separated). Each target gets its own delivery status.
                  </p>
                </div>
              </div>

              <div className="mb-6 rounded-xl border border-slate-200 bg-slate-50/80">
                <button
                  type="button"
                  onClick={() => setShowAdvanced((prev) => !prev)}
                  className="w-full px-4 py-3 flex items-center justify-between text-left"
                >
                  <span className="inline-flex items-center gap-2 text-sm font-semibold text-slate-700">
                    <Shield className="w-4 h-4 text-acid-pink" />
                    Endpoint Policies (Optional)
                  </span>
                  <ChevronDown
                    className={`w-4 h-4 text-slate-500 transition-transform ${showAdvanced ? "rotate-180" : ""}`}
                  />
                </button>
                <AnimatePresence initial={false}>
                  {showAdvanced && (
                    <motion.div
                      initial={{ height: 0, opacity: 0 }}
                      animate={{ height: "auto", opacity: 1 }}
                      exit={{ height: 0, opacity: 0 }}
                      transition={{ duration: 0.2 }}
                      className="px-4 pb-4 overflow-hidden"
                    >
                      <div className="space-y-3">
                        <div>
                          <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                            HMAC Secret
                          </label>
                          <input
                            type="password"
                            value={hmacSecret}
                            onChange={(e) => setHmacSecret(e.target.value)}
                            placeholder="shared secret for signature verification"
                            className="w-full h-10 px-3 rounded-lg border border-slate-200 bg-white text-sm text-slate-900 outline-none focus:border-acid-green focus:ring-2 focus:ring-acid-green/20 disabled:opacity-60"
                            disabled={!canManage}
                          />
                        </div>

                        <div>
                          <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                            Signature Header
                          </label>
                          <input
                            type="text"
                            value={signatureHeader}
                            onChange={(e) => setSignatureHeader(e.target.value)}
                            placeholder="X-HookGuard-Signature-256"
                            className="w-full h-10 px-3 rounded-lg border border-slate-200 bg-white text-sm text-slate-900 outline-none focus:border-acid-green focus:ring-2 focus:ring-acid-green/20 disabled:opacity-60"
                            disabled={!canManage}
                          />
                          <p className="text-[11px] text-slate-500 mt-1">
                            Used only when HMAC secret is set. Supported value format: <code>sha256=&lt;hex&gt;</code> or plain hex.
                          </p>
                        </div>

                        <div>
                          <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                            Source IP Allowlist
                          </label>
                          <textarea
                            value={ipAllowlistText}
                            onChange={(e) => setIPAllowlistText(e.target.value)}
                            placeholder={"203.0.113.10\n203.0.113.0/24\n2001:db8::/48"}
                            rows={3}
                            className="w-full px-3 py-2 rounded-lg border border-slate-200 bg-white text-sm text-slate-900 outline-none focus:border-acid-green focus:ring-2 focus:ring-acid-green/20 font-mono disabled:opacity-60"
                            disabled={!canManage}
                          />
                          <p className="text-[11px] text-slate-500 mt-1">Comma or newline separated. Leave empty to allow all IPs.</p>
                        </div>

                        <div>
                          <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                            Content-Type Allowlist
                          </label>
                          <input
                            type="text"
                            value={contentTypeAllowlistText}
                            onChange={(e) => setContentTypeAllowlistText(e.target.value)}
                            placeholder="application/json, application/*"
                            className="w-full h-10 px-3 rounded-lg border border-slate-200 bg-white text-sm text-slate-900 outline-none focus:border-acid-green focus:ring-2 focus:ring-acid-green/20 disabled:opacity-60"
                            disabled={!canManage}
                          />
                          <p className="text-[11px] text-slate-500 mt-1">Supports exact MIME type and wildcard subtype (<code>application/*</code>).</p>
                        </div>

                        <div>
                          <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                            Method Allowlist
                          </label>
                          <input
                            type="text"
                            value={methodAllowlistText}
                            onChange={(e) => setMethodAllowlistText(e.target.value)}
                            placeholder="POST, PUT, PATCH"
                            className="w-full h-10 px-3 rounded-lg border border-slate-200 bg-white text-sm text-slate-900 outline-none focus:border-acid-green focus:ring-2 focus:ring-acid-green/20 disabled:opacity-60"
                            disabled={!canManage}
                          />
                          <p className="text-[11px] text-slate-500 mt-1">Comma or newline separated HTTP methods. Leave empty to allow all methods.</p>
                        </div>

                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                          <div>
                            <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                              Max Payload Bytes
                            </label>
                            <input
                              type="number"
                              min={256}
                              max={10485760}
                              value={maxPayloadBytesText}
                              onChange={(e) => setMaxPayloadBytesText(e.target.value)}
                              placeholder="65536"
                              className="w-full h-10 px-3 rounded-lg border border-slate-200 bg-white text-sm text-slate-900 outline-none focus:border-acid-green focus:ring-2 focus:ring-acid-green/20 disabled:opacity-60"
                              disabled={!canManage}
                            />
                            <p className="text-[11px] text-slate-500 mt-1">Optional endpoint-specific body limit (256..10485760).</p>
                          </div>
                          <div>
                            <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                              Rate Limit (RPS)
                            </label>
                            <input
                              type="number"
                              min={0}
                              max={100000}
                              value={rateLimitRPSText}
                              onChange={(e) => setRateLimitRPSText(e.target.value)}
                              placeholder="0"
                              className="w-full h-10 px-3 rounded-lg border border-slate-200 bg-white text-sm text-slate-900 outline-none focus:border-acid-green focus:ring-2 focus:ring-acid-green/20 disabled:opacity-60"
                              disabled={!canManage}
                            />
                            <p className="text-[11px] text-slate-500 mt-1">Optional local ingress limiter for this endpoint. Set 0 to disable.</p>
                          </div>
                        </div>

                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                          <div>
                            <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                              Circuit Breaker Threshold
                            </label>
                            <input
                              type="number"
                              min={0}
                              max={10000}
                              value={deliveryCircuitBreakerThresholdText}
                              onChange={(e) => setDeliveryCircuitBreakerThresholdText(e.target.value)}
                              placeholder="0"
                              className="w-full h-10 px-3 rounded-lg border border-slate-200 bg-white text-sm text-slate-900 outline-none focus:border-acid-green focus:ring-2 focus:ring-acid-green/20 disabled:opacity-60"
                              disabled={!canManage}
                            />
                            <p className="text-[11px] text-slate-500 mt-1">
                              Consecutive downstream failures before opening breaker. Set 0 to disable.
                            </p>
                          </div>
                          <div>
                            <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                              Circuit Breaker Open Seconds
                            </label>
                            <input
                              type="number"
                              min={1}
                              max={86400}
                              value={deliveryCircuitBreakerOpenSecondsText}
                              onChange={(e) => setDeliveryCircuitBreakerOpenSecondsText(e.target.value)}
                              placeholder="60"
                              className="w-full h-10 px-3 rounded-lg border border-slate-200 bg-white text-sm text-slate-900 outline-none focus:border-acid-green focus:ring-2 focus:ring-acid-green/20 disabled:opacity-60"
                              disabled={!canManage}
                            />
                            <p className="text-[11px] text-slate-500 mt-1">
                              How long delivery attempts are short-circuited while breaker is open.
                            </p>
                          </div>
                        </div>
                      </div>
                    </motion.div>
                  )}
                </AnimatePresence>
              </div>

              {/* Error message */}
              {error && (
                <p className="text-sm text-red-600 mb-4">{error}</p>
              )}
              {!canManage && (
                <p className="text-sm text-amber-700 mb-4">
                  {disabledReason ?? "Missing permission endpoints:write. Sign in with a key that can create endpoints."}
                </p>
              )}

              {/* Actions */}
              <div className="flex items-center justify-end gap-3">
                <button
                  type="button"
                  onClick={handleClose}
                  disabled={isCreating}
                  className="px-4 py-2.5 rounded-xl text-sm font-semibold text-slate-500 hover:text-slate-900 hover:bg-slate-100 transition-all duration-200 disabled:opacity-50"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={!canManage || !targetUrl.trim() || isCreating}
                  className="relative px-5 py-2.5 rounded-xl text-sm font-bold text-slate-900 bg-acid-green transition-all duration-300 hover:bg-[#bbf000] hover:shadow-[0_4px_20px_rgba(204,255,0,0.5)] disabled:opacity-50 disabled:hover:shadow-none hover:-translate-y-0.5 active:translate-y-0"
                >
                  {isCreating ? (
                    <span className="flex items-center gap-2">
                      <Loader2 className="w-4 h-4 animate-spin" />
                      Creating...
                    </span>
                  ) : (
                    "Create Endpoint"
                  )}
                </button>
              </div>
            </form>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
