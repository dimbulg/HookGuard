"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import {
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Filter,
  Loader2,
  Play,
  Shield,
  Terminal,
} from "lucide-react";
import { ConsoleShell } from "@/components/console/ConsoleShell";
import { useAuthContext } from "@/components/console/useAuthContext";
import type { Endpoint } from "@/components/hookguard/types";
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME, readBrowserCookie } from "@/lib/csrf";
import {
  getProviderPreset,
  INGRESS_PROVIDERS,
  type IngressProvider,
} from "@/lib/providers";

const INGRESS_BASE_URL = (process.env.NEXT_PUBLIC_INGRESS_URL || "http://localhost:8080").replace(/\/+$/, "");

type QueuedTestResult = {
  delivery_id: string;
  event_id: string;
  status: string;
};

type SimulationResult = {
  provider: string;
  event_type: string | null;
  idempotency_key: string;
  dedupe_enabled: boolean;
  filter_matched: boolean;
  filter_reason: string | null;
  delivery_outcome: "DELIVER" | "FILTERED";
};

export function PlaygroundPage() {
  const auth = useAuthContext();
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedEndpointId, setSelectedEndpointId] = useState<string>("");
  const [provider, setProvider] = useState<IngressProvider>("stripe");
  const [httpMethod, setHttpMethod] = useState<"POST" | "PUT" | "PATCH">("POST");
  const [payloadText, setPayloadText] = useState(() =>
    JSON.stringify(getProviderPreset("stripe").samplePayload, null, 2),
  );
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<QueuedTestResult | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [simEventTypes, setSimEventTypes] = useState("payment_intent.*, invoice.paid");
  const [simCondPath, setSimCondPath] = useState("data.object.currency");
  const [simCondOp, setSimCondOp] = useState("eq");
  const [simCondVal, setSimCondVal] = useState("usd");
  const [simulating, setSimulating] = useState(false);
  const [simResult, setSimResult] = useState<SimulationResult | null>(null);
  const [simError, setSimError] = useState<string | null>(null);

  const canSendTest = auth.permissions.includes("endpoints:write");

  useEffect(() => {
    if (auth.loading) return;
    let active = true;
    fetch("/api/endpoints", { cache: "no-store" })
      .then((res) => (res.ok ? res.json() : []))
      .then((list) => {
        if (!active) return;
        const rows = Array.isArray(list) ? (list as Endpoint[]) : [];
        setEndpoints(rows);
        if (rows.length > 0) {
          setSelectedEndpointId(rows[0].id);
          const preset = getProviderPreset(rows[0].ingress_provider);
          setProvider(preset.id);
          setPayloadText(JSON.stringify(preset.samplePayload, null, 2));
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [auth.loading]);

  const selectedEndpoint = useMemo(
    () => endpoints.find((ep) => ep.id === selectedEndpointId) ?? null,
    [endpoints, selectedEndpointId],
  );

  const activePreset = getProviderPreset(provider);

  const handleSelectProvider = (next: IngressProvider) => {
    setProvider(next);
    setPayloadText(JSON.stringify(getProviderPreset(next).samplePayload, null, 2));
    setError(null);
  };

  const handleEndpointChange = (nextId: string) => {
    setSelectedEndpointId(nextId);
    setResult(null);
    const match = endpoints.find((ep) => ep.id === nextId);
    if (match?.ingress_provider) {
      const preset = getProviderPreset(match.ingress_provider);
      setProvider(preset.id);
      setPayloadText(JSON.stringify(preset.samplePayload, null, 2));
    }
  };

  const handleSendTest = async () => {
    if (!selectedEndpoint || !canSendTest || sending) return;
    setError(null);
    setResult(null);

    let parsedPayload: unknown;
    try {
      parsedPayload = JSON.parse(payloadText);
    } catch {
      setError("Payload must be valid JSON before queueing a synthetic test delivery.");
      return;
    }

    setSending(true);
    try {
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      const csrfToken = readBrowserCookie(CSRF_COOKIE_NAME);
      if (csrfToken) headers[CSRF_HEADER_NAME] = csrfToken;

      const response = await fetch(
        `/api/endpoints/${encodeURIComponent(selectedEndpoint.id)}/test-delivery`,
        {
          method: "POST",
          headers,
          body: JSON.stringify({
            http_method: httpMethod,
            payload: parsedPayload,
          }),
        },
      );
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        setError(typeof data?.error === "string" ? data.error : `Test delivery failed (${response.status})`);
        return;
      }
      setResult(data as QueuedTestResult);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to queue test delivery");
    } finally {
      setSending(false);
    }
  };

  const cliTriggerSnippet = useMemo(() => {
    const slug = selectedEndpoint?.slug ?? "your-endpoint-slug";
    return [
      `hookguard trigger \\`,
      `  --url ${INGRESS_BASE_URL}/i/${slug} \\`,
      `  --provider ${provider} \\`,
      `  --secret "$ENDPOINT_SIGNING_SECRET"`,
    ].join("\n");
  }, [provider, selectedEndpoint?.slug]);

  const scriptSnippet = useMemo(() => {
    const slug = selectedEndpoint?.slug ?? "your-endpoint-slug";
    return [
      `./scripts/dev/webhook_sender.sh \\`,
      `  --slug ${slug} \\`,
      `  --provider ${provider} \\`,
      `  --secret "$ENDPOINT_SIGNING_SECRET"`,
    ].join("\n");
  }, [provider, selectedEndpoint?.slug]);

  const handleSimulateRules = async () => {
    setSimError(null);
    setSimResult(null);
    setSimulating(true);
    try {
      const eventTypes = simEventTypes
        .split(/[\n,;]/g)
        .map((s) => s.trim())
        .filter(Boolean);
      const conditions = simCondPath.trim()
        ? [
            {
              path: simCondPath.trim(),
              op: simCondOp,
              ...(simCondOp === "exists" || simCondOp === "not_exists"
                ? {}
                : {
                    value:
                      simCondOp === "gt" || simCondOp === "gte" || simCondOp === "lt" || simCondOp === "lte"
                        ? Number(simCondVal)
                        : simCondVal,
                  }),
            },
          ]
        : [];
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      const csrfToken = readBrowserCookie(CSRF_COOKIE_NAME);
      if (csrfToken) headers[CSRF_HEADER_NAME] = csrfToken;

      const res = await fetch("/api/playground/simulate", {
        method: "POST",
        headers,
        body: JSON.stringify({
          provider,
          headers: activePreset.sampleHeaders,
          payload: payloadText,
          dedupe_window_sec: 3600,
          filter_rules:
            eventTypes.length > 0 || conditions.length > 0
              ? { match_mode: "all", event_types: eventTypes, conditions }
              : null,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setSimError(typeof data?.error === "string" ? data.error : `Simulation failed (${res.status})`);
        return;
      }
      setSimResult(data as SimulationResult);
    } catch (err) {
      setSimError(err instanceof Error ? err.message : "Simulation failed");
    } finally {
      setSimulating(false);
    }
  };

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((cur) => (cur === key ? null : cur)), 1800);
    } catch {
      // ignore clipboard errors in headless browsers
    }
  };

  if (auth.loading || loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#060911] text-slate-200">
        <div className="inline-flex items-center gap-2 text-sm">
          <Loader2 className="h-4 w-4 animate-spin text-acid-green" />
          Loading webhook playground...
        </div>
      </div>
    );
  }

  return (
    <ConsoleShell
      title="Webhook Playground"
      subtitle="Craft provider payloads, test durable queue delivery, and generate signed CLI commands"
      organizationId={auth.organizationId}
    >
      <section className="grid gap-5 lg:grid-cols-[1.4fr_1fr]">
        <div className="rounded-xl border border-white/10 bg-[#0b101b] p-5">
          <div className="mb-4 grid gap-3 sm:grid-cols-[1fr_120px]">
            <div>
              <label htmlFor="pg-endpoint" className="mb-1 block text-xs font-medium text-slate-300">
                Target Endpoint
              </label>
              <select
                id="pg-endpoint"
                value={selectedEndpointId}
                onChange={(e) => handleEndpointChange(e.target.value)}
                className="h-9 w-full rounded-lg border border-white/15 bg-[#060911] px-3 font-mono text-xs text-white outline-none focus:border-acid-green/60"
              >
                {endpoints.length === 0 ? <option value="">No endpoints configured</option> : null}
                {endpoints.map((ep) => (
                  <option key={ep.id} value={ep.id}>
                    /{ep.slug} → {ep.target_url}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="pg-method" className="mb-1 block text-xs font-medium text-slate-300">
                Method
              </label>
              <select
                id="pg-method"
                value={httpMethod}
                onChange={(e) => setHttpMethod(e.target.value as "POST" | "PUT" | "PATCH")}
                className="h-9 w-full rounded-lg border border-white/15 bg-[#060911] px-2.5 font-mono text-xs text-white outline-none focus:border-acid-green/60"
              >
                <option value="POST">POST</option>
                <option value="PUT">PUT</option>
                <option value="PATCH">PATCH</option>
              </select>
            </div>
          </div>

          <div className="mb-4">
            <p className="mb-2 text-xs font-medium text-slate-300">Provider Event Template</p>
            <div className="flex flex-wrap gap-1.5">
              {INGRESS_PROVIDERS.map((preset) => {
                const active = preset.id === provider;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => handleSelectProvider(preset.id)}
                    className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors ${
                      active
                        ? "border-acid-green/60 bg-acid-green/15 text-acid-green"
                        : "border-white/10 bg-white/[0.03] text-slate-300 hover:border-white/20 hover:text-white"
                    }`}
                  >
                    {preset.shortLabel}
                  </button>
                );
              })}
            </div>
          </div>

          <div>
            <div className="mb-1.5 flex items-center justify-between">
              <label htmlFor="pg-payload" className="text-xs font-medium text-slate-300">
                JSON Payload ({activePreset.sampleEventType})
              </label>
              <button
                type="button"
                onClick={() => {
                  try {
                    setPayloadText(JSON.stringify(JSON.parse(payloadText), null, 2));
                  } catch {
                    setError("Invalid JSON cannot be formatted.");
                  }
                }}
                className="text-[11px] text-slate-400 hover:text-white"
              >
                Format JSON
              </button>
            </div>
            <textarea
              id="pg-payload"
              rows={13}
              value={payloadText}
              onChange={(e) => setPayloadText(e.target.value)}
              spellCheck={false}
              className="w-full rounded-xl border border-white/15 bg-[#060911] p-3 font-mono text-xs leading-relaxed text-slate-100 outline-none focus:border-acid-green/60"
            />
          </div>

          {error ? (
            <div className="mt-3 rounded-lg border border-rose-400/35 bg-rose-500/15 px-3 py-2 text-xs text-rose-200">
              {error}
            </div>
          ) : null}

          {result ? (
            <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-400/35 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-100">
              <div className="flex items-center gap-2">
                <CheckCircle2 className="h-4 w-4 text-emerald-300" />
                <span>
                  Queued via Redis Streams · delivery{" "}
                  <code className="font-mono text-white">{result.delivery_id.slice(0, 8)}</code>
                </span>
              </div>
              {selectedEndpoint ? (
                <Link
                  href={`/endpoints/${selectedEndpoint.id}`}
                  className="inline-flex items-center gap-1 font-medium text-acid-green hover:underline"
                >
                  Inspect delivery
                  <ExternalLink className="h-3 w-3" />
                </Link>
              ) : null}
            </div>
          ) : null}

          <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
            <p className="text-xs text-slate-400">
              Dispatches through HookGuard&apos;s durable queue (never calls downstream directly from the browser).
            </p>
            <button
              type="button"
              onClick={handleSendTest}
              disabled={!selectedEndpoint || !canSendTest || sending}
              className="inline-flex items-center gap-2 rounded-lg bg-acid-green px-4 py-2 text-sm font-semibold text-[#060911] transition-colors hover:bg-[#d8ff33] disabled:cursor-not-allowed disabled:opacity-45"
            >
              {sending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
              Queue Test Webhook
            </button>
          </div>
        </div>

        <div className="space-y-4">
          <div className="rounded-xl border border-white/10 bg-[#0b101b] p-4">
            <div className="mb-2 flex items-center gap-2 text-sm font-semibold text-white">
              <Shield className="h-4 w-4 text-acid-green" />
              {activePreset.label} Verification Spec
            </div>
            <p className="font-mono text-xs text-slate-300">{activePreset.signatureSpec}</p>
            <div className="mt-3 grid grid-cols-2 gap-2 text-xs">
              <div className="rounded-lg border border-white/[0.08] bg-[#060911] p-2.5">
                <p className="text-[11px] text-slate-400">Signature Header</p>
                <p className="mt-0.5 font-mono text-slate-100">{activePreset.defaultHeader}</p>
              </div>
              <div className="rounded-lg border border-white/[0.08] bg-[#060911] p-2.5">
                <p className="text-[11px] text-slate-400">Replay Window</p>
                <p className="mt-0.5 font-mono text-slate-100">
                  {activePreset.supportsTimestampTolerance ? "Timestamp checked" : "HMAC digest"}
                </p>
              </div>
            </div>
          </div>

          <div className="rounded-xl border border-white/10 bg-[#0b101b] p-4">
            <div className="mb-2 flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-sm font-semibold text-white">
                <Filter className="h-4 w-4 text-cyan-300" />
                Live Filter &amp; Dedupe Simulator
              </span>
              <button
                type="button"
                disabled={simulating}
                onClick={handleSimulateRules}
                className="inline-flex items-center gap-1.5 rounded-md border border-cyan-400/40 bg-cyan-400/15 px-2.5 py-1 text-xs font-medium text-cyan-200 hover:bg-cyan-400/25 disabled:opacity-50"
              >
                {simulating ? <Loader2 className="h-3 w-3 animate-spin" /> : null}
                Simulate
              </button>
            </div>
            <div className="space-y-2">
              <input
                aria-label="Allowed event types"
                value={simEventTypes}
                onChange={(e) => setSimEventTypes(e.target.value)}
                placeholder="Event types: payment_intent.*, push"
                className="h-8 w-full rounded-lg border border-white/15 bg-[#060911] px-2.5 font-mono text-[11px] text-white placeholder:text-slate-500 outline-none focus:border-cyan-400/60"
              />
              <div className="grid grid-cols-[1fr_76px_1fr] gap-1.5">
                <input
                  aria-label="JSON path"
                  value={simCondPath}
                  onChange={(e) => setSimCondPath(e.target.value)}
                  placeholder="data.object.currency"
                  className="h-8 rounded-lg border border-white/15 bg-[#060911] px-2 font-mono text-[11px] text-white"
                />
                <select
                  aria-label="Operator"
                  value={simCondOp}
                  onChange={(e) => setSimCondOp(e.target.value)}
                  className="h-8 rounded-lg border border-white/15 bg-[#060911] px-1.5 font-mono text-[11px] text-slate-200"
                >
                  <option value="eq">eq</option>
                  <option value="neq">neq</option>
                  <option value="gte">gte</option>
                  <option value="gt">gt</option>
                  <option value="lte">lte</option>
                  <option value="lt">lt</option>
                  <option value="contains">contains</option>
                  <option value="prefix">prefix</option>
                  <option value="exists">exists</option>
                </select>
                <input
                  aria-label="Expected value"
                  value={simCondVal}
                  onChange={(e) => setSimCondVal(e.target.value)}
                  placeholder="usd"
                  className="h-8 rounded-lg border border-white/15 bg-[#060911] px-2 font-mono text-[11px] text-white"
                />
              </div>
              {simError ? (
                <p className="rounded border border-rose-400/30 bg-rose-500/15 px-2.5 py-1.5 text-[11px] text-rose-200">
                  {simError}
                </p>
              ) : null}
              {simResult ? (
                <div className="rounded-lg border border-white/10 bg-[#060911] p-2.5 text-[11px]">
                  <div className="flex items-center justify-between">
                    <span className="text-slate-400">Outcome</span>
                    <span
                      className={`rounded px-1.5 py-0.5 font-mono font-semibold ${
                        simResult.filter_matched
                          ? "bg-emerald-500/20 text-emerald-200"
                          : "bg-cyan-500/20 text-cyan-200"
                      }`}
                    >
                      {simResult.delivery_outcome}
                    </span>
                  </div>
                  <p className="mt-1 font-mono text-slate-300">
                    event_type: <span className="text-white">{simResult.event_type ?? "(none)"}</span>
                  </p>
                  <p className="mt-0.5 truncate font-mono text-slate-300">
                    idempotency_key: <span className="text-acid-green">{simResult.idempotency_key}</span>
                  </p>
                  {simResult.filter_reason ? (
                    <p className="mt-1 text-cyan-200">{simResult.filter_reason}</p>
                  ) : null}
                </div>
              ) : null}
            </div>
          </div>

          <div className="rounded-xl border border-white/10 bg-[#0b101b] p-4">
            <div className="mb-2 flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-sm font-semibold text-white">
                <Terminal className="h-4 w-4 text-acid-green" />
                Send Signed Webhook via CLI
              </span>
              <button
                type="button"
                onClick={() => copyText("cli", cliTriggerSnippet)}
                className="inline-flex items-center gap-1 rounded border border-white/15 bg-white/5 px-2 py-1 text-[11px] text-slate-200 hover:bg-white/10"
              >
                {copiedKey === "cli" ? <Check className="h-3 w-3 text-acid-green" /> : <Copy className="h-3 w-3" />}
                Copy
              </button>
            </div>
            <pre className="overflow-x-auto rounded-lg border border-white/[0.08] bg-[#060911] p-3 font-mono text-[11px] text-slate-200">
              {cliTriggerSnippet}
            </pre>
          </div>

          <div className="rounded-xl border border-white/10 bg-[#0b101b] p-4">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-200">Bash Helper (zero install)</span>
              <button
                type="button"
                onClick={() => copyText("bash", scriptSnippet)}
                className="inline-flex items-center gap-1 rounded border border-white/15 bg-white/5 px-2 py-1 text-[11px] text-slate-200 hover:bg-white/10"
              >
                {copiedKey === "bash" ? <Check className="h-3 w-3 text-acid-green" /> : <Copy className="h-3 w-3" />}
                Copy
              </button>
            </div>
            <pre className="overflow-x-auto rounded-lg border border-white/[0.08] bg-[#060911] p-3 font-mono text-[11px] text-slate-300">
              {scriptSnippet}
            </pre>
          </div>
        </div>
      </section>
    </ConsoleShell>
  );
}
