"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Clock3,
  Copy,
  Download,
  KeyRound,
  Loader2,
  Pause,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Search,
  Shield,
  Siren,
  Terminal,
  Trash2,
} from "lucide-react";
import { ConsoleShell } from "./ConsoleShell";
import { EndpointFormModal } from "./EndpointFormModal";
import { useAuthContext } from "./useAuthContext";
import type { DashboardSummary, Endpoint } from "@/components/hookguard/types";
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME, readBrowserCookie } from "@/lib/csrf";
import { getProviderPreset } from "@/lib/providers";

const SUMMARY_REFRESH_MS = 15_000;
const INGRESS_BASE_URL = process.env.NEXT_PUBLIC_INGRESS_URL ?? "";

function formatMaybeNumber(value: number | null | undefined): string {
  if (value == null || Number.isNaN(value)) {
    return "—";
  }
  return Number(value).toLocaleString("en-US");
}

export function DashboardHome() {
  const auth = useAuthContext();
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [summaryError, setSummaryError] = useState<string | null>(null);
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [endpointsError, setEndpointsError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState("");
  const [stateFilter, setStateFilter] = useState<"all" | "active" | "paused">("all");
  const [copiedSlug, setCopiedSlug] = useState<string | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [editingEndpoint, setEditingEndpoint] = useState<Endpoint | null>(null);
  const [busyEndpointId, setBusyEndpointId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const canManageEndpoints = auth.permissions.includes("endpoints:write") && auth.endpointScope === null;
  const canEditEndpoints = auth.permissions.includes("endpoints:write");
  const canReadAudit = auth.permissions.includes("audit:read");

  const fetchData = useCallback(async () => {
    try {
      const [summaryRes, endpointsRes] = await Promise.all([
        fetch("/api/dashboard/summary?window_minutes=60", { cache: "no-store" }),
        fetch("/api/endpoints", { cache: "no-store" }),
      ]);

      if (!summaryRes.ok) {
        const payload = await summaryRes.json().catch(() => ({}));
        throw new Error(
          typeof payload?.error === "string"
            ? payload.error
            : `summary request failed (${summaryRes.status})`,
        );
      }
      if (!endpointsRes.ok) {
        const payload = await endpointsRes.json().catch(() => ({}));
        throw new Error(
          typeof payload?.error === "string"
            ? payload.error
            : `endpoints request failed (${endpointsRes.status})`,
        );
      }

      const summaryPayload = (await summaryRes.json()) as DashboardSummary;
      const endpointsPayload = (await endpointsRes.json()) as Endpoint[];

      setSummary(summaryPayload);
      setEndpoints(Array.isArray(endpointsPayload) ? endpointsPayload : []);
      setSummaryError(null);
      setEndpointsError(null);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Failed to fetch dashboard data";
      setSummaryError(message);
      setEndpointsError(message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (auth.loading) {
      return;
    }

    let active = true;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const refresh = async () => {
      if (!active) return;
      await fetchData();
      if (!active) return;
      timer = setTimeout(refresh, SUMMARY_REFRESH_MS);
    };

    refresh();

    return () => {
      active = false;
      if (timer) {
        clearTimeout(timer);
      }
    };
  }, [auth.loading, fetchData]);

  const activeCount = useMemo(
    () => endpoints.filter((endpoint) => endpoint.is_active).length,
    [endpoints],
  );

  const filteredEndpoints = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return endpoints.filter((endpoint) => {
      if (stateFilter === "active" && !endpoint.is_active) return false;
      if (stateFilter === "paused" && endpoint.is_active) return false;
      if (!q) return true;
      return (
        endpoint.slug.toLowerCase().includes(q) ||
        endpoint.target_url.toLowerCase().includes(q) ||
        (endpoint.ingress_provider ?? "generic").toLowerCase().includes(q)
      );
    });
  }, [endpoints, searchQuery, stateFilter]);

  const copyIngressUrl = async (slug: string) => {
    const ingressBase = INGRESS_BASE_URL || "http://localhost:8080";
    const fullUrl = `${ingressBase.replace(/\/+$/, "")}/i/${slug}`;
    try {
      await navigator.clipboard.writeText(fullUrl);
      setCopiedSlug(slug);
      setTimeout(() => setCopiedSlug((cur) => (cur === slug ? null : cur)), 1800);
    } catch {
      setFeedback(`Ingress URL: ${fullUrl}`);
    }
  };

  const toggleActive = async (endpoint: Endpoint) => {
    if (!canEditEndpoints || busyEndpointId) return;
    setBusyEndpointId(endpoint.id);
    setFeedback(null);
    try {
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      const csrfToken = readBrowserCookie(CSRF_COOKIE_NAME);
      if (csrfToken) headers[CSRF_HEADER_NAME] = csrfToken;

      const response = await fetch(`/api/endpoints/${encodeURIComponent(endpoint.id)}`, {
        method: "PATCH",
        headers,
        body: JSON.stringify({ is_active: !endpoint.is_active }),
      });
      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        throw new Error(typeof data?.error === "string" ? data.error : "Failed to update endpoint");
      }
      setFeedback(
        endpoint.is_active ? `Paused /${endpoint.slug}.` : `Resumed /${endpoint.slug}.`,
      );
      await fetchData();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : "Failed to toggle endpoint state");
    } finally {
      setBusyEndpointId(null);
    }
  };

  const deleteEndpoint = async (endpoint: Endpoint) => {
    if (!canManageEndpoints || busyEndpointId) return;
    const confirmed = window.confirm(
      `Delete endpoint /${endpoint.slug} and all retained events? This cannot be undone.`,
    );
    if (!confirmed) return;

    setBusyEndpointId(endpoint.id);
    setFeedback(null);
    try {
      const headers: Record<string, string> = {};
      const csrfToken = readBrowserCookie(CSRF_COOKIE_NAME);
      if (csrfToken) headers[CSRF_HEADER_NAME] = csrfToken;

      const response = await fetch(`/api/endpoints/${encodeURIComponent(endpoint.id)}`, {
        method: "DELETE",
        headers,
      });
      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        throw new Error(typeof data?.error === "string" ? data.error : "Failed to delete endpoint");
      }
      setFeedback(`Deleted endpoint /${endpoint.slug}.`);
      await fetchData();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : "Failed to delete endpoint");
    } finally {
      setBusyEndpointId(null);
    }
  };

  const handleExportGitOps = async () => {
    try {
      const res = await fetch("/api/endpoints/export", { cache: "no-store" });
      if (!res.ok) {
        throw new Error(`Export failed (${res.status})`);
      }
      const data = await res.json();
      const jsonText = JSON.stringify(data, null, 2);
      const blob = new Blob([jsonText], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "hookguard.endpoints.json";
      a.click();
      URL.revokeObjectURL(url);
      setFeedback(`Exported ${Array.isArray(data?.endpoints) ? data.endpoints.length : 0} endpoint(s) as GitOps manifest.`);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : "Failed to export GitOps config");
    }
  };

  const rightSlot = (
    <>
      <button
        type="button"
        onClick={handleExportGitOps}
        className="inline-flex items-center gap-2 rounded-lg border border-white/15 bg-white/[0.04] px-3 py-2 text-sm font-medium text-slate-200 transition-colors hover:bg-white/[0.08]"
      >
        <Download className="h-4 w-4" />
        Export GitOps
      </button>
      <button
        type="button"
        onClick={() => fetchData()}
        className="inline-flex items-center gap-2 rounded-lg border border-white/15 bg-white/[0.04] px-3 py-2 text-sm font-medium text-slate-200 transition-colors hover:bg-white/[0.08]"
      >
        <RefreshCw className="h-4 w-4" />
        Refresh
      </button>
      <button
        type="button"
        disabled={!canManageEndpoints}
        onClick={() => {
          setEditingEndpoint(null);
          setModalOpen(true);
        }}
        className="inline-flex items-center gap-2 rounded-lg bg-acid-green px-3.5 py-2 text-sm font-semibold text-[#060911] transition-colors hover:bg-[#d8ff33] disabled:cursor-not-allowed disabled:opacity-45"
      >
        <Plus className="h-4 w-4" />
        New endpoint
      </button>
    </>
  );

  if (auth.loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#060911] text-slate-100">
        <div className="inline-flex items-center gap-3 text-sm text-slate-300">
          <Loader2 className="h-5 w-5 animate-spin text-acid-green" />
          Loading management console...
        </div>
      </div>
    );
  }

  return (
    <ConsoleShell
      title="Delivery Control Plane"
      subtitle="Durable webhook ingress, multi-provider verification, delivery SLOs, and replay operations"
      organizationId={auth.organizationId}
      rightSlot={rightSlot}
    >
      {feedback ? (
        <section className="rounded-xl border border-acid-green/30 bg-acid-green/10 px-4 py-2.5 text-sm text-acid-green">
          {feedback}
        </section>
      ) : null}

      <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <MetricCard
          title="Success Rate (60m)"
          value={summary ? `${summary.success_rate_percent.toFixed(1)}%` : "—"}
          detail={
            summary
              ? `${formatMaybeNumber(summary.deliveries_success)} / ${formatMaybeNumber(summary.deliveries_total)} delivered${
                  (summary.deliveries_filtered ?? 0) > 0
                    ? ` · ${formatMaybeNumber(summary.deliveries_filtered)} filtered`
                    : ""
                }`
              : "Awaiting telemetry"
          }
          icon={<CheckCircle2 className="h-4 w-4" />}
          tone={summary && summary.success_rate_percent < 95 ? "danger" : "ok"}
        />
        <MetricCard
          title="Latency p95 / p99"
          value={
            summary
              ? `${formatMaybeNumber(summary.latency_p95_ms)}ms / ${formatMaybeNumber(summary.latency_p99_ms)}ms`
              : "—"
          }
          detail="Outbound HTTP round-trip"
          icon={<Clock3 className="h-4 w-4" />}
          tone="neutral"
        />
        <MetricCard
          title="Queue Lag / Pending"
          value={
            summary
              ? `${formatMaybeNumber(summary.queue_lag)} / ${formatMaybeNumber(summary.queue_pending)}`
              : "—"
          }
          detail="Redis Streams events_queue"
          icon={<Siren className="h-4 w-4" />}
          tone={summary && (summary.queue_lag ?? 0) > 0 ? "warn" : "ok"}
        />
        <MetricCard
          title="Retry / DLQ Depth"
          value={
            summary
              ? `${formatMaybeNumber(summary.retry_queue_depth)} / ${formatMaybeNumber(summary.dlq_depth)}`
              : "—"
          }
          detail={summary && (summary.dlq_depth ?? 0) > 0 ? "Action required in DLQ Inbox" : "Zero dead-letter backlog"}
          icon={<AlertTriangle className="h-4 w-4" />}
          tone={summary && (summary.dlq_depth ?? 0) > 0 ? "danger" : "neutral"}
        />
      </section>

      <section className="grid gap-5 xl:grid-cols-[2.2fr_1fr]">
        <div className="rounded-xl border border-white/10 bg-[#0b101b] p-4">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-white">Endpoints</h2>
              <p className="text-xs text-slate-400">
                {activeCount} active · {endpoints.length} total configured
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <label className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-500" />
                <input
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter slug, target, provider..."
                  className="h-8 w-56 rounded-lg border border-white/15 bg-[#060911] pl-8 pr-2.5 text-xs text-slate-100 placeholder:text-slate-500 outline-none focus:border-acid-green/60"
                />
              </label>

              <div className="inline-flex rounded-lg border border-white/10 bg-[#060911] p-0.5 text-xs">
                {(["all", "active", "paused"] as const).map((tab) => (
                  <button
                    key={tab}
                    type="button"
                    onClick={() => setStateFilter(tab)}
                    className={`rounded-md px-2.5 py-1 capitalize transition-colors ${
                      stateFilter === tab
                        ? "bg-white/15 font-medium text-white"
                        : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    {tab}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {endpointsError ? (
            <div className="mb-3 rounded-lg border border-rose-400/30 bg-rose-500/15 px-3 py-2 text-xs text-rose-200">
              {endpointsError}
            </div>
          ) : null}

          <div className="overflow-x-auto rounded-lg border border-white/[0.08]">
            <table className="min-w-full text-sm">
              <thead>
                <tr className="border-b border-white/[0.08] bg-[#060911] text-left text-[11px] font-medium uppercase tracking-wider text-slate-400">
                  <th className="px-3 py-2.5">Endpoint</th>
                  <th className="px-3 py-2.5">Target &amp; Security</th>
                  <th className="px-3 py-2.5">State</th>
                  <th className="px-3 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredEndpoints.map((endpoint) => {
                  const providerPreset = getProviderPreset(endpoint.ingress_provider);
                  const isBusy = busyEndpointId === endpoint.id;
                  return (
                    <tr
                      key={endpoint.id}
                      className="border-b border-white/[0.05] transition-colors hover:bg-white/[0.03]"
                    >
                      <td className="px-3 py-3 align-top">
                        <div className="flex items-center gap-2">
                          <Link
                            href={`/endpoints/${endpoint.id}`}
                            className="font-mono text-sm font-semibold text-acid-green hover:underline"
                          >
                            /{endpoint.slug}
                          </Link>
                          <button
                            type="button"
                            onClick={() => copyIngressUrl(endpoint.slug)}
                            aria-label={`Copy ingress URL for ${endpoint.slug}`}
                            title="Copy ingress URL"
                            className="rounded p-1 text-slate-400 hover:bg-white/10 hover:text-white"
                          >
                            {copiedSlug === endpoint.slug ? (
                              <Check className="h-3.5 w-3.5 text-acid-green" />
                            ) : (
                              <Copy className="h-3.5 w-3.5" />
                            )}
                          </button>
                        </div>
                        <p className="mt-0.5 font-mono text-[11px] text-slate-400">/i/{endpoint.slug}</p>
                      </td>

                      <td className="px-3 py-3 align-top">
                        <p className="max-w-[380px] truncate font-mono text-xs text-slate-200">
                          {endpoint.target_url}
                        </p>
                        <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                          <span className="inline-flex items-center gap-1 rounded border border-white/15 bg-white/[0.04] px-1.5 py-0.5 text-[11px] text-slate-200">
                            <Shield className="h-3 w-3 text-acid-green" />
                            {providerPreset.shortLabel}
                            {endpoint.hmac_enabled ? " verified" : " open"}
                          </span>
                          {endpoint.outbound_signing_enabled ? (
                            <span className="inline-flex items-center gap-1 rounded border border-emerald-400/30 bg-emerald-400/10 px-1.5 py-0.5 text-[11px] text-emerald-200">
                              <KeyRound className="h-3 w-3" />
                              Std Webhooks signed
                            </span>
                          ) : null}
                          {(endpoint.fanout_target_count ?? 1) > 1 ? (
                            <span className="rounded border border-sky-400/30 bg-sky-400/10 px-1.5 py-0.5 text-[11px] text-sky-200">
                              Fanout ×{endpoint.fanout_target_count}
                            </span>
                          ) : null}
                          {(endpoint.delivery_circuit_breaker_threshold ?? 0) > 0 ? (
                            <span className="rounded border border-amber-400/30 bg-amber-400/10 px-1.5 py-0.5 text-[11px] text-amber-200">
                              CB:{endpoint.delivery_circuit_breaker_threshold}
                            </span>
                          ) : null}
                          {(endpoint.ingress_dedupe_window_sec ?? 0) > 0 ? (
                            <span className="rounded border border-cyan-400/30 bg-cyan-400/10 px-1.5 py-0.5 text-[11px] text-cyan-200">
                              Dedupe {endpoint.ingress_dedupe_window_sec}s
                            </span>
                          ) : null}
                          {endpoint.delivery_filter_rules &&
                          ((endpoint.delivery_filter_rules.event_types?.length ?? 0) > 0 ||
                            (endpoint.delivery_filter_rules.conditions?.length ?? 0) > 0) ? (
                            <span className="rounded border border-violet-400/30 bg-violet-400/10 px-1.5 py-0.5 text-[11px] text-violet-200">
                              Filtered
                            </span>
                          ) : null}
                          {(endpoint.outbound_custom_header_keys?.length ?? 0) > 0 ? (
                            <span className="rounded border border-white/15 bg-white/[0.04] px-1.5 py-0.5 text-[11px] text-slate-300">
                              +{endpoint.outbound_custom_header_keys?.length} hdr
                            </span>
                          ) : null}
                        </div>
                      </td>

                      <td className="px-3 py-3 align-top">
                        {endpoint.is_active ? (
                          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-400/30 bg-emerald-400/10 px-2 py-0.5 text-xs font-medium text-emerald-200">
                            <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                            active
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-400/30 bg-amber-400/10 px-2 py-0.5 text-xs font-medium text-amber-200">
                            <span className="h-1.5 w-1.5 rounded-full bg-amber-400" />
                            paused
                          </span>
                        )}
                      </td>

                      <td className="px-3 py-3 text-right align-top">
                        <div className="inline-flex items-center justify-end gap-1">
                          <Link
                            href={`/endpoints/${endpoint.id}`}
                            className="rounded-md border border-white/15 bg-white/[0.04] px-2 py-1 text-xs text-slate-200 hover:bg-white/10"
                          >
                            Explore
                          </Link>
                          {canEditEndpoints ? (
                            <>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => {
                                  setEditingEndpoint(endpoint);
                                  setModalOpen(true);
                                }}
                                aria-label={`Edit endpoint ${endpoint.slug}`}
                                title="Edit endpoint"
                                className="rounded-md border border-white/15 bg-white/[0.04] p-1.5 text-slate-300 hover:bg-white/10 hover:text-white disabled:opacity-40"
                              >
                                <Pencil className="h-3.5 w-3.5" />
                              </button>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => toggleActive(endpoint)}
                                aria-label={
                                  endpoint.is_active
                                    ? `Pause endpoint ${endpoint.slug}`
                                    : `Resume endpoint ${endpoint.slug}`
                                }
                                title={endpoint.is_active ? "Pause endpoint" : "Resume endpoint"}
                                className="rounded-md border border-white/15 bg-white/[0.04] p-1.5 text-slate-300 hover:bg-white/10 hover:text-white disabled:opacity-40"
                              >
                                {endpoint.is_active ? (
                                  <Pause className="h-3.5 w-3.5" />
                                ) : (
                                  <Play className="h-3.5 w-3.5 text-acid-green" />
                                )}
                              </button>
                            </>
                          ) : null}
                          {canManageEndpoints ? (
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => deleteEndpoint(endpoint)}
                              aria-label={`Delete endpoint ${endpoint.slug}`}
                              title="Delete endpoint"
                              className="rounded-md border border-white/15 bg-white/[0.04] p-1.5 text-slate-300 hover:border-rose-400/40 hover:bg-rose-500/15 hover:text-rose-200 disabled:opacity-40"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          ) : null}
                        </div>
                      </td>
                    </tr>
                  );
                })}

                {!loading && filteredEndpoints.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-10 text-center text-sm text-slate-400">
                      {endpoints.length === 0
                        ? "No endpoints configured yet. Click New endpoint to create your first webhook gateway route."
                        : "No endpoints match the current search or filter."}
                    </td>
                  </tr>
                ) : null}
              </tbody>
            </table>
          </div>
        </div>

        <div className="space-y-4">
          <div className="rounded-xl border border-white/10 bg-[#0b101b] p-4">
            <h2 className="text-sm font-semibold text-white">Top Failing Endpoints</h2>
            <ul className="mt-3 space-y-2">
              {summary?.top_failed_endpoints?.length ? (
                summary.top_failed_endpoints.map((item) => (
                  <li
                    key={item.slug}
                    className="rounded-lg border border-rose-400/20 bg-rose-500/[0.07] px-3 py-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-medium text-white">/{item.slug}</span>
                      <span className="font-mono text-xs font-semibold text-rose-300">
                        {item.failed_deliveries} failed
                      </span>
                    </div>
                    <div className="mt-1 text-[11px] text-slate-400">
                      last failure: {item.last_failed_at ? new Date(item.last_failed_at).toLocaleString() : "—"}
                    </div>
                  </li>
                ))
              ) : (
                <li className="rounded-lg border border-white/[0.07] bg-[#060911] px-3 py-3 text-xs text-slate-400">
                  All endpoints healthy in the last 60 minutes.
                </li>
              )}
            </ul>
          </div>

          <div className="rounded-xl border border-white/10 bg-[#0b101b] p-4">
            <h2 className="text-sm font-semibold text-white">Operations &amp; Tools</h2>
            <div className="mt-3 grid gap-2">
              <Link
                href="/playground"
                className="flex items-center justify-between rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-slate-200 transition-colors hover:border-acid-green/40 hover:bg-acid-green/10 hover:text-white"
              >
                <span className="inline-flex items-center gap-2">
                  <Terminal className="h-4 w-4 text-acid-green" />
                  Webhook Playground
                </span>
                <span className="text-xs text-slate-400">Test &amp; sign</span>
              </Link>
              <Link
                href="/dlq"
                className="flex items-center justify-between rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-slate-200 transition-colors hover:bg-white/[0.08]"
              >
                <span>Open DLQ Inbox</span>
                <span className="font-mono text-xs text-slate-400">
                  {formatMaybeNumber(summary?.dlq_depth)} items
                </span>
              </Link>
              {canReadAudit ? (
                <Link
                  href="/audit"
                  className="flex items-center justify-between rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-slate-200 transition-colors hover:bg-white/[0.08]"
                >
                  <span>Open Audit Trail</span>
                  <span className="text-xs text-slate-400">Immutable</span>
                </Link>
              ) : (
                <span className="rounded-lg border border-white/10 bg-white/[0.02] px-3 py-2 text-xs text-slate-500">
                  Missing permission: audit:read
                </span>
              )}
            </div>
            {summaryError ? (
              <p className="mt-3 rounded-lg bg-rose-500/15 px-2.5 py-1.5 text-xs text-rose-200">
                {summaryError}
              </p>
            ) : null}
          </div>

          <div className="rounded-xl border border-white/10 bg-[#0b101b] p-4">
            <h2 className="text-sm font-semibold text-white">Local CLI &amp; AI MCP</h2>
            <p className="mt-1 text-xs text-slate-400">
              Test locally without Docker or inspect DLQ failures from Claude Code, Cursor, Codex, or Grok Build.
            </p>
            <pre className="mt-2.5 overflow-x-auto rounded-lg border border-white/[0.08] bg-[#060911] p-2.5 font-mono text-[11px] text-slate-300">
{`hookguard dev --forward http://localhost:4000/hook
hookguard dlq list --replayable`}
            </pre>
          </div>
        </div>
      </section>

      <EndpointFormModal
        isOpen={modalOpen}
        endpoint={editingEndpoint}
        canManage={editingEndpoint ? canEditEndpoints : canManageEndpoints}
        onClose={() => {
          setModalOpen(false);
          setEditingEndpoint(null);
        }}
        onSaved={(saved) => {
          setModalOpen(false);
          setEditingEndpoint(null);
          setFeedback(
            editingEndpoint
              ? `Updated endpoint /${saved.slug}.`
              : `Created endpoint /${saved.slug}.`,
          );
          fetchData();
        }}
      />
    </ConsoleShell>
  );
}

type MetricCardProps = {
  title: string;
  value: string;
  detail: string;
  icon: React.ReactNode;
  tone: "ok" | "warn" | "danger" | "neutral";
};

function MetricCard({ title, value, detail, icon, tone }: MetricCardProps) {
  const toneClass =
    tone === "ok"
      ? "border-emerald-400/25 bg-[#0b1219]"
      : tone === "warn"
        ? "border-amber-400/30 bg-[#14110b]"
        : tone === "danger"
          ? "border-rose-400/30 bg-[#150c12]"
          : "border-white/10 bg-[#0b101b]";

  const iconClass =
    tone === "ok"
      ? "text-emerald-300"
      : tone === "warn"
        ? "text-amber-300"
        : tone === "danger"
          ? "text-rose-300"
          : "text-slate-300";

  return (
    <article className={`rounded-xl border p-4 ${toneClass}`}>
      <div className="mb-2 flex items-center justify-between gap-2 text-xs font-medium text-slate-400">
        <span>{title}</span>
        <span className={iconClass}>{icon}</span>
      </div>
      <p className="font-mono text-xl font-semibold tabular-nums text-white">{value}</p>
      <p className="mt-1 text-[11px] text-slate-400">{detail}</p>
    </article>
  );
}
