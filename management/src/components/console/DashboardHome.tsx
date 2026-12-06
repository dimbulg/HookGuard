"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, CheckCircle2, Clock3, Loader2, Plus, RefreshCw, Siren } from "lucide-react";
import { ConsoleShell } from "./ConsoleShell";
import { useAuthContext } from "./useAuthContext";
import type { DashboardSummary, Endpoint } from "@/components/hookguard/types";

const SUMMARY_REFRESH_MS = 15_000;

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
  const canManageEndpoints = auth.permissions.includes("endpoints:write") && auth.endpointScope === null;
  const canReadAudit = auth.permissions.includes("audit:read");

  const fetchData = async () => {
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
      console.error(message, error);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (auth.loading) {
      return;
    }

    let active = true;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const refresh = async () => {
      if (!active) {
        return;
      }
      await fetchData();
      if (!active) {
        return;
      }
      timer = setTimeout(refresh, SUMMARY_REFRESH_MS);
    };

    refresh();

    return () => {
      active = false;
      if (timer) {
        clearTimeout(timer);
      }
    };
  }, [auth.loading]);

  const activeCount = useMemo(
    () => endpoints.filter((endpoint) => endpoint.is_active).length,
    [endpoints],
  );

  const rightSlot = (
    <>
      <button
        type="button"
        onClick={() => fetchData()}
        className="inline-flex items-center gap-2 rounded-md border border-white/20 bg-white/5 px-3 py-2 text-sm text-slate-200 hover:bg-white/10"
      >
        <RefreshCw className="h-4 w-4" />
        Refresh
      </button>
      {canManageEndpoints ? (
        <Link
          href="/?new_endpoint=1"
          className="inline-flex items-center gap-2 rounded-md border border-emerald-300/40 bg-emerald-300/15 px-3 py-2 text-sm font-semibold text-emerald-100 hover:bg-emerald-300/20"
        >
          <Plus className="h-4 w-4" />
          New endpoint
        </Link>
      ) : null}
    </>
  );

  if (auth.loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 text-slate-100">
        <div className="inline-flex items-center gap-3 text-sm text-slate-300">
          <Loader2 className="h-5 w-5 animate-spin" />
          Loading management console…
        </div>
      </div>
    );
  }

  return (
    <ConsoleShell
      title="Delivery Control Plane"
      subtitle="SLO-focused overview of ingress, delivery health, and backlog pressure"
      organizationId={auth.organizationId}
      rightSlot={rightSlot}
    >
      <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <MetricCard
          title="Success Rate (60m)"
          value={summary ? `${summary.success_rate_percent.toFixed(2)}%` : "—"}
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
          icon={<Siren className="h-4 w-4" />}
          tone={summary && (summary.queue_lag ?? 0) > 0 ? "warn" : "ok"}
        />
        <MetricCard
          title="Retry / DLQ"
          value={
            summary
              ? `${formatMaybeNumber(summary.retry_queue_depth)} / ${formatMaybeNumber(summary.dlq_depth)}`
              : "—"
          }
          icon={<AlertTriangle className="h-4 w-4" />}
          tone={summary && (summary.dlq_depth ?? 0) > 0 ? "danger" : "warn"}
        />
      </section>

      <section className="grid gap-4 xl:grid-cols-[2fr_1fr]">
        <div className="rounded-xl border border-white/10 bg-slate-900/60 p-4">
          <div className="mb-3 flex items-center justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold text-slate-100">Endpoints</h2>
              <p className="text-xs text-slate-400">
                Active: {activeCount} / {endpoints.length}
              </p>
            </div>
            {endpointsError ? (
              <span className="rounded bg-rose-500/15 px-2 py-1 text-xs text-rose-200">{endpointsError}</span>
            ) : null}
          </div>

          <div className="overflow-x-auto">
            <table className="min-w-full text-sm">
              <thead>
                <tr className="border-b border-white/10 text-left text-xs uppercase tracking-wide text-slate-400">
                  <th className="px-3 py-2">Slug</th>
                  <th className="px-3 py-2">Target</th>
                  <th className="px-3 py-2">State</th>
                  <th className="px-3 py-2">Created</th>
                </tr>
              </thead>
              <tbody>
                {endpoints.map((endpoint) => (
                  <tr key={endpoint.id} className="border-b border-white/5 hover:bg-white/[0.03]">
                    <td className="px-3 py-2 font-mono text-xs text-emerald-200">
                      <Link href={`/endpoints/${endpoint.id}`} className="hover:underline">
                        {endpoint.slug}
                      </Link>
                    </td>
                    <td className="px-3 py-2 text-slate-300">
                      <span className="line-clamp-1 max-w-[440px]">{endpoint.target_url}</span>
                    </td>
                    <td className="px-3 py-2">
                      {endpoint.is_active ? (
                        <span className="rounded bg-emerald-500/15 px-2 py-1 text-xs text-emerald-200">active</span>
                      ) : (
                        <span className="rounded bg-slate-500/20 px-2 py-1 text-xs text-slate-300">inactive</span>
                      )}
                    </td>
                    <td className="px-3 py-2 text-slate-400">
                      {new Date(endpoint.created_at).toLocaleString()}
                    </td>
                  </tr>
                ))}
                {!loading && endpoints.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-3 py-8 text-center text-sm text-slate-400">
                      No endpoints yet.
                    </td>
                  </tr>
                ) : null}
              </tbody>
            </table>
          </div>
        </div>

        <div className="space-y-4">
          <div className="rounded-xl border border-white/10 bg-slate-900/60 p-4">
            <h3 className="text-sm font-semibold text-slate-200">Top failing endpoints</h3>
            <ul className="mt-3 space-y-2">
              {summary?.top_failed_endpoints?.length ? (
                summary.top_failed_endpoints.map((item) => (
                  <li key={item.slug} className="rounded border border-white/10 bg-slate-950/40 px-3 py-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs text-slate-200">/{item.slug}</span>
                      <span className="text-xs text-rose-200">{item.failed_deliveries}</span>
                    </div>
                    <div className="mt-1 text-[11px] text-slate-500">
                      last: {item.last_failed_at ? new Date(item.last_failed_at).toLocaleString() : "—"}
                    </div>
                  </li>
                ))
              ) : (
                <li className="text-xs text-slate-400">No failing endpoints in current window.</li>
              )}
            </ul>
          </div>

          <div className="rounded-xl border border-white/10 bg-slate-900/60 p-4">
            <h3 className="text-sm font-semibold text-slate-200">Operations</h3>
            <div className="mt-3 grid gap-2">
              <Link href="/dlq" className="rounded border border-white/15 bg-white/5 px-3 py-2 text-sm text-slate-200 hover:bg-white/10">
                Open DLQ inbox
              </Link>
              {canReadAudit ? (
                <Link href="/audit" className="rounded border border-white/15 bg-white/5 px-3 py-2 text-sm text-slate-200 hover:bg-white/10">
                  Open audit trail
                </Link>
              ) : (
                <span className="rounded border border-white/10 bg-white/[0.03] px-3 py-2 text-xs text-slate-500">
                  Missing permission: audit:read
                </span>
              )}
            </div>
            {summaryError ? (
              <p className="mt-3 rounded bg-rose-500/15 px-2 py-1 text-xs text-rose-200">{summaryError}</p>
            ) : null}
          </div>
        </div>
      </section>
    </ConsoleShell>
  );
}

type MetricCardProps = {
  title: string;
  value: string;
  icon: React.ReactNode;
  tone: "ok" | "warn" | "danger" | "neutral";
};

function MetricCard({ title, value, icon, tone }: MetricCardProps) {
  const toneClass =
    tone === "ok"
      ? "border-emerald-300/25 bg-emerald-300/10 text-emerald-100"
      : tone === "warn"
        ? "border-amber-300/25 bg-amber-300/10 text-amber-100"
        : tone === "danger"
          ? "border-rose-300/25 bg-rose-300/10 text-rose-100"
          : "border-blue-300/20 bg-blue-300/10 text-blue-100";

  return (
    <article className={`rounded-xl border p-4 ${toneClass}`}>
      <div className="mb-2 inline-flex items-center gap-2 text-xs uppercase tracking-wide opacity-90">
        {icon}
        {title}
      </div>
      <p className="font-mono text-lg font-semibold">{value}</p>
    </article>
  );
}
