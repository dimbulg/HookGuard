"use client";

import { useState, useEffect } from "react";
import { motion } from "motion/react";
import { Plus, Search, LogOut, Loader2, AlertTriangle, ShieldCheck } from "lucide-react";
import { EndpointCard } from "./EndpointCard";
import { EmptyState } from "./EmptyState";
import { NewEndpointModal } from "./NewEndpointModal";
import { EventsPanel } from "./EventsPanel";
import { DLQPanel } from "./DLQPanel";
import { AuditPanel } from "./AuditPanel";
import { BrandLogo } from "./BrandLogo";
import type { AuthPermission, DashboardSummary, Endpoint } from "./types";
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME, readBrowserCookie } from "@/lib/csrf";

const KNOWN_AUTH_PERMISSIONS = new Set<AuthPermission>([
  "management:write",
  "endpoints:read",
  "endpoints:write",
  "events:read",
  "events:payload:read",
  "deliveries:replay",
  "audit:read",
  "session:logout",
]);
const SUMMARY_REFRESH_INTERVAL_MS = 15_000;
const SUMMARY_HIDDEN_REFRESH_INTERVAL_MS = 60_000;

function isAuthPermission(value: unknown): value is AuthPermission {
  return typeof value === "string" && KNOWN_AUTH_PERMISSIONS.has(value as AuthPermission);
}

export function Dashboard() {
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [summaryError, setSummaryError] = useState<string | null>(null);
  const [summaryLoading, setSummaryLoading] = useState(true);
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [selectedEndpoint, setSelectedEndpoint] = useState<Endpoint | null>(null);
  const [isPanelOpen, setIsPanelOpen] = useState(false);
  const [isDLQPanelOpen, setIsDLQPanelOpen] = useState(false);
  const [isAuditPanelOpen, setIsAuditPanelOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [isLoading, setIsLoading] = useState(true);
  const [isLoggingOut, setIsLoggingOut] = useState(false);
  const [organizationId, setOrganizationId] = useState<string>("");
  const [permissions, setPermissions] = useState<AuthPermission[]>([]);
  const [endpointScope, setEndpointScope] = useState<string[] | null>(null);
  const endpointScopeRestricted = endpointScope !== null;
  const canManage = permissions.includes("endpoints:write") && !endpointScopeRestricted;
  const canTriggerTest = permissions.includes("endpoints:write");
  const canReplay = permissions.includes("deliveries:replay");
  const canReadAudit = permissions.includes("audit:read");
  const manageDisabledReason = endpointScopeRestricted
    ? "Scoped key cannot create new endpoints"
    : "Permission endpoints:write is required to create endpoints";

  const fetchEndpoints = () => {
    fetch("/api/endpoints", { cache: "no-store" })
      .then((res) => res.json())
      .then((data) => {
        const normalized = Array.isArray(data)
          ? data.map((item) => ({
              ...item,
              hmac_enabled: Boolean(item?.hmac_enabled),
              ingress_signature_header:
                typeof item?.ingress_signature_header === "string"
                  ? item.ingress_signature_header
                  : null,
              ingress_ip_allowlist: Array.isArray(item?.ingress_ip_allowlist)
                ? item.ingress_ip_allowlist
                : [],
              ingress_content_type_allowlist: Array.isArray(
                item?.ingress_content_type_allowlist,
              )
                ? item.ingress_content_type_allowlist
                : [],
            }))
          : [];
        setEndpoints(normalized);
        setIsLoading(false);
      })
      .catch((err) => {
        console.error("Failed to fetch endpoints", err);
        setIsLoading(false);
      });
  };

  const fetchSummary = (showLoading = true) => {
    if (showLoading) {
      setSummaryLoading(true);
    }
    fetch("/api/dashboard/summary?window_minutes=60", { cache: "no-store" })
      .then(async (response) => {
        if (!response.ok) {
          const payload = await response.json().catch(() => ({}));
          throw new Error(
            typeof payload?.error === "string"
              ? payload.error
              : `Failed to fetch summary: ${response.status}`,
          );
        }
        return response.json();
      })
      .then((data) => {
        setSummary(data as DashboardSummary);
        setSummaryError(null);
        if (showLoading) {
          setSummaryLoading(false);
        }
      })
      .catch((error) => {
        console.error("Failed to fetch dashboard summary", error);
        setSummaryError(
          error instanceof Error ? error.message : "Failed to fetch dashboard summary",
        );
        if (showLoading) {
          setSummaryLoading(false);
        }
      });
  };

  useEffect(() => {
    let active = true;
    const bootstrap = async () => {
      try {
        const authRes = await fetch("/api/auth/check", { cache: "no-store" });
        if (authRes.status === 401) {
          window.location.href = "/login";
          return;
        }
        if (!authRes.ok) {
          throw new Error("Failed to verify auth session");
        }
        const authData = await authRes.json().catch(() => ({}));
        if (!active) return;
        setPermissions(
          Array.isArray(authData?.permissions)
            ? authData.permissions.filter(isAuthPermission)
            : [],
        );
        setEndpointScope(
          Array.isArray(authData?.endpoint_slugs)
            ? authData.endpoint_slugs.filter(
                (entry: unknown): entry is string =>
                  typeof entry === "string" && entry.trim().length > 0,
              )
            : null,
        );
        setOrganizationId(
          typeof authData?.organization_id === "string"
            ? authData.organization_id
            : "",
        );
      } catch (err) {
        console.error("Failed to verify auth role", err);
        if (active) {
          setIsLoading(false);
        }
        return;
      }
      if (active) {
        fetchEndpoints();
        fetchSummary(true);
      }
    };
    bootstrap();

    let summaryRefreshTimer: ReturnType<typeof setTimeout> | null = null;
    const scheduleSummaryRefresh = (delayMs: number) => {
      if (!active) {
        return;
      }
      if (summaryRefreshTimer) {
        clearTimeout(summaryRefreshTimer);
      }
      summaryRefreshTimer = setTimeout(() => {
        if (!active) {
          return;
        }
        if (document.visibilityState === "visible") {
          fetchSummary(false);
          scheduleSummaryRefresh(SUMMARY_REFRESH_INTERVAL_MS);
          return;
        }
        scheduleSummaryRefresh(SUMMARY_HIDDEN_REFRESH_INTERVAL_MS);
      }, delayMs);
    };

    const handleVisibilityChange = () => {
      if (!active) {
        return;
      }
      if (document.visibilityState === "visible") {
        fetchSummary(false);
        scheduleSummaryRefresh(SUMMARY_REFRESH_INTERVAL_MS);
        return;
      }
      scheduleSummaryRefresh(SUMMARY_HIDDEN_REFRESH_INTERVAL_MS);
    };

    document.addEventListener("visibilitychange", handleVisibilityChange);
    scheduleSummaryRefresh(SUMMARY_REFRESH_INTERVAL_MS);

    return () => {
      active = false;
      if (summaryRefreshTimer) {
        clearTimeout(summaryRefreshTimer);
      }
      document.removeEventListener("visibilitychange", handleVisibilityChange);
    };
  }, []);

  const handleViewLogs = (endpoint: Endpoint) => {
    setSelectedEndpoint(endpoint);
    setIsPanelOpen(true);
  };

  const handleLogout = async () => {
    if (isLoggingOut) return;

    setIsLoggingOut(true);
    try {
      const csrfToken = readBrowserCookie(CSRF_COOKIE_NAME);
      const headers: Record<string, string> = {};
      if (csrfToken) {
        headers[CSRF_HEADER_NAME] = csrfToken;
      }
      await fetch("/api/auth/logout", { method: "POST", headers });
    } finally {
      window.location.href = "/login";
    }
  };

  const filteredEndpoints = endpoints.filter(
    (ep) =>
      ep.slug.toLowerCase().includes(searchQuery.toLowerCase()) ||
      ep.target_url.toLowerCase().includes(searchQuery.toLowerCase())
  );
  const activeEndpointsCount = endpoints.filter((ep) => ep.is_active).length;

  return (
    <div className="min-h-screen bg-white font-sans">
      {/* Ambient background effects */}
      <div className="fixed inset-0 pointer-events-none overflow-hidden">
        <div className="absolute -top-40 -right-40 w-96 h-96 bg-acid-green/[0.08] rounded-full blur-3xl" />
        <div className="absolute top-1/3 -left-40 w-80 h-80 bg-acid-pink/[0.05] rounded-full blur-3xl" />
        <div className="absolute -bottom-40 right-1/4 w-72 h-72 bg-emerald-100/[0.2] rounded-full blur-3xl" />
      </div>

      <div className="relative z-10">
        {/* Navigation */}
        <nav className="border-b border-slate-200/60 bg-white/80 backdrop-blur-xl sticky top-0 z-30">
          <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between">
            <div className="flex items-center gap-3">
              <BrandLogo
                size={34}
                priority
                className="gap-2.5"
                wordmarkClassName="text-slate-900 font-semibold tracking-tight"
              />
            </div>

            <div className="flex items-center gap-2">
              {organizationId && (
                <div
                  className="hidden lg:inline-flex items-center rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-600"
                  title={organizationId}
                >
                  Org {organizationId.slice(0, 8)}...
                </div>
              )}
              {!canManage && !canReplay && !canTriggerTest && (
                <div className="hidden sm:inline-flex items-center rounded-lg border border-amber-200 bg-amber-50 px-3 py-1.5 text-xs font-medium text-amber-700">
                  Read-only permissions
                </div>
              )}
              {endpointScopeRestricted && (
                <div className="hidden sm:inline-flex items-center rounded-lg border border-sky-200 bg-sky-50 px-3 py-1.5 text-xs font-medium text-sky-700">
                  Endpoint scope: {endpointScope?.length ?? 0}
                </div>
              )}
              <div className="hidden sm:inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs text-slate-600">
                <span className="inline-block h-2 w-2 rounded-full bg-acid-green" />
                {activeEndpointsCount} active endpoint{activeEndpointsCount === 1 ? "" : "s"}
              </div>

              <button
                onClick={handleLogout}
                disabled={isLoggingOut}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-white px-3 py-2 text-sm text-slate-700 transition-colors hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-70"
              >
                {isLoggingOut ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  <LogOut className="w-4 h-4" />
                )}
                <span>Sign out</span>
              </button>
            </div>
          </div>
        </nav>

        {/* Main Content */}
        <main className="max-w-7xl mx-auto px-6 py-10">
          {/* Page header */}
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 mb-8">
            <div>
              <h1 className="text-slate-900 font-semibold mb-1">Endpoints</h1>
              <p className="text-sm text-slate-500">
                Manage your webhook endpoints and monitor incoming events.
              </p>
            </div>
            <button
              onClick={() => {
                if (canManage) {
                  setIsModalOpen(true);
                }
              }}
              disabled={!canManage}
              title={!canManage ? manageDisabledReason : undefined}
              className="group inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-acid-green text-slate-900 font-medium text-sm transition-all duration-300 shadow-[0_4px_14px_rgba(204,255,0,0.4)] hover:shadow-[0_6px_20px_rgba(204,255,0,0.6)] hover:-translate-y-0.5 active:translate-y-0 shrink-0 self-start sm:self-auto disabled:cursor-not-allowed disabled:opacity-60 disabled:hover:translate-y-0 disabled:hover:shadow-[0_4px_14px_rgba(204,255,0,0.4)]"
            >
              <Plus className="w-4 h-4 transition-transform group-hover:rotate-90 duration-300" />
              New Endpoint
            </button>
          </div>

          {/* Search bar */}
          {endpoints.length > 0 && (
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              transition={{ delay: 0.15 }}
              className="mb-6"
            >
              <div className="relative max-w-md">
                <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-400" />
                <input
                  type="text"
                  placeholder="Search endpoints..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="w-full h-10 pl-10 pr-4 rounded-xl bg-white border border-slate-200 text-slate-900 placeholder:text-slate-400 outline-none transition-all duration-200 focus:border-acid-green focus:ring-4 focus:ring-acid-green/10 text-sm shadow-sm"
                />
              </div>
            </motion.div>
          )}

          <section className="mb-8">
            <div className="flex items-center justify-between mb-3">
              <h2 className="text-sm font-semibold text-slate-700 uppercase tracking-wide">
                Delivery Health (Last 60m)
              </h2>
              <div className="flex items-center gap-2">
                {summary && (summary.dlq_depth ?? 0) > 0 && (
                  <button
                    onClick={() => setIsDLQPanelOpen(true)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-red-200 bg-red-50 px-2.5 py-1 text-xs font-semibold text-red-700 hover:bg-red-100"
                  >
                    <AlertTriangle className="h-3.5 w-3.5" />
                    DLQ Inbox ({formatMaybeNumber(summary.dlq_depth)})
                  </button>
                )}
                {canReadAudit && (
                  <button
                    onClick={() => setIsAuditPanelOpen(true)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-sky-200 bg-sky-50 px-2.5 py-1 text-xs font-semibold text-sky-700 hover:bg-sky-100"
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    Audit Trail
                  </button>
                )}
                {summaryError && (
                  <span className="text-xs text-amber-700 bg-amber-50 border border-amber-200 rounded-md px-2 py-1">
                    {summaryError}
                  </span>
                )}
              </div>
            </div>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-3">
              <SummaryCard
                loading={summaryLoading}
                label="Success Rate"
                value={
                  summary ? `${summary.success_rate_percent.toFixed(1)}%` : "—"
                }
                tone={
                  summary && summary.success_rate_percent < 95
                    ? "danger"
                    : "default"
                }
              />
              <SummaryCard
                loading={summaryLoading}
                label="p95 / p99"
                value={
                  summary
                    ? `${formatMaybeMs(summary.latency_p95_ms)} / ${formatMaybeMs(summary.latency_p99_ms)}`
                    : "—"
                }
              />
              <SummaryCard
                loading={summaryLoading}
                label="Lag / Pending"
                value={
                  summary
                    ? `${formatMaybeNumber(summary.queue_lag)} / ${formatMaybeNumber(summary.queue_pending)}`
                    : "—"
                }
                tone={summary && (summary.queue_lag ?? 0) > 5000 ? "warning" : "default"}
              />
              <SummaryCard
                loading={summaryLoading}
                label="Retry / DLQ Depth"
                value={
                  summary
                    ? `${formatMaybeNumber(summary.retry_queue_depth)} / ${formatMaybeNumber(summary.dlq_depth)}`
                    : "—"
                }
                tone={summary && (summary.dlq_depth ?? 0) > 0 ? "warning" : "default"}
              />
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4">
              <div className="flex items-center justify-between mb-2">
                <h3 className="text-xs font-semibold text-slate-600 uppercase tracking-wide">
                  Top Failed Endpoints
                </h3>
                {summary && (
                  <span className="text-xs text-slate-500">
                    Failed: {summary.deliveries_failed} / {summary.deliveries_total}
                  </span>
                )}
              </div>
              {summaryLoading ? (
                <div className="space-y-2">
                  {Array.from({ length: 3 }).map((_, index) => (
                    <div key={index} className="h-8 rounded bg-slate-100 animate-pulse" />
                  ))}
                </div>
              ) : summary && summary.top_failed_endpoints.length > 0 ? (
                <div className="space-y-2">
                  {summary.top_failed_endpoints.map((entry) => (
                    <div
                      key={entry.slug}
                      className="flex items-center justify-between rounded-lg border border-slate-200 px-3 py-2"
                    >
                      <span className="font-mono text-xs text-slate-700">/{entry.slug}</span>
                      <span className="text-xs text-slate-500">
                        {entry.failed_deliveries} failed
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-sm text-slate-500">
                  No failed endpoints in the current time window.
                </p>
              )}
            </div>
          </section>

          {/* Content */}
          {isLoading ? (
            <div className="flex justify-center py-20">
              <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-acid-green border-t-transparent"></div>
            </div>
          ) : endpoints.length === 0 ? (
            <EmptyState
              canManage={canManage}
              disabledReason={manageDisabledReason}
              onCreateEndpoint={() => {
                if (canManage) {
                  setIsModalOpen(true);
                }
              }}
            />
          ) : filteredEndpoints.length === 0 ? (
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              className="text-center py-20"
            >
              <Search className="w-8 h-8 text-slate-300 mx-auto mb-3" />
              <p className="text-slate-500 font-medium">No endpoints match your search.</p>
            </motion.div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {filteredEndpoints.map((endpoint, i) => (
                <EndpointCard
                  key={endpoint.id}
                  endpoint={endpoint}
                  index={i}
                  onViewLogs={handleViewLogs}
                />
              ))}
            </div>
          )}
        </main>
      </div>

      {/* Modals & Panels */}
      <NewEndpointModal
        isOpen={isModalOpen}
        canManage={canManage}
        disabledReason={manageDisabledReason}
        onClose={() => setIsModalOpen(false)}
        onSuccess={() => { fetchEndpoints(); setIsModalOpen(false); }}
      />
      <EventsPanel
        isOpen={isPanelOpen}
        canTriggerTest={canTriggerTest}
        canReplay={canReplay}
        endpoint={selectedEndpoint}
        onClose={() => setIsPanelOpen(false)}
      />
      <DLQPanel
        isOpen={isDLQPanelOpen}
        canReplay={canReplay}
        onClose={() => setIsDLQPanelOpen(false)}
      />
      <AuditPanel
        isOpen={isAuditPanelOpen}
        onClose={() => setIsAuditPanelOpen(false)}
      />
    </div>
  );
}

function SummaryCard({
  label,
  value,
  loading,
  tone = "default",
}: {
  label: string;
  value: string;
  loading: boolean;
  tone?: "default" | "warning" | "danger";
}) {
  const toneClasses =
    tone === "danger"
      ? "border-red-200 bg-red-50"
      : tone === "warning"
        ? "border-amber-200 bg-amber-50"
        : "border-slate-200 bg-white";
  return (
    <div className={`rounded-xl border p-3 ${toneClasses}`}>
      <p className="text-[11px] uppercase tracking-wide text-slate-500 font-semibold mb-1">
        {label}
      </p>
      {loading ? (
        <div className="h-5 w-20 rounded bg-slate-200 animate-pulse" />
      ) : (
        <p className="text-lg font-semibold text-slate-900">{value}</p>
      )}
    </div>
  );
}

function formatMaybeNumber(value: number | null): string {
  if (value == null || Number.isNaN(value)) {
    return "—";
  }
  return Intl.NumberFormat("en-US").format(value);
}

function formatMaybeMs(value: number | null): string {
  if (value == null || Number.isNaN(value)) {
    return "—";
  }
  return `${Math.round(value)}ms`;
}
