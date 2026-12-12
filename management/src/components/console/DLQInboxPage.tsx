"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckSquare,
  Download,
  Loader2,
  RefreshCw,
  RotateCcw,
  Search,
  Sparkles,
  Square,
} from "lucide-react";
import { ConsoleShell } from "@/components/console/ConsoleShell";
import { useAuthContext } from "@/components/console/useAuthContext";
import type { DLQDiagnosisPayload, DLQItem } from "@/components/hookguard/types";
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME, readBrowserCookie } from "@/lib/csrf";

type DLQResponse = {
  items: DLQItem[];
  next_cursor: string | null;
};

const PAGE_LIMIT = 60;
const DLQ_VIRTUAL_ROW_HEIGHT = 52;
const DLQ_VIRTUAL_VIEWPORT_HEIGHT = 460;
const DLQ_VIRTUAL_OVERSCAN = 8;

function parseDLQResponse(raw: unknown): DLQResponse {
  if (!raw || typeof raw !== "object") {
    return { items: [], next_cursor: null };
  }
  const payload = raw as { items?: unknown; next_cursor?: unknown };
  return {
    items: Array.isArray(payload.items) ? (payload.items as DLQItem[]) : [],
    next_cursor: typeof payload.next_cursor === "string" ? payload.next_cursor : null,
  };
}

function formatTimestamp(value: string | null): string {
  if (!value) {
    return "-";
  }
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return "-";
  }
  return parsed.toLocaleString();
}

function toISOOrNull(value: string): string | null {
  const normalized = value.trim();
  if (!normalized) {
    return null;
  }
  const parsed = new Date(normalized);
  if (Number.isNaN(parsed.getTime())) {
    return null;
  }
  return parsed.toISOString();
}

function csvEscape(value: string | null): string {
  const text = value ?? "";
  if (!text.includes(",") && !text.includes("\n") && !text.includes('"')) {
    return text;
  }
  return `"${text.replace(/"/g, '""')}"`;
}

function deliveryLabel(count: number): string {
  return count === 1 ? "delivery" : "deliveries";
}

export function DLQInboxPage() {
  const auth = useAuthContext();

  const [items, setItems] = useState<DLQItem[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [dlqScrollTop, setDlqScrollTop] = useState(0);

  const [reasonFilter, setReasonFilter] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const [searchFilter, setSearchFilter] = useState("");
  const [fromInput, setFromInput] = useState("");
  const [toInput, setToInput] = useState("");
  const [replayableOnly, setReplayableOnly] = useState(false);
  const [reloadToken, setReloadToken] = useState(0);

  const [selectedDeliveryIDs, setSelectedDeliveryIDs] = useState<Set<string>>(new Set());
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [replaying, setReplaying] = useState(false);
  const [diagnosingStreamID, setDiagnosingStreamID] = useState<string | null>(null);
  const [activeDiagnosis, setActiveDiagnosis] = useState<DLQDiagnosisPayload | null>(null);
  const [diagnosisError, setDiagnosisError] = useState<string | null>(null);

  const canReplay = auth.permissions.includes("deliveries:replay");

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setSearchFilter(searchInput.trim());
    }, 250);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  const fetchPage = useCallback(
    async (cursor: string | null): Promise<DLQResponse> => {
      const params = new URLSearchParams();
      params.set("limit", String(PAGE_LIMIT));
      if (cursor) {
        params.set("cursor", cursor);
      }
      if (reasonFilter.trim()) {
        params.set("reason", reasonFilter.trim());
      }
      if (searchFilter.trim()) {
        params.set("search", searchFilter.trim());
      }
      const fromISO = toISOOrNull(fromInput);
      if (fromISO) {
        params.set("from", fromISO);
      }
      const toISO = toISOOrNull(toInput);
      if (toISO) {
        params.set("to", toISO);
      }
      if (replayableOnly) {
        params.set("replayable_only", "true");
      }

      const response = await fetch(`/api/dlq?${params.toString()}`, { cache: "no-store" });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(
          typeof payload?.error === "string"
            ? payload.error
            : `Failed to fetch DLQ entries (${response.status})`,
        );
      }
      return parseDLQResponse(payload);
    },
    [fromInput, reasonFilter, replayableOnly, searchFilter, toInput],
  );

  useEffect(() => {
    let active = true;
    setLoading(true);
    setErrorMessage(null);
    setStatusMessage(null);

    fetchPage(null)
      .then((response) => {
        if (!active) {
          return;
        }
        setItems(response.items);
        setNextCursor(response.next_cursor);
        setSelectedDeliveryIDs(new Set());
      })
      .catch((error) => {
        if (!active) {
          return;
        }
        setItems([]);
        setNextCursor(null);
        setErrorMessage(error instanceof Error ? error.message : "Failed to fetch DLQ entries");
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });

    return () => {
      active = false;
    };
  }, [fetchPage, reloadToken]);

  const replayableItems = useMemo(
    () => items.filter((item) => item.replayable && Boolean(item.delivery_id)),
    [items],
  );

  const selectedCount = selectedDeliveryIDs.size;
  const allReplayableSelected =
    replayableItems.length > 0 &&
    replayableItems.every((item) => item.delivery_id && selectedDeliveryIDs.has(item.delivery_id));

  const reasonOptions = useMemo(
    () => Array.from(new Set(items.map((item) => item.reason))).sort(),
    [items],
  );

  const dlqWindow = useMemo(() => {
    const total = items.length;
    if (total === 0) {
      return {
        visibleRows: [] as DLQItem[],
        topPadding: 0,
        bottomPadding: 0,
      };
    }

    const estimatedVisible = Math.ceil(DLQ_VIRTUAL_VIEWPORT_HEIGHT / DLQ_VIRTUAL_ROW_HEIGHT);
    const start = Math.max(
      0,
      Math.floor(dlqScrollTop / DLQ_VIRTUAL_ROW_HEIGHT) - DLQ_VIRTUAL_OVERSCAN,
    );
    const end = Math.min(
      total,
      start + estimatedVisible + DLQ_VIRTUAL_OVERSCAN * 2,
    );

    return {
      visibleRows: items.slice(start, end),
      topPadding: start * DLQ_VIRTUAL_ROW_HEIGHT,
      bottomPadding: Math.max(0, (total - end) * DLQ_VIRTUAL_ROW_HEIGHT),
    };
  }, [dlqScrollTop, items]);

  const toggleSelectAll = () => {
    setSelectedDeliveryIDs((current) => {
      const next = new Set(current);
      if (allReplayableSelected) {
        for (const entry of replayableItems) {
          if (entry.delivery_id) {
            next.delete(entry.delivery_id);
          }
        }
        return next;
      }
      for (const entry of replayableItems) {
        if (entry.delivery_id) {
          next.add(entry.delivery_id);
        }
      }
      return next;
    });
  };

  const toggleSelectOne = (deliveryID: string | null) => {
    if (!deliveryID) {
      return;
    }
    setSelectedDeliveryIDs((current) => {
      const next = new Set(current);
      if (next.has(deliveryID)) {
        next.delete(deliveryID);
      } else {
        next.add(deliveryID);
      }
      return next;
    });
  };

  const loadMore = async () => {
    if (!nextCursor || loadingMore) {
      return;
    }
    setLoadingMore(true);
    try {
      const response = await fetchPage(nextCursor);
      setItems((current) => {
        const byStreamID = new Map(current.map((item) => [item.stream_id, item]));
        for (const item of response.items) {
          byStreamID.set(item.stream_id, item);
        }
        return Array.from(byStreamID.values());
      });
      setNextCursor(response.next_cursor);
    } catch (error) {
      setErrorMessage(error instanceof Error ? error.message : "Failed to load more DLQ entries");
    } finally {
      setLoadingMore(false);
    }
  };

  const replaySelected = async () => {
    if (!canReplay || replaying || selectedCount === 0) {
      return;
    }
    const deliveryIDs = Array.from(selectedDeliveryIDs);
    const confirmed = window.confirm(
      `Replay ${selectedCount} ${deliveryLabel(selectedCount)} through shared queue?`,
    );
    if (!confirmed) {
      return;
    }

    setReplaying(true);
    setStatusMessage(null);
    try {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
      };
      const csrfToken = readBrowserCookie(CSRF_COOKIE_NAME);
      if (csrfToken) {
        headers[CSRF_HEADER_NAME] = csrfToken;
      }

      const response = await fetch("/api/v1/deliveries/replay-bulk", {
        method: "POST",
        headers,
        body: JSON.stringify({ delivery_ids: deliveryIDs }),
      });
      const payload = await response.json().catch(() => ({}));
      const queuedCount = Number.isFinite(Number(payload?.queued_count))
        ? Math.max(0, Math.trunc(Number(payload.queued_count)))
        : 0;
      const failedCount = Number.isFinite(Number(payload?.failed_count))
        ? Math.max(0, Math.trunc(Number(payload.failed_count)))
        : 0;

      if (!response.ok && queuedCount === 0) {
        throw new Error(
          typeof payload?.error === "string"
            ? payload.error
            : `Bulk replay failed (${response.status})`,
        );
      }

      if (failedCount > 0) {
        setStatusMessage(`Queued ${queuedCount}, failed ${failedCount}.`);
      } else {
        setStatusMessage(`Queued replay for ${queuedCount} ${deliveryLabel(queuedCount)}.`);
      }

      setSelectedDeliveryIDs(new Set());
      setReloadToken((current) => current + 1);
    } catch (error) {
      setStatusMessage(error instanceof Error ? `Bulk replay failed: ${error.message}` : "Bulk replay failed");
    } finally {
      setReplaying(false);
    }
  };

  const exportCSV = () => {
    const headers = [
      "stream_id",
      "failed_at",
      "reason",
      "error",
      "slug",
      "delivery_id",
      "event_id",
      "target_url",
      "replayable",
    ];
    const lines = [headers.join(",")];
    for (const item of items) {
      lines.push([
        csvEscape(item.stream_id),
        csvEscape(item.failed_at),
        csvEscape(item.reason),
        csvEscape(item.error),
        csvEscape(item.slug),
        csvEscape(item.delivery_id),
        csvEscape(item.event_id),
        csvEscape(item.target_url),
        item.replayable ? "true" : "false",
      ].join(","));
    }
    const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `hookguard-dlq-${Date.now()}.csv`;
    anchor.click();
    URL.revokeObjectURL(url);
  };

  const diagnoseEntry = async (item: DLQItem) => {
    if (!item.delivery_id && !item.event_id) {
      return;
    }
    setDiagnosingStreamID(item.stream_id);
    setDiagnosisError(null);
    try {
      const csrfToken = readBrowserCookie(CSRF_COOKIE_NAME);
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (csrfToken) {
        headers[CSRF_HEADER_NAME] = csrfToken;
      }
      const response = await fetch("/api/dlq/diagnose", {
        method: "POST",
        headers,
        body: JSON.stringify({
          delivery_id: item.delivery_id ?? undefined,
          event_id: item.event_id ?? undefined,
          dlq_reason: item.reason,
          dlq_error: item.error ?? undefined,
          mode: "auto",
        }),
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        setDiagnosisError(
          typeof (payload as { error?: unknown }).error === "string"
            ? String((payload as { error: string }).error)
            : `DLQ triage failed (${response.status})`,
        );
        return;
      }
      setActiveDiagnosis(payload as DLQDiagnosisPayload);
    } catch (error) {
      setDiagnosisError(
        error instanceof Error ? error.message : "Failed to run DLQ triage",
      );
    } finally {
      setDiagnosingStreamID(null);
    }
  };

  const rightSlot = (
    <>
      <button
        type="button"
        onClick={() => setReloadToken((current) => current + 1)}
        className="inline-flex items-center gap-2 rounded-md border border-white/20 bg-white/5 px-3 py-2 text-sm text-slate-200 hover:bg-white/10"
      >
        <RefreshCw className="h-4 w-4" />
        Refresh
      </button>
      <button
        type="button"
        onClick={exportCSV}
        className="inline-flex items-center gap-2 rounded-md border border-white/20 bg-white/5 px-3 py-2 text-sm text-slate-200 hover:bg-white/10"
      >
        <Download className="h-4 w-4" />
        Export CSV
      </button>
    </>
  );

  if (auth.loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 text-slate-200">
        <div className="inline-flex items-center gap-2 text-sm">
          <Loader2 className="h-4 w-4 animate-spin" />
          Loading DLQ inbox...
        </div>
      </div>
    );
  }

  return (
    <ConsoleShell
      title="DLQ Inbox"
      subtitle="Server-side filtered dead-letter triage with safe bulk replay"
      organizationId={auth.organizationId}
      rightSlot={rightSlot}
    >
      {statusMessage ? (
        <section className="rounded-xl border border-white/15 bg-white/5 px-4 py-3 text-sm text-slate-200">
          {statusMessage}
        </section>
      ) : null}

      {diagnosisError ? (
        <section className="rounded-xl border border-amber-300/30 bg-amber-400/10 px-4 py-3 text-xs text-amber-100">
          {diagnosisError}
        </section>
      ) : null}

      {activeDiagnosis ? (
        <section className="rounded-xl border border-indigo-400/35 bg-indigo-950/50 p-4 text-sm text-slate-100">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 font-semibold text-indigo-200">
                <Sparkles className="h-4 w-4" />
                {activeDiagnosis.provider === "heuristic"
                  ? "Local SRE Triage"
                  : `AI DLQ Triage (${activeDiagnosis.provider} · ${activeDiagnosis.model})`}
              </span>
              <span className="rounded border border-indigo-300/30 bg-indigo-400/15 px-2 py-0.5 text-xs text-indigo-100">
                {activeDiagnosis.diagnosis.category}
              </span>
              <span
                className={`rounded border px-2 py-0.5 text-xs ${
                  activeDiagnosis.diagnosis.safe_to_replay
                    ? "border-emerald-300/35 bg-emerald-400/15 text-emerald-200"
                    : "border-amber-300/35 bg-amber-400/15 text-amber-200"
                }`}
              >
                {activeDiagnosis.diagnosis.safe_to_replay ? "safe to replay" : "fix before replay"}
              </span>
            </div>
            <button
              type="button"
              onClick={() => setActiveDiagnosis(null)}
              className="text-xs text-slate-400 hover:text-slate-200"
            >
              Dismiss
            </button>
          </div>
          <p className="mt-2 font-medium text-white">{activeDiagnosis.diagnosis.summary}</p>
          <p className="mt-1 text-xs text-slate-300">{activeDiagnosis.diagnosis.root_cause}</p>
          <p className="mt-2 text-xs text-indigo-200">
            Replay guidance: {activeDiagnosis.diagnosis.replay_guidance}
          </p>
          <ol className="mt-2 list-decimal space-y-1 pl-5 text-xs text-slate-200">
            {activeDiagnosis.diagnosis.remediation_steps.map((step, index) => (
              <li key={index}>{step}</li>
            ))}
          </ol>
          <p className="mt-2 text-[11px] text-slate-400">
            Endpoint /{activeDiagnosis.endpoint_slug} · Redacted {activeDiagnosis.redaction.headers_redacted}{" "}
            sensitive headers · {activeDiagnosis.redaction.payload_bytes_sent}B payload sent
          </p>
        </section>
      ) : null}

      {!canReplay ? (
        <section className="rounded-xl border border-amber-300/30 bg-amber-400/10 px-4 py-3 text-xs text-amber-100">
          Replay actions are disabled: missing permission `deliveries:replay`.
        </section>
      ) : null}

      <section className="rounded-xl border border-white/10 bg-slate-900/55 p-4">
        <div className="mb-4 grid gap-2 md:grid-cols-2 xl:grid-cols-6">
          <label className="relative xl:col-span-2">
            <Search className="pointer-events-none absolute left-2 top-2.5 h-4 w-4 text-slate-500" />
            <input
              value={searchInput}
              onChange={(event) => setSearchInput(event.target.value)}
              placeholder="Search delivery id, event id, slug, reason"
              className="h-9 w-full rounded-md border border-white/15 bg-slate-950/60 pl-8 pr-2 text-sm text-slate-100 outline-none ring-emerald-300/40 placeholder:text-slate-500 focus:ring"
            />
          </label>
          <select
            value={reasonFilter}
            onChange={(event) => setReasonFilter(event.target.value)}
            aria-label="DLQ reason filter"
            className="h-9 rounded-md border border-white/15 bg-slate-950/60 px-2 text-sm text-slate-200 outline-none ring-emerald-300/40 focus:ring"
          >
            <option value="">All reasons</option>
            {reasonOptions.map((reason) => (
              <option key={reason} value={reason}>
                {reason}
              </option>
            ))}
          </select>
          <input
            type="datetime-local"
            value={fromInput}
            onChange={(event) => setFromInput(event.target.value)}
            className="h-9 rounded-md border border-white/15 bg-slate-950/60 px-2 text-sm text-slate-200 outline-none ring-emerald-300/40 focus:ring"
            aria-label="Filter from timestamp"
          />
          <input
            type="datetime-local"
            value={toInput}
            onChange={(event) => setToInput(event.target.value)}
            className="h-9 rounded-md border border-white/15 bg-slate-950/60 px-2 text-sm text-slate-200 outline-none ring-emerald-300/40 focus:ring"
            aria-label="Filter to timestamp"
          />
          <label className="inline-flex items-center gap-2 rounded-md border border-white/15 bg-slate-950/60 px-2 text-xs text-slate-200">
            <input
              type="checkbox"
              checked={replayableOnly}
              onChange={(event) => setReplayableOnly(event.target.checked)}
              className="h-3.5 w-3.5"
            />
            replayable only
          </label>
        </div>

        {errorMessage ? (
          <div className="mb-3 rounded border border-rose-300/30 bg-rose-400/10 px-3 py-2 text-xs text-rose-200">
            {errorMessage}
          </div>
        ) : null}

        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs text-slate-400">
            {loading ? "Loading..." : `Loaded ${items.length} DLQ records`}
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={toggleSelectAll}
              className="inline-flex items-center gap-1 rounded border border-white/15 bg-white/5 px-2 py-1 text-xs text-slate-200 hover:bg-white/10"
            >
              {allReplayableSelected ? <CheckSquare className="h-3.5 w-3.5" /> : <Square className="h-3.5 w-3.5" />}
              Select visible
            </button>
            <button
              type="button"
              onClick={replaySelected}
              disabled={!canReplay || selectedCount === 0 || replaying}
              className="inline-flex items-center gap-1 rounded border border-emerald-300/40 bg-emerald-300/15 px-2 py-1 text-xs text-emerald-100 hover:bg-emerald-300/20 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {replaying ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RotateCcw className="h-3.5 w-3.5" />}
              Replay selected ({selectedCount})
            </button>
          </div>
        </div>

        <div className="rounded-md border border-white/10">
          <div
            className="max-h-[460px] overflow-auto"
            onScroll={(event) => setDlqScrollTop(event.currentTarget.scrollTop)}
          >
            <table className="min-w-full text-sm">
              <thead>
                <tr className="border-b border-white/10 bg-slate-950/70 text-left text-xs uppercase tracking-wide text-slate-400">
                  <th className="px-2 py-2"></th>
                  <th className="px-2 py-2">Failed at</th>
                  <th className="px-2 py-2">Reason</th>
                  <th className="px-2 py-2">Slug</th>
                  <th className="px-2 py-2">Delivery</th>
                  <th className="px-2 py-2">Actions</th>
                </tr>
              </thead>
              <tbody>
                {dlqWindow.topPadding > 0 ? (
                  <tr>
                    <td colSpan={6} style={{ height: `${dlqWindow.topPadding}px` }} />
                  </tr>
                ) : null}

                {dlqWindow.visibleRows.map((item) => {
                  const selected = item.delivery_id ? selectedDeliveryIDs.has(item.delivery_id) : false;
                  return (
                    <tr key={item.stream_id} className="border-b border-white/5 hover:bg-white/[0.04]">
                      <td className="px-2 py-2">
                        <input
                          type="checkbox"
                          checked={selected}
                          disabled={!item.delivery_id || !item.replayable}
                          onChange={() => toggleSelectOne(item.delivery_id)}
                          className="h-3.5 w-3.5"
                          aria-label={`Select delivery ${item.delivery_id ?? item.stream_id}`}
                        />
                      </td>
                      <td className="px-2 py-2 text-xs text-slate-300">{formatTimestamp(item.failed_at)}</td>
                      <td className="px-2 py-2 text-xs text-slate-200">
                        <span className="rounded border border-rose-300/30 bg-rose-400/10 px-1.5 py-0.5 text-rose-200">
                          {item.reason}
                        </span>
                        {item.error ? <p className="mt-1 line-clamp-2 text-[11px] text-slate-500">{item.error}</p> : null}
                      </td>
                      <td className="px-2 py-2 font-mono text-xs text-slate-300">{item.slug ?? "-"}</td>
                      <td className="px-2 py-2 font-mono text-[11px] text-slate-400">{item.delivery_id ?? "-"}</td>
                      <td className="px-2 py-2 text-xs">
                        <div className="flex flex-wrap items-center gap-1.5">
                          {item.replayable ? (
                            <span className="rounded border border-emerald-300/30 bg-emerald-300/10 px-1.5 py-0.5 text-emerald-200">
                              replayable
                            </span>
                          ) : (
                            <span className="rounded border border-white/15 bg-white/5 px-1.5 py-0.5 text-slate-400">no</span>
                          )}
                          <button
                            type="button"
                            onClick={() => diagnoseEntry(item)}
                            disabled={
                              (!item.delivery_id && !item.event_id) ||
                              diagnosingStreamID === item.stream_id
                            }
                            className="inline-flex items-center gap-1 rounded border border-indigo-300/35 bg-indigo-400/15 px-2 py-0.5 text-[11px] text-indigo-100 hover:bg-indigo-400/25 disabled:opacity-40"
                          >
                            {diagnosingStreamID === item.stream_id ? (
                              <Loader2 className="h-3 w-3 animate-spin" />
                            ) : (
                              <Sparkles className="h-3 w-3" />
                            )}
                            Diagnose
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}

                {dlqWindow.bottomPadding > 0 ? (
                  <tr>
                    <td colSpan={6} style={{ height: `${dlqWindow.bottomPadding}px` }} />
                  </tr>
                ) : null}

                {!loading && items.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-3 py-8 text-center text-sm text-slate-400">
                      No DLQ entries for selected filters.
                    </td>
                  </tr>
                ) : null}
              </tbody>
            </table>
          </div>
        </div>

        <div className="mt-3 flex items-center justify-between gap-2">
          <div className="text-xs text-slate-500">Selected: {selectedCount}</div>
          {nextCursor ? (
            <button
              type="button"
              onClick={loadMore}
              disabled={loadingMore}
              className="inline-flex items-center gap-2 rounded border border-white/15 bg-white/5 px-3 py-1.5 text-xs text-slate-200 hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-60"
            >
              {loadingMore ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : null}
              Load more
            </button>
          ) : null}
        </div>
      </section>

      {!canReplay && replayableItems.length > 0 ? (
        <section className="rounded-xl border border-amber-300/30 bg-amber-400/10 px-4 py-3 text-xs text-amber-100">
          <AlertTriangle className="mr-1 inline h-3.5 w-3.5" />
          Entries are replayable, but current key lacks replay permission.
        </section>
      ) : null}
    </ConsoleShell>
  );
}
