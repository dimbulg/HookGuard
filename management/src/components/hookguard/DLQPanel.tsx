"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  AlertTriangle,
  CheckSquare,
  Download,
  Filter,
  Loader2,
  RotateCcw,
  Search,
  Sparkles,
  Square,
  X,
} from "lucide-react";
import type { DLQDiagnosisPayload, DLQItem } from "./types";
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME, readBrowserCookie } from "@/lib/csrf";

interface DLQPanelProps {
  isOpen: boolean;
  canReplay: boolean;
  onClose: () => void;
}

type DLQResponse = {
  items: DLQItem[];
  next_cursor: string | null;
};

const DLQ_PAGE_LIMIT = 50;
const FILTER_DEBOUNCE_MS = 250;

function normalizeDLQResponse(data: unknown): DLQResponse {
  if (!data || typeof data !== "object") {
    return { items: [], next_cursor: null };
  }
  const payload = data as {
    items?: unknown;
    next_cursor?: unknown;
  };
  return {
    items: Array.isArray(payload.items) ? (payload.items as DLQItem[]) : [],
    next_cursor: typeof payload.next_cursor === "string" ? payload.next_cursor : null,
  };
}

class BulkReplayRequestError extends Error {
  fallbackToSequential: boolean;

  constructor(message: string, fallbackToSequential: boolean) {
    super(message);
    this.name = "BulkReplayRequestError";
    this.fallbackToSequential = fallbackToSequential;
  }
}

function csvEscape(value: string | null): string {
  const text = value ?? "";
  if (!text.includes('"') && !text.includes(",") && !text.includes("\n")) {
    return text;
  }
  return `"${text.replace(/"/g, '""')}"`;
}

async function replayDeliveryByID(deliveryID: string): Promise<boolean> {
  const csrfToken = readBrowserCookie(CSRF_COOKIE_NAME);
  const headers: Record<string, string> = {};
  if (csrfToken) {
    headers[CSRF_HEADER_NAME] = csrfToken;
  }
  const response = await fetch(`/api/v1/deliveries/${deliveryID}/replay`, {
    method: "POST",
    headers,
  });
  return response.ok;
}

type BulkReplaySummary = {
  requested_count: number;
  queued_count: number;
  failed_count: number;
};

async function replayDeliveriesBulk(deliveryIDs: string[]): Promise<BulkReplaySummary> {
  const csrfToken = readBrowserCookie(CSRF_COOKIE_NAME);
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  if (csrfToken) {
    headers[CSRF_HEADER_NAME] = csrfToken;
  }
  let response: Response;
  try {
    response = await fetch("/api/v1/deliveries/replay-bulk", {
      method: "POST",
      headers,
      body: JSON.stringify({
        delivery_ids: deliveryIDs,
      }),
    });
  } catch {
    throw new BulkReplayRequestError("Bulk replay request failed", true);
  }
  const payload = await response.json().catch(() => ({}));
  const requestedCount = Number((payload as { requested_count?: unknown }).requested_count);
  const queuedCount = Number((payload as { queued_count?: unknown }).queued_count);
  const failedCount = Number((payload as { failed_count?: unknown }).failed_count);
  const requested = Number.isFinite(requestedCount) ? Math.max(0, Math.trunc(requestedCount)) : deliveryIDs.length;
  const queued = Number.isFinite(queuedCount) ? Math.max(0, Math.trunc(queuedCount)) : 0;
  const failed = Number.isFinite(failedCount)
    ? Math.max(0, Math.trunc(failedCount))
    : Math.max(0, requested - queued);

  if (!response.ok && queued === 0) {
    const errorMessage =
      typeof (payload as { error?: unknown }).error === "string"
        ? String((payload as { error: string }).error)
        : `Bulk replay failed (${response.status})`;
    throw new BulkReplayRequestError(errorMessage, false);
  }

  return {
    requested_count: requested,
    queued_count: queued,
    failed_count: failed,
  };
}

function formatFailedAt(value: string | null): string {
  if (!value) {
    return "unknown";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return "unknown";
  }
  return date.toLocaleString("en-US", {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

function deliveryLabel(count: number): string {
  return count === 1 ? "delivery" : "deliveries";
}

export function DLQPanel({ isOpen, canReplay, onClose }: DLQPanelProps) {
  const [items, setItems] = useState<DLQItem[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [reasonFilter, setReasonFilter] = useState<string>("");
  const [searchInput, setSearchInput] = useState<string>("");
  const [searchFilter, setSearchFilter] = useState<string>("");
  const [replayableOnly, setReplayableOnly] = useState(false);
  const [selectedDeliveryIDs, setSelectedDeliveryIDs] = useState<Set<string>>(new Set());
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [replaying, setReplaying] = useState(false);
  const [diagnosingStreamID, setDiagnosingStreamID] = useState<string | null>(null);
  const [diagnosesByStreamID, setDiagnosesByStreamID] = useState<Record<string, DLQDiagnosisPayload>>({});
  const [diagnosisErrorsByStreamID, setDiagnosisErrorsByStreamID] = useState<Record<string, string>>({});

  const fetchPage = useCallback(async (
    cursor: string | null,
    signal?: AbortSignal,
  ): Promise<DLQResponse> => {
    const params = new URLSearchParams();
    params.set("limit", String(DLQ_PAGE_LIMIT));
    if (cursor) {
      params.set("cursor", cursor);
    }
    if (reasonFilter) {
      params.set("reason", reasonFilter);
    }
    if (searchFilter) {
      params.set("endpoint", searchFilter);
    }
    if (replayableOnly) {
      params.set("replayable_only", "true");
    }
    const response = await fetch(`/api/dlq?${params.toString()}`, {
      cache: "no-store",
      signal,
    });
    if (!response.ok) {
      const errorBody = await response.json().catch(() => ({}));
      const message =
        typeof errorBody?.error === "string"
          ? errorBody.error
          : `Failed to fetch DLQ entries: ${response.status}`;
      throw new Error(message);
    }
    return normalizeDLQResponse(await response.json());
  }, [reasonFilter, searchFilter, replayableOnly]);

  useEffect(() => {
    const debounceTimer = window.setTimeout(() => {
      setSearchFilter(searchInput.trim());
    }, FILTER_DEBOUNCE_MS);
    return () => window.clearTimeout(debounceTimer);
  }, [searchInput]);

  useEffect(() => {
    if (!isOpen) {
      setItems([]);
      setNextCursor(null);
      setLoading(false);
      setLoadingMore(false);
      setSearchInput("");
      setSelectedDeliveryIDs(new Set());
      setStatusMessage(null);
      setDiagnosingStreamID(null);
      setDiagnosesByStreamID({});
      setDiagnosisErrorsByStreamID({});
      return;
    }

    const controller = new AbortController();
    setLoading(true);
    setStatusMessage(null);
    fetchPage(null, controller.signal)
      .then((data) => {
        if (controller.signal.aborted) return;
        setItems(data.items);
        setNextCursor(data.next_cursor);
        setSelectedDeliveryIDs(new Set());
        setLoading(false);
      })
      .catch((error) => {
        if (controller.signal.aborted) return;
        console.error("Failed to fetch DLQ entries", error);
        setItems([]);
        setNextCursor(null);
        setStatusMessage(error instanceof Error ? error.message : "Failed to fetch DLQ entries");
        setLoading(false);
      });
    return () => controller.abort();
  }, [isOpen, fetchPage]);

  const reasonOptions = useMemo(() => {
    return Array.from(new Set(items.map((item) => item.reason))).sort();
  }, [items]);

  const replayableVisibleItems = items.filter(
    (item) => Boolean(item.delivery_id) && item.replayable,
  );

  const selectedCount = selectedDeliveryIDs.size;
  const allReplayableSelected =
    replayableVisibleItems.length > 0 &&
    replayableVisibleItems.every(
      (item) => item.delivery_id && selectedDeliveryIDs.has(item.delivery_id),
    );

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

  const toggleSelectAllVisible = () => {
    setSelectedDeliveryIDs((current) => {
      const next = new Set(current);
      if (allReplayableSelected) {
        for (const item of replayableVisibleItems) {
          if (item.delivery_id) {
            next.delete(item.delivery_id);
          }
        }
        return next;
      }
      for (const item of replayableVisibleItems) {
        if (item.delivery_id) {
          next.add(item.delivery_id);
        }
      }
      return next;
    });
  };

  const handleLoadMore = async () => {
    if (!nextCursor || loadingMore) {
      return;
    }
    setLoadingMore(true);
    try {
      const data = await fetchPage(nextCursor);
      setItems((current) => {
        const byID = new Map(current.map((entry) => [entry.stream_id, entry]));
        for (const entry of data.items) {
          byID.set(entry.stream_id, entry);
        }
        return Array.from(byID.values());
      });
      setNextCursor(data.next_cursor);
    } catch (error) {
      console.error("Failed to load more DLQ entries", error);
      setStatusMessage(
        error instanceof Error ? error.message : "Failed to load more DLQ entries",
      );
    } finally {
      setLoadingMore(false);
    }
  };

  const handleReplaySelected = async () => {
    if (!canReplay || replaying || selectedCount === 0) {
      return;
    }
    const deliveryIDs = Array.from(selectedDeliveryIDs.values());
    const confirmed = window.confirm(
      `Queue replay for ${deliveryIDs.length} ${deliveryLabel(deliveryIDs.length)}?\n\n` +
        "Replay goes through the same guarded queue path (rate limits + backlog controls).",
    );
    if (!confirmed) {
      return;
    }

    setReplaying(true);
    setStatusMessage(null);
    let success = 0;
    let failed = 0;
    try {
      const summary = await replayDeliveriesBulk(deliveryIDs);
      success = summary.queued_count;
      failed = summary.failed_count;
    } catch (error) {
      if (error instanceof BulkReplayRequestError && !error.fallbackToSequential) {
        setReplaying(false);
        setStatusMessage(`Bulk replay failed: ${error.message}`);
        return;
      }
      console.error("Bulk replay request failed, falling back to sequential mode", error);
      for (const deliveryID of deliveryIDs) {
        try {
          const ok = await replayDeliveryByID(deliveryID);
          if (ok) {
            success += 1;
          } else {
            failed += 1;
          }
        } catch {
          failed += 1;
        }
      }
    }
    setReplaying(false);
    if (failed === 0) {
      setStatusMessage(`Queued replay for ${success} ${deliveryLabel(success)}.`);
      setSelectedDeliveryIDs(new Set());
      return;
    }
    setStatusMessage(
      `Replay queued for ${success}; ${failed} failed (check permissions, limits, or backlog guard).`,
    );
  };

  const handleReplayOne = async (deliveryID: string | null) => {
    if (!deliveryID || !canReplay || replaying) {
      return;
    }
    const confirmed = window.confirm(
      "Queue replay for this DLQ delivery through guarded queue path?",
    );
    if (!confirmed) {
      return;
    }
    setReplaying(true);
    try {
      const ok = await replayDeliveryByID(deliveryID);
      setStatusMessage(ok ? "Replay queued." : "Replay failed to queue.");
    } catch (error) {
      console.error("Failed to queue replay", error);
      setStatusMessage("Replay failed to queue.");
    } finally {
      setReplaying(false);
    }
  };

  const handleDiagnoseWithGrok = async (item: DLQItem) => {
    if (!item.delivery_id && !item.event_id) {
      return;
    }
    setDiagnosingStreamID(item.stream_id);
    setDiagnosisErrorsByStreamID((current) => {
      const next = { ...current };
      delete next[item.stream_id];
      return next;
    });
    try {
      const csrfToken = readBrowserCookie(CSRF_COOKIE_NAME);
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
      };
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
        }),
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        const message =
          typeof (payload as { error?: unknown }).error === "string"
            ? String((payload as { error: string }).error)
            : `Diagnosis failed (${response.status})`;
        setDiagnosisErrorsByStreamID((current) => ({
          ...current,
          [item.stream_id]: message,
        }));
        return;
      }
      setDiagnosesByStreamID((current) => ({
        ...current,
        [item.stream_id]: payload as DLQDiagnosisPayload,
      }));
    } catch (error) {
      setDiagnosisErrorsByStreamID((current) => ({
        ...current,
        [item.stream_id]:
          error instanceof Error ? error.message : "Failed to run Grok diagnostics",
      }));
    } finally {
      setDiagnosingStreamID((current) => (current === item.stream_id ? null : current));
    }
  };

  const handleExportCSV = () => {
    if (items.length === 0) {
      return;
    }
    const rows = [
      [
        "stream_id",
        "failed_at",
        "slug",
        "reason",
        "delivery_id",
        "event_id",
        "target_url",
        "source_stream",
        "source_consumer",
        "message_id",
        "error",
      ].join(","),
      ...items.map((item) =>
        [
          csvEscape(item.stream_id),
          csvEscape(item.failed_at),
          csvEscape(item.slug),
          csvEscape(item.reason),
          csvEscape(item.delivery_id),
          csvEscape(item.event_id),
          csvEscape(item.target_url),
          csvEscape(item.source_stream),
          csvEscape(item.source_consumer),
          csvEscape(item.message_id),
          csvEscape(item.error),
        ].join(","),
      ),
    ];
    const csv = rows.join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `hookguard-dlq-${new Date().toISOString().slice(0, 19)}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <AnimatePresence>
      {isOpen && (
        <div className="fixed inset-0 z-[60] flex justify-end">
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.2 }}
            className="absolute inset-0 bg-black/45 backdrop-blur-sm"
            onClick={onClose}
          />
          <motion.div
            initial={{ x: "100%" }}
            animate={{ x: 0 }}
            exit={{ x: "100%" }}
            transition={{ duration: 0.3, ease: [0.16, 1, 0.3, 1] }}
            className="relative h-full w-full max-w-3xl border-l border-slate-200 bg-slate-50 shadow-[-20px_0_60px_-15px_rgba(0,0,0,0.15)]"
          >
            <div className="absolute left-0 inset-y-0 w-px bg-gradient-to-b from-red-300 via-amber-200 to-transparent" />

            <div className="flex h-full flex-col">
              <div className="z-10 border-b border-slate-200 bg-white p-5 shadow-sm">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <div className="mb-1 inline-flex items-center gap-2 rounded-md border border-red-200 bg-red-50 px-2 py-1 text-[11px] font-semibold uppercase tracking-wide text-red-700">
                      <AlertTriangle className="h-3.5 w-3.5" />
                      DLQ Inbox
                    </div>
                    <h2 className="text-lg font-semibold text-slate-900">
                      Dead-letter triage
                    </h2>
                    <p className="text-xs text-slate-500">
                      Inspect failed deliveries, filter by reason, replay safely, export incidents.
                    </p>
                  </div>
                  <button
                    onClick={onClose}
                    className="rounded-lg border border-slate-200 bg-white p-2 text-slate-500 hover:bg-slate-100"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>

                <div className="mt-4 grid grid-cols-1 gap-2 md:grid-cols-3">
                  <label className="relative block">
                    <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
                    <input
                      value={searchInput}
                      onChange={(event) => setSearchInput(event.target.value)}
                      placeholder="Filter endpoint slug"
                      className="h-9 w-full rounded-lg border border-slate-200 bg-white pl-8 pr-3 text-xs text-slate-900 outline-none focus:border-acid-green focus:ring-2 focus:ring-acid-green/20"
                    />
                  </label>
                  <label className="relative block">
                    <Filter className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
                    <select
                      value={reasonFilter}
                      onChange={(event) => setReasonFilter(event.target.value)}
                      className="h-9 w-full appearance-none rounded-lg border border-slate-200 bg-white pl-8 pr-3 text-xs text-slate-900 outline-none focus:border-acid-green focus:ring-2 focus:ring-acid-green/20"
                    >
                      <option value="">All reasons</option>
                      {reasonOptions.map((reason) => (
                        <option key={reason} value={reason}>
                          {reason}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="inline-flex h-9 items-center gap-2 rounded-lg border border-slate-200 bg-white px-3 text-xs text-slate-700">
                    <input
                      type="checkbox"
                      checked={replayableOnly}
                      onChange={(event) => setReplayableOnly(event.target.checked)}
                      className="h-3.5 w-3.5 rounded border-slate-300 text-acid-green focus:ring-acid-green/30"
                    />
                    Replayable only
                  </label>
                </div>

                <div className="mt-3 flex flex-wrap items-center gap-2">
                  <button
                    onClick={toggleSelectAllVisible}
                    disabled={replayableVisibleItems.length === 0}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-semibold text-slate-600 hover:bg-slate-100 disabled:opacity-50"
                  >
                    {allReplayableSelected ? (
                      <CheckSquare className="h-3.5 w-3.5" />
                    ) : (
                      <Square className="h-3.5 w-3.5" />
                    )}
                    Select visible ({replayableVisibleItems.length})
                  </button>
                  <button
                    onClick={handleReplaySelected}
                    disabled={!canReplay || selectedCount === 0 || replaying}
                    title={!canReplay ? "Permission deliveries:replay is required" : undefined}
                    className="inline-flex items-center gap-1.5 rounded-md border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-xs font-semibold text-emerald-700 hover:bg-emerald-100 disabled:opacity-50"
                  >
                    {replaying ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <RotateCcw className="h-3.5 w-3.5" />
                    )}
                    Replay selected ({selectedCount})
                  </button>
                  <button
                    onClick={handleExportCSV}
                    disabled={items.length === 0}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-semibold text-slate-600 hover:bg-slate-100 disabled:opacity-50"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Export CSV
                  </button>
                </div>

                {statusMessage && (
                  <div className="mt-3 rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-700">
                    {statusMessage}
                  </div>
                )}
              </div>

              <div className="flex-1 overflow-y-auto p-4 custom-scrollbar">
                {loading ? (
                  <div className="flex h-full items-center justify-center">
                    <Loader2 className="h-7 w-7 animate-spin text-acid-green" />
                  </div>
                ) : items.length === 0 ? (
                  <div className="flex h-full flex-col items-center justify-center text-center">
                    <AlertTriangle className="mb-3 h-10 w-10 text-slate-300" />
                    <p className="text-sm font-semibold text-slate-700">DLQ is empty for this scope</p>
                    <p className="text-xs text-slate-500">
                      Try broadening filters or check another tenant scope.
                    </p>
                  </div>
                ) : (
                  <div className="space-y-2">
                    {items.map((item) => {
                      const selected =
                        item.delivery_id != null && selectedDeliveryIDs.has(item.delivery_id);
                      return (
                        <div
                          key={item.stream_id}
                          className={`rounded-xl border bg-white p-3 shadow-sm ${
                            selected ? "border-acid-green/70 ring-1 ring-acid-green/40" : "border-slate-200"
                          }`}
                        >
                          <div className="mb-1 flex items-start justify-between gap-3">
                            <div className="min-w-0">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="rounded-md border border-red-200 bg-red-50 px-1.5 py-0.5 text-[10px] font-semibold text-red-700">
                                  {item.reason}
                                </span>
                                <span className="rounded-md border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-[10px] font-semibold text-slate-500">
                                  {formatFailedAt(item.failed_at)}
                                </span>
                                {item.replayable ? (
                                  <span className="rounded-md border border-emerald-200 bg-emerald-50 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-700">
                                    replayable
                                  </span>
                                ) : (
                                  <span className="rounded-md border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-[10px] font-semibold text-slate-500">
                                    non-replayable
                                  </span>
                                )}
                              </div>
                              <p className="truncate font-mono text-xs text-slate-700">
                                {item.slug ? `/${item.slug}` : "unknown endpoint"} · {item.stream_id}
                              </p>
                              {item.error && (
                                <p className="mt-1 line-clamp-2 text-xs text-slate-600">{item.error}</p>
                              )}
                            </div>
                            <div className="flex items-center gap-1">
                              {item.replayable && item.delivery_id && (
                                <button
                                  onClick={() => toggleSelectOne(item.delivery_id)}
                                  className="rounded-md border border-slate-200 bg-white p-1.5 text-slate-600 hover:bg-slate-100"
                                  title={selected ? "Unselect" : "Select"}
                                >
                                  {selected ? (
                                    <CheckSquare className="h-4 w-4" />
                                  ) : (
                                    <Square className="h-4 w-4" />
                                  )}
                                </button>
                              )}
                              <button
                                onClick={() => handleDiagnoseWithGrok(item)}
                                disabled={
                                  (!item.delivery_id && !item.event_id) ||
                                  diagnosingStreamID === item.stream_id
                                }
                                title="Run redacted root-cause triage with xAI Grok"
                                className="inline-flex items-center gap-1 rounded-md border border-indigo-200 bg-indigo-50 px-2 py-1 text-[11px] font-semibold text-indigo-700 hover:bg-indigo-100 disabled:opacity-40"
                              >
                                {diagnosingStreamID === item.stream_id ? (
                                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                                ) : (
                                  <Sparkles className="h-3.5 w-3.5" />
                                )}
                                Diagnose with Grok
                              </button>
                              <button
                                onClick={() => handleReplayOne(item.delivery_id)}
                                disabled={!canReplay || !item.replayable || !item.delivery_id || replaying}
                                title={
                                  !canReplay
                                    ? "Permission deliveries:replay is required"
                                    : !item.replayable
                                      ? "This DLQ entry cannot be replayed"
                                      : undefined
                                }
                                className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2 py-1 text-[11px] font-semibold text-slate-700 hover:bg-slate-100 disabled:opacity-40"
                              >
                                <RotateCcw className="h-3.5 w-3.5" />
                                Replay
                              </button>
                            </div>
                          </div>
                          <div className="mt-2 grid grid-cols-1 gap-x-3 gap-y-1 text-[11px] text-slate-500 md:grid-cols-2">
                            <span>
                              delivery:{" "}
                              <span className="font-mono text-slate-700">
                                {item.delivery_id ?? "—"}
                              </span>
                            </span>
                            <span>
                              event:{" "}
                              <span className="font-mono text-slate-700">{item.event_id ?? "—"}</span>
                            </span>
                            <span>
                              source:{" "}
                              <span className="font-mono text-slate-700">
                                {item.source_stream ?? "—"}
                              </span>
                            </span>
                            <span>
                              message:{" "}
                              <span className="font-mono text-slate-700">
                                {item.message_id ?? "—"}
                              </span>
                            </span>
                          </div>
                          {diagnosisErrorsByStreamID[item.stream_id] && (
                            <div className="mt-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800">
                              {diagnosisErrorsByStreamID[item.stream_id]}
                            </div>
                          )}
                          {diagnosesByStreamID[item.stream_id] && (
                            <div className="mt-2 rounded-lg border border-indigo-200 bg-indigo-50/70 p-3 text-xs text-slate-800">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="inline-flex items-center gap-1 font-semibold text-indigo-800">
                                    <Sparkles className="h-3.5 w-3.5" />
                                    Grok Triage ({diagnosesByStreamID[item.stream_id].model})
                                  </span>
                                  <span className="rounded border border-indigo-200 bg-white px-1.5 py-0.5 text-[10px] font-semibold text-indigo-700">
                                    {diagnosesByStreamID[item.stream_id].diagnosis.category}
                                  </span>
                                  <span
                                    className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${
                                      diagnosesByStreamID[item.stream_id].diagnosis.safe_to_replay
                                        ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                                        : "border-amber-200 bg-amber-50 text-amber-700"
                                    }`}
                                  >
                                    {diagnosesByStreamID[item.stream_id].diagnosis.safe_to_replay
                                      ? "safe to replay"
                                      : "fix before replay"}
                                  </span>
                                </div>
                                <span className="text-[10px] text-slate-500">
                                  Redacted {diagnosesByStreamID[item.stream_id].redaction.headers_redacted} headers ·{" "}
                                  {diagnosesByStreamID[item.stream_id].redaction.payload_bytes_sent}B sent
                                </span>
                              </div>
                              <p className="mt-1.5 font-medium text-slate-900">
                                {diagnosesByStreamID[item.stream_id].diagnosis.summary}
                              </p>
                              <p className="mt-1 text-slate-600">
                                {diagnosesByStreamID[item.stream_id].diagnosis.root_cause}
                              </p>
                              <p className="mt-1.5 text-[11px] font-medium text-indigo-900">
                                Replay guidance: {diagnosesByStreamID[item.stream_id].diagnosis.replay_guidance}
                              </p>
                              <ol className="mt-1.5 list-decimal space-y-0.5 pl-4 text-slate-700">
                                {diagnosesByStreamID[item.stream_id].diagnosis.remediation_steps.map(
                                  (step, index) => (
                                    <li key={index}>{step}</li>
                                  ),
                                )}
                              </ol>
                            </div>
                          )}
                        </div>
                      );
                    })}
                    {nextCursor && (
                      <button
                        onClick={handleLoadMore}
                        disabled={loadingMore}
                        className="mt-1 flex w-full items-center justify-center gap-2 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                      >
                        {loadingMore ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : null}
                        {loadingMore ? "Loading..." : "Load More DLQ Entries"}
                      </button>
                    )}
                  </div>
                )}
              </div>
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
