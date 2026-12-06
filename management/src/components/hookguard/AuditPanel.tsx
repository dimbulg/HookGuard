"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  CheckCircle2,
  Download,
  Filter,
  Loader2,
  ShieldAlert,
  X,
  XCircle,
} from "lucide-react";
import type { AuditLogItem, AuditOutcome } from "./types";

interface AuditPanelProps {
  isOpen: boolean;
  onClose: () => void;
}

type AuditCursor = {
  cursor_created_at: string;
  cursor_id: string;
};

type AuditResponse = {
  items: AuditLogItem[];
  next_cursor: AuditCursor | null;
};

type AuditOutcomeFilter = "all" | AuditOutcome;

const AUDIT_PAGE_LIMIT = 100;

function normalizeAuditResponse(data: unknown): AuditResponse {
  if (!data || typeof data !== "object") {
    return { items: [], next_cursor: null };
  }
  const payload = data as { items?: unknown; next_cursor?: unknown };
  const items = Array.isArray(payload.items) ? (payload.items as AuditLogItem[]) : [];
  const cursor = payload.next_cursor;
  if (
    cursor &&
    typeof cursor === "object" &&
    typeof (cursor as { cursor_created_at?: unknown }).cursor_created_at === "string" &&
    typeof (cursor as { cursor_id?: unknown }).cursor_id === "string"
  ) {
    return {
      items,
      next_cursor: {
        cursor_created_at: (cursor as { cursor_created_at: string }).cursor_created_at,
        cursor_id: (cursor as { cursor_id: string }).cursor_id,
      },
    };
  }
  return { items, next_cursor: null };
}

function formatAuditDate(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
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

function formatMetadata(value: Record<string, unknown> | null): string {
  if (!value || typeof value !== "object" || Object.keys(value).length === 0) {
    return "";
  }
  return JSON.stringify(value, null, 2);
}

function csvEscape(value: string | null): string {
  const text = value ?? "";
  if (!text.includes('"') && !text.includes(",") && !text.includes("\n")) {
    return text;
  }
  return `"${text.replace(/"/g, '""')}"`;
}

function outcomeTone(outcome: AuditOutcome): string {
  if (outcome === "success") {
    return "border-emerald-200 bg-emerald-50 text-emerald-700";
  }
  if (outcome === "denied") {
    return "border-amber-200 bg-amber-50 text-amber-700";
  }
  return "border-red-200 bg-red-50 text-red-700";
}

function mergeAuditItems(current: AuditLogItem[], incoming: AuditLogItem[]): AuditLogItem[] {
  const byID = new Map<number, AuditLogItem>();
  for (const item of current) {
    byID.set(item.id, item);
  }
  for (const item of incoming) {
    byID.set(item.id, item);
  }
  return Array.from(byID.values()).sort((a, b) => {
    const timeDiff = Date.parse(b.created_at) - Date.parse(a.created_at);
    if (timeDiff !== 0) {
      return timeDiff;
    }
    return b.id - a.id;
  });
}

export function AuditPanel({ isOpen, onClose }: AuditPanelProps) {
  const [items, setItems] = useState<AuditLogItem[]>([]);
  const [nextCursor, setNextCursor] = useState<AuditCursor | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [outcomeFilter, setOutcomeFilter] = useState<AuditOutcomeFilter>("all");
  const [actionFilterInput, setActionFilterInput] = useState("");
  const [actionFilter, setActionFilter] = useState("");
  const [resourceTypeFilterInput, setResourceTypeFilterInput] = useState("");
  const [resourceTypeFilter, setResourceTypeFilter] = useState("");
  const [expandedMetadata, setExpandedMetadata] = useState<Set<number>>(new Set());

  useEffect(() => {
    const timer = setTimeout(() => {
      setActionFilter(actionFilterInput.trim());
    }, 250);
    return () => clearTimeout(timer);
  }, [actionFilterInput]);

  useEffect(() => {
    const timer = setTimeout(() => {
      setResourceTypeFilter(resourceTypeFilterInput.trim());
    }, 250);
    return () => clearTimeout(timer);
  }, [resourceTypeFilterInput]);

  const fetchPage = useCallback(
    async (cursor: AuditCursor | null, signal?: AbortSignal): Promise<AuditResponse> => {
      const params = new URLSearchParams();
      params.set("limit", String(AUDIT_PAGE_LIMIT));
      if (cursor) {
        params.set("cursor_created_at", cursor.cursor_created_at);
        params.set("cursor_id", cursor.cursor_id);
      }
      if (outcomeFilter !== "all") {
        params.set("outcome", outcomeFilter);
      }
      if (actionFilter) {
        params.set("action", actionFilter);
      }
      if (resourceTypeFilter) {
        params.set("resource_type", resourceTypeFilter);
      }
      const response = await fetch(`/api/audit?${params.toString()}`, {
        cache: "no-store",
        signal,
      });
      if (!response.ok) {
        const errorBody = await response.json().catch(() => ({}));
        const message =
          typeof errorBody?.error === "string"
            ? errorBody.error
            : `Failed to fetch audit entries: ${response.status}`;
        throw new Error(message);
      }
      return normalizeAuditResponse(await response.json());
    },
    [outcomeFilter, actionFilter, resourceTypeFilter],
  );

  useEffect(() => {
    if (!isOpen) {
      setItems([]);
      setNextCursor(null);
      setLoading(false);
      setLoadingMore(false);
      setStatusMessage(null);
      setOutcomeFilter("all");
      setActionFilterInput("");
      setActionFilter("");
      setResourceTypeFilterInput("");
      setResourceTypeFilter("");
      setExpandedMetadata(new Set());
      return;
    }

    const controller = new AbortController();
    setLoading(true);
    setStatusMessage(null);
    fetchPage(null, controller.signal)
      .then((payload) => {
        if (controller.signal.aborted) {
          return;
        }
        setItems(payload.items);
        setNextCursor(payload.next_cursor);
        setExpandedMetadata(new Set());
        setLoading(false);
      })
      .catch((error) => {
        if (controller.signal.aborted) {
          return;
        }
        setItems([]);
        setNextCursor(null);
        setExpandedMetadata(new Set());
        setLoading(false);
        setStatusMessage(error instanceof Error ? error.message : "Failed to fetch audit entries");
      });

    return () => controller.abort();
  }, [isOpen, fetchPage]);

  const actionHint = useMemo(() => {
    const uniqueActions = new Set<string>();
    for (const item of items) {
      uniqueActions.add(item.action);
      if (uniqueActions.size >= 6) {
        break;
      }
    }
    return Array.from(uniqueActions.values()).join(", ");
  }, [items]);

  const handleLoadMore = async () => {
    if (!nextCursor || loadingMore) {
      return;
    }
    setLoadingMore(true);
    try {
      const payload = await fetchPage(nextCursor);
      setItems((current) => mergeAuditItems(current, payload.items));
      setNextCursor(payload.next_cursor);
    } catch (error) {
      setStatusMessage(error instanceof Error ? error.message : "Failed to load older entries");
    } finally {
      setLoadingMore(false);
    }
  };

  const toggleMetadata = (id: number) => {
    setExpandedMetadata((current) => {
      const next = new Set(current);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const handleExportCSV = () => {
    if (items.length === 0) {
      return;
    }
    const rows = [
      [
        "id",
        "created_at",
        "actor_key_id",
        "actor_role",
        "action",
        "resource_type",
        "resource_id",
        "outcome",
        "metadata_json",
      ].join(","),
      ...items.map((item) =>
        [
          String(item.id),
          csvEscape(item.created_at),
          csvEscape(item.actor_key_id),
          csvEscape(item.actor_role),
          csvEscape(item.action),
          csvEscape(item.resource_type),
          csvEscape(item.resource_id),
          csvEscape(item.outcome),
          csvEscape(item.metadata ? JSON.stringify(item.metadata) : null),
        ].join(","),
      ),
    ];
    const csv = rows.join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `hookguard-audit-${new Date().toISOString().slice(0, 19)}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <AnimatePresence>
      {isOpen && (
        <div className="fixed inset-0 z-[70] flex justify-end">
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
            <div className="absolute left-0 inset-y-0 w-px bg-gradient-to-b from-sky-300 via-emerald-200 to-transparent" />

            <div className="h-full overflow-y-auto">
              <div className="sticky top-0 z-20 border-b border-slate-200 bg-white/95 backdrop-blur px-6 py-4">
                <div className="flex items-start justify-between gap-4">
                  <div>
                    <div className="inline-flex items-center gap-2 rounded-full border border-slate-200 bg-slate-100 px-2.5 py-1 text-[11px] font-semibold uppercase tracking-wide text-slate-600">
                      <ShieldAlert className="h-3.5 w-3.5" />
                      Security
                    </div>
                    <h2 className="mt-2 text-lg font-semibold text-slate-900">Audit Trail</h2>
                    <p className="mt-1 text-sm text-slate-500">
                      Immutable management actions with outcome, actor, and sanitized metadata.
                    </p>
                  </div>
                  <button
                    onClick={onClose}
                    className="rounded-lg border border-slate-200 p-2 text-slate-500 hover:bg-slate-100"
                    aria-label="Close audit trail panel"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>

                <div className="mt-4 grid gap-3 sm:grid-cols-4">
                  <label className="sm:col-span-1">
                    <span className="mb-1 block text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                      Outcome
                    </span>
                    <select
                      value={outcomeFilter}
                      onChange={(event) =>
                        setOutcomeFilter(event.target.value as AuditOutcomeFilter)
                      }
                      className="h-9 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-700 outline-none focus:border-acid-green focus:ring-4 focus:ring-acid-green/10"
                    >
                      <option value="all">All outcomes</option>
                      <option value="success">Success</option>
                      <option value="denied">Denied</option>
                      <option value="error">Error</option>
                    </select>
                  </label>
                  <label className="sm:col-span-2">
                    <span className="mb-1 block text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                      Action
                    </span>
                    <input
                      type="text"
                      value={actionFilterInput}
                      onChange={(event) => setActionFilterInput(event.target.value)}
                      placeholder={actionHint ? `e.g. ${actionHint}` : "delivery.replay"}
                      className="h-9 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-700 placeholder:text-slate-400 outline-none focus:border-acid-green focus:ring-4 focus:ring-acid-green/10"
                    />
                  </label>
                  <label className="sm:col-span-1">
                    <span className="mb-1 block text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                      Resource
                    </span>
                    <input
                      type="text"
                      value={resourceTypeFilterInput}
                      onChange={(event) => setResourceTypeFilterInput(event.target.value)}
                      placeholder="delivery"
                      className="h-9 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-700 placeholder:text-slate-400 outline-none focus:border-acid-green focus:ring-4 focus:ring-acid-green/10"
                    />
                  </label>
                </div>

                <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
                  <div className="inline-flex items-center gap-1.5 text-xs text-slate-500">
                    <Filter className="h-3.5 w-3.5" />
                    Showing {items.length} record{items.length === 1 ? "" : "s"}
                  </div>
                  <button
                    type="button"
                    onClick={handleExportCSV}
                    disabled={items.length === 0}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-semibold text-slate-700 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Export CSV
                  </button>
                </div>
              </div>

              <div className="px-6 py-5 space-y-3">
                {statusMessage && (
                  <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800">
                    {statusMessage}
                  </div>
                )}

                {loading ? (
                  <div className="space-y-2">
                    {Array.from({ length: 6 }).map((_, index) => (
                      <div key={index} className="h-16 rounded-xl bg-slate-200/70 animate-pulse" />
                    ))}
                  </div>
                ) : items.length === 0 ? (
                  <div className="rounded-xl border border-dashed border-slate-300 bg-white p-8 text-center">
                    <p className="text-sm font-medium text-slate-600">No audit entries found.</p>
                    <p className="mt-1 text-xs text-slate-500">
                      Try broader filters or wait for management actions to appear.
                    </p>
                  </div>
                ) : (
                  <div className="space-y-2">
                    {items.map((item) => {
                      const metadataText = formatMetadata(item.metadata);
                      const metadataExpanded = expandedMetadata.has(item.id);
                      return (
                        <div
                          key={item.id}
                          className="rounded-xl border border-slate-200 bg-white p-3 shadow-sm"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-mono text-xs font-semibold text-slate-700">
                                {item.action}
                              </span>
                              <span
                                className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-semibold ${outcomeTone(item.outcome)}`}
                              >
                                {item.outcome === "success" ? (
                                  <CheckCircle2 className="h-3 w-3" />
                                ) : item.outcome === "denied" ? (
                                  <XCircle className="h-3 w-3" />
                                ) : (
                                  <ShieldAlert className="h-3 w-3" />
                                )}
                                {item.outcome}
                              </span>
                            </div>
                            <span className="text-xs text-slate-500">
                              {formatAuditDate(item.created_at)}
                            </span>
                          </div>

                          <div className="mt-2 grid gap-1 text-xs text-slate-600 sm:grid-cols-2">
                            <span>
                              actor:{" "}
                              <span className="font-mono text-[11px] text-slate-700">
                                {item.actor_key_id ?? "unknown"} ({item.actor_role ?? "n/a"})
                              </span>
                            </span>
                            <span>
                              resource:{" "}
                              <span className="font-mono text-[11px] text-slate-700">
                                {item.resource_type}
                                {item.resource_id ? `/${item.resource_id}` : ""}
                              </span>
                            </span>
                          </div>

                          {metadataText && (
                            <div className="mt-2">
                              <button
                                type="button"
                                onClick={() => toggleMetadata(item.id)}
                                className="text-xs font-semibold text-slate-600 underline decoration-dotted underline-offset-4 hover:text-slate-900"
                              >
                                {metadataExpanded ? "Hide metadata" : "Show metadata"}
                              </button>
                              {metadataExpanded && (
                                <pre className="mt-2 max-h-52 overflow-auto rounded-lg bg-slate-900 p-3 text-[11px] leading-5 text-slate-100">
                                  {metadataText}
                                </pre>
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}

                {nextCursor && (
                  <div className="pt-2">
                    <button
                      type="button"
                      onClick={handleLoadMore}
                      disabled={loadingMore}
                      className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-white px-3 py-2 text-sm text-slate-700 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-60"
                    >
                      {loadingMore ? (
                        <>
                          <Loader2 className="h-4 w-4 animate-spin" />
                          Loading...
                        </>
                      ) : (
                        "Load older entries"
                      )}
                    </button>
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
