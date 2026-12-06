"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { Download, Loader2, RefreshCw } from "lucide-react";
import { ConsoleShell } from "@/components/console/ConsoleShell";
import { useAuthContext } from "@/components/console/useAuthContext";
import type { AuditLogItem, AuditOutcome } from "@/components/hookguard/types";

type AuditCursor = {
  cursor_created_at: string;
  cursor_id: string;
};

type AuditResponse = {
  items: AuditLogItem[];
  next_cursor: AuditCursor | null;
};

const PAGE_LIMIT = 120;

function parseAuditResponse(raw: unknown): AuditResponse {
  if (!raw || typeof raw !== "object") {
    return { items: [], next_cursor: null };
  }
  const payload = raw as { items?: unknown; next_cursor?: unknown };
  const nextRaw = payload.next_cursor;
  const nextCursor =
    nextRaw &&
    typeof nextRaw === "object" &&
    typeof (nextRaw as { cursor_created_at?: unknown }).cursor_created_at === "string" &&
    typeof (nextRaw as { cursor_id?: unknown }).cursor_id === "string"
      ? {
          cursor_created_at: String((nextRaw as { cursor_created_at: string }).cursor_created_at),
          cursor_id: String((nextRaw as { cursor_id: string }).cursor_id),
        }
      : null;

  return {
    items: Array.isArray(payload.items) ? (payload.items as AuditLogItem[]) : [],
    next_cursor: nextCursor,
  };
}

function formatTimestamp(value: string): string {
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return "-";
  }
  return parsed.toLocaleString();
}

function csvEscape(value: string | null): string {
  const text = value ?? "";
  if (!text.includes(",") && !text.includes("\n") && !text.includes('"')) {
    return text;
  }
  return `"${text.replace(/"/g, '""')}"`;
}

function outcomeClass(outcome: AuditOutcome): string {
  if (outcome === "success") {
    return "border-emerald-300/30 bg-emerald-300/10 text-emerald-200";
  }
  if (outcome === "denied") {
    return "border-amber-300/30 bg-amber-300/10 text-amber-100";
  }
  return "border-rose-300/30 bg-rose-300/10 text-rose-200";
}

export function AuditTrailPage() {
  const auth = useAuthContext();

  const [items, setItems] = useState<AuditLogItem[]>([]);
  const [nextCursor, setNextCursor] = useState<AuditCursor | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const [outcomeFilter, setOutcomeFilter] = useState<"all" | AuditOutcome>("all");
  const [actionFilter, setActionFilter] = useState("");
  const [resourceTypeFilter, setResourceTypeFilter] = useState("");
  const [reloadToken, setReloadToken] = useState(0);

  const [expandedIDs, setExpandedIDs] = useState<Set<number>>(new Set());

  const canReadAudit = auth.permissions.includes("audit:read");

  const fetchPage = useCallback(
    async (cursor: AuditCursor | null): Promise<AuditResponse> => {
      const params = new URLSearchParams();
      params.set("limit", String(PAGE_LIMIT));
      if (outcomeFilter !== "all") {
        params.set("outcome", outcomeFilter);
      }
      if (actionFilter.trim()) {
        params.set("action", actionFilter.trim());
      }
      if (resourceTypeFilter.trim()) {
        params.set("resource_type", resourceTypeFilter.trim());
      }
      if (cursor) {
        params.set("cursor_created_at", cursor.cursor_created_at);
        params.set("cursor_id", cursor.cursor_id);
      }

      const response = await fetch(`/api/audit?${params.toString()}`, { cache: "no-store" });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(
          typeof payload?.error === "string"
            ? payload.error
            : `Failed to fetch audit log (${response.status})`,
        );
      }
      return parseAuditResponse(payload);
    },
    [actionFilter, outcomeFilter, resourceTypeFilter],
  );

  useEffect(() => {
    if (!canReadAudit || auth.loading) {
      setItems([]);
      setNextCursor(null);
      return;
    }

    let active = true;
    setLoading(true);
    setErrorMessage(null);

    fetchPage(null)
      .then((response) => {
        if (!active) {
          return;
        }
        setItems(response.items);
        setNextCursor(response.next_cursor);
        setExpandedIDs(new Set());
      })
      .catch((error) => {
        if (!active) {
          return;
        }
        setItems([]);
        setNextCursor(null);
        setErrorMessage(error instanceof Error ? error.message : "Failed to fetch audit log");
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });

    return () => {
      active = false;
    };
  }, [auth.loading, canReadAudit, fetchPage, reloadToken]);

  const loadMore = async () => {
    if (!nextCursor || loadingMore) {
      return;
    }
    setLoadingMore(true);
    try {
      const response = await fetchPage(nextCursor);
      setItems((current) => {
        const byID = new Map(current.map((item) => [item.id, item]));
        for (const item of response.items) {
          byID.set(item.id, item);
        }
        return Array.from(byID.values()).sort((left, right) => {
          const leftTime = Date.parse(left.created_at);
          const rightTime = Date.parse(right.created_at);
          if (leftTime !== rightTime) {
            return rightTime - leftTime;
          }
          return right.id - left.id;
        });
      });
      setNextCursor(response.next_cursor);
    } catch (error) {
      setErrorMessage(error instanceof Error ? error.message : "Failed to load more audit rows");
    } finally {
      setLoadingMore(false);
    }
  };

  const toggleExpanded = (id: number) => {
    setExpandedIDs((current) => {
      const next = new Set(current);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const exportCSV = () => {
    const header = [
      "id",
      "created_at",
      "outcome",
      "action",
      "resource_type",
      "resource_id",
      "actor_key_id",
      "actor_role",
      "metadata",
    ];
    const lines = [header.join(",")];
    for (const item of items) {
      lines.push([
        String(item.id),
        csvEscape(item.created_at),
        csvEscape(item.outcome),
        csvEscape(item.action),
        csvEscape(item.resource_type),
        csvEscape(item.resource_id),
        csvEscape(item.actor_key_id),
        csvEscape(item.actor_role),
        csvEscape(item.metadata ? JSON.stringify(item.metadata) : null),
      ].join(","));
    }
    const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `hookguard-audit-${Date.now()}.csv`;
    anchor.click();
    URL.revokeObjectURL(url);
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
          Loading audit trail...
        </div>
      </div>
    );
  }

  return (
    <ConsoleShell
      title="Audit Trail"
      subtitle="Immutable management actions with server-side filters and cursor pagination"
      organizationId={auth.organizationId}
      rightSlot={rightSlot}
    >
      {!canReadAudit ? (
        <section className="rounded-xl border border-amber-300/30 bg-amber-400/10 px-4 py-3 text-sm text-amber-100">
          Missing permission `audit:read`.
        </section>
      ) : null}

      {canReadAudit ? (
        <section className="rounded-xl border border-white/10 bg-slate-900/55 p-4">
          <div className="mb-4 grid gap-2 md:grid-cols-3">
            <select
              value={outcomeFilter}
              onChange={(event) => setOutcomeFilter(event.target.value as "all" | AuditOutcome)}
              className="h-9 rounded-md border border-white/15 bg-slate-950/60 px-2 text-sm text-slate-200 outline-none ring-emerald-300/40 focus:ring"
              aria-label="Outcome filter"
            >
              <option value="all">All outcomes</option>
              <option value="success">success</option>
              <option value="denied">denied</option>
              <option value="error">error</option>
            </select>
            <input
              value={actionFilter}
              onChange={(event) => setActionFilter(event.target.value)}
              placeholder="Filter action"
              className="h-9 rounded-md border border-white/15 bg-slate-950/60 px-2 text-sm text-slate-200 outline-none ring-emerald-300/40 placeholder:text-slate-500 focus:ring"
            />
            <input
              value={resourceTypeFilter}
              onChange={(event) => setResourceTypeFilter(event.target.value)}
              placeholder="Filter resource type"
              className="h-9 rounded-md border border-white/15 bg-slate-950/60 px-2 text-sm text-slate-200 outline-none ring-emerald-300/40 placeholder:text-slate-500 focus:ring"
            />
          </div>

          {errorMessage ? (
            <div className="mb-3 rounded border border-rose-300/30 bg-rose-400/10 px-3 py-2 text-xs text-rose-200">
              {errorMessage}
            </div>
          ) : null}

          <div className="overflow-x-auto rounded-md border border-white/10">
            <table className="min-w-full text-sm">
              <thead>
                <tr className="border-b border-white/10 bg-slate-950/70 text-left text-xs uppercase tracking-wide text-slate-400">
                  <th className="px-2 py-2">Time</th>
                  <th className="px-2 py-2">Outcome</th>
                  <th className="px-2 py-2">Action</th>
                  <th className="px-2 py-2">Resource</th>
                  <th className="px-2 py-2">Actor</th>
                  <th className="px-2 py-2">Metadata</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => {
                  const expanded = expandedIDs.has(item.id);
                  return (
                    <tr key={item.id} className="border-b border-white/5 hover:bg-white/[0.04]">
                      <td className="px-2 py-2 text-xs text-slate-300">{formatTimestamp(item.created_at)}</td>
                      <td className="px-2 py-2 text-xs">
                        <span className={`rounded border px-1.5 py-0.5 ${outcomeClass(item.outcome)}`}>
                          {item.outcome}
                        </span>
                      </td>
                      <td className="px-2 py-2 font-mono text-xs text-slate-200">{item.action}</td>
                      <td className="px-2 py-2 text-xs text-slate-300">
                        {item.resource_type}
                        {item.resource_id ? (
                          <p className="font-mono text-[11px] text-slate-500">{item.resource_id}</p>
                        ) : null}
                      </td>
                      <td className="px-2 py-2 text-xs text-slate-300">
                        <p className="font-mono">{item.actor_key_id ?? "unknown"}</p>
                        <p className="text-[11px] text-slate-500">{item.actor_role ?? "-"}</p>
                      </td>
                      <td className="px-2 py-2 text-xs text-slate-300">
                        {item.metadata ? (
                          <button
                            type="button"
                            onClick={() => toggleExpanded(item.id)}
                            className="rounded border border-white/15 bg-white/5 px-2 py-1 text-[11px] text-slate-200 hover:bg-white/10"
                          >
                            {expanded ? "Hide" : "Show"} metadata
                          </button>
                        ) : (
                          <span className="text-slate-500">-</span>
                        )}
                        {expanded && item.metadata ? (
                          <pre className="mt-2 max-h-36 overflow-auto rounded bg-black/40 p-2 font-mono text-[11px] text-slate-200">
                            {JSON.stringify(item.metadata, null, 2)}
                          </pre>
                        ) : null}
                      </td>
                    </tr>
                  );
                })}
                {!loading && items.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-3 py-8 text-center text-sm text-slate-400">
                      No audit entries found for selected filters.
                    </td>
                  </tr>
                ) : null}
              </tbody>
            </table>
          </div>

          <div className="mt-3 flex items-center justify-between">
            <div className="text-xs text-slate-500">
              {loading ? "Loading..." : `Loaded ${items.length} audit entries`}
            </div>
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
      ) : null}
    </ConsoleShell>
  );
}
