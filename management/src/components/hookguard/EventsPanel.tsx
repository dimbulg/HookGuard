"use client";

import { useCallback, useEffect, useMemo, useState, type MouseEvent, type ReactNode } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  Check,
  ChevronDown,
  ChevronRight,
  Clock,
  Code,
  Copy,
  Download,
  ExternalLink,
  FileText,
  Loader2,
  RotateCcw,
  Search,
  X,
} from "lucide-react";
import type { Delivery, Endpoint, WebhookEvent } from "./types";
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME, readBrowserCookie } from "@/lib/csrf";

interface EventsPanelProps {
  isOpen: boolean;
  canTriggerTest: boolean;
  canReplay: boolean;
  endpoint: Endpoint | null;
  onClose: () => void;
}

type EventsCursor = {
  cursor_created_at: string;
  cursor_event_id: string;
};

type EventsResponse = {
  items: WebhookEvent[];
  next_cursor: EventsCursor | null;
};

type EventStatusFilter = "all" | "failed" | "pending" | "successful" | "manual";

const EVENTS_PAGE_LIMIT = 20;
const INGRESS_BASE_URL = process.env.NEXT_PUBLIC_INGRESS_URL ?? "";

function normalizeEventsResponse(data: unknown): EventsResponse {
  if (Array.isArray(data)) {
    return { items: data as WebhookEvent[], next_cursor: null };
  }
  if (
    data &&
    typeof data === "object" &&
    Array.isArray((data as { items?: unknown[] }).items)
  ) {
    const nextCursorRaw = (data as { next_cursor?: unknown }).next_cursor;
    const nextCursor =
      nextCursorRaw &&
      typeof nextCursorRaw === "object" &&
      typeof (nextCursorRaw as { cursor_created_at?: unknown }).cursor_created_at === "string" &&
      typeof (nextCursorRaw as { cursor_event_id?: unknown }).cursor_event_id === "string"
        ? {
            cursor_created_at: (nextCursorRaw as { cursor_created_at: string }).cursor_created_at,
            cursor_event_id: (nextCursorRaw as { cursor_event_id: string }).cursor_event_id,
          }
        : null;
    return {
      items: (data as { items: WebhookEvent[] }).items,
      next_cursor: nextCursor,
    };
  }
  return { items: [], next_cursor: null };
}

function mergeUniqueEvents(current: WebhookEvent[], incoming: WebhookEvent[]): WebhookEvent[] {
  const byId = new Map<string, WebhookEvent>();
  for (const event of current) {
    byId.set(event.id, event);
  }
  for (const event of incoming) {
    byId.set(event.id, event);
  }
  return Array.from(byId.values()).sort((a, b) => {
    const timeDiff = Date.parse(b.created_at) - Date.parse(a.created_at);
    if (timeDiff !== 0) {
      return timeDiff;
    }
    return b.id.localeCompare(a.id);
  });
}

function eventMatchesSearch(event: WebhookEvent, query: string): boolean {
  const normalized = query.trim().toLowerCase();
  if (!normalized) {
    return true;
  }
  if (event.id.toLowerCase().includes(normalized)) {
    return true;
  }
  if (event.http_method.toLowerCase().includes(normalized)) {
    return true;
  }
  if (event.deliveries.some((delivery) => delivery.id.toLowerCase().includes(normalized))) {
    return true;
  }
  for (const [name, values] of Object.entries(event.headers)) {
    if (name.toLowerCase().includes(normalized)) {
      return true;
    }
    if (values.some((value) => value.toLowerCase().includes(normalized))) {
      return true;
    }
  }
  return false;
}

export function EventsPanel({
  isOpen,
  canTriggerTest,
  canReplay,
  endpoint,
  onClose,
}: EventsPanelProps) {
  const [events, setEvents] = useState<WebhookEvent[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [triggeringTest, setTriggeringTest] = useState(false);
  const [copiedWebhook, setCopiedWebhook] = useState(false);
  const [nextCursor, setNextCursor] = useState<EventsCursor | null>(null);
  const [statusFilter, setStatusFilter] = useState<EventStatusFilter>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [actionMessage, setActionMessage] = useState<string | null>(null);

  const fetchEventsPage = useCallback(async (
    endpointId: string,
    cursor: EventsCursor | null,
    signal?: AbortSignal,
  ): Promise<EventsResponse> => {
    const params = new URLSearchParams();
    params.set("limit", String(EVENTS_PAGE_LIMIT));
    params.set("status", statusFilter);
    if (cursor) {
      params.set("cursor_created_at", cursor.cursor_created_at);
      params.set("cursor_event_id", cursor.cursor_event_id);
    }
    const response = await fetch(`/api/endpoints/${endpointId}/events?${params.toString()}`, {
      signal,
    });
    if (!response.ok) {
      throw new Error(`Failed to fetch events: ${response.status}`);
    }
    return normalizeEventsResponse(await response.json());
  }, [statusFilter]);

  useEffect(() => {
    if (!isOpen || !endpoint) {
      setEvents([]);
      setNextCursor(null);
      setLoading(false);
      setLoadingMore(false);
      setTriggeringTest(false);
      setCopiedWebhook(false);
      setStatusFilter("all");
      setSearchQuery("");
      setActionMessage(null);
      return;
    }

    const controller = new AbortController();
    setLoading(true);
    setActionMessage(null);
    fetchEventsPage(endpoint.id, null, controller.signal)
      .then((data) => {
        if (controller.signal.aborted) return;
        setEvents(data.items);
        setNextCursor(data.next_cursor);
        setLoading(false);
      })
      .catch((error) => {
        if (controller.signal.aborted) return;
        console.error("Failed to fetch events", error);
        setEvents([]);
        setNextCursor(null);
        setLoading(false);
      });
    return () => controller.abort();
  }, [isOpen, endpoint, fetchEventsPage]);

  const visibleEvents = useMemo(() => {
    return events.filter((event) => eventMatchesSearch(event, searchQuery));
  }, [events, searchQuery]);

  const webhookUrl = useMemo(() => {
    if (!endpoint) {
      return "";
    }
    const normalizedBase = INGRESS_BASE_URL.trim().replace(/\/+$/, "");
    if (!normalizedBase) {
      return `/i/${endpoint.slug}`;
    }
    return `${normalizedBase}/i/${endpoint.slug}`;
  }, [endpoint]);

  const handleCopyWebhookUrl = () => {
    if (!webhookUrl) {
      return;
    }
    Promise.resolve(navigator.clipboard.writeText(webhookUrl))
      .then(() => {
        setCopiedWebhook(true);
        setTimeout(() => setCopiedWebhook(false), 1800);
      })
      .catch((error) => {
        console.error("Failed to copy webhook URL", error);
      });
  };

  const handleTriggerTest = async () => {
    if (!endpoint || !canTriggerTest || triggeringTest) {
      return;
    }
    const confirmed = window.confirm(
      "Send synthetic test delivery for this endpoint?\n\nThe event goes through the same queue/retry pipeline as production traffic.",
    );
    if (!confirmed) {
      return;
    }

    setTriggeringTest(true);
    setActionMessage(null);
    try {
      const csrfToken = readBrowserCookie(CSRF_COOKIE_NAME);
      const headers: Record<string, string> = {};
      if (csrfToken) {
        headers[CSRF_HEADER_NAME] = csrfToken;
      }
      const response = await fetch(`/api/endpoints/${endpoint.id}/test-delivery`, {
        method: "POST",
        headers,
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        const errorMessage =
          typeof payload?.error === "string"
            ? payload.error
            : `Failed to queue test delivery (${response.status})`;
        setActionMessage(errorMessage);
        return;
      }

      const statusText =
        typeof payload?.status === "string" && payload.status.length > 0
          ? payload.status
          : "QUEUED";
      const detail =
        typeof payload?.message === "string"
          ? payload.message
          : "Test delivery accepted.";
      setActionMessage(`${detail} (${statusText})`);

      try {
        const refreshed = await fetchEventsPage(endpoint.id, null);
        setEvents(refreshed.items);
        setNextCursor(refreshed.next_cursor);
      } catch (error) {
        console.error("Failed to refresh events after test delivery", error);
      }
    } catch (error) {
      console.error("Failed to trigger endpoint test delivery", error);
      setActionMessage("Failed to queue test delivery.");
    } finally {
      setTriggeringTest(false);
    }
  };

  const handleLoadMore = async () => {
    if (!endpoint || !nextCursor || loadingMore) {
      return;
    }
    setLoadingMore(true);
    try {
      const data = await fetchEventsPage(endpoint.id, nextCursor);
      setEvents((current) => mergeUniqueEvents(current, data.items));
      setNextCursor(data.next_cursor);
    } catch (error) {
      console.error("Failed to load more events", error);
    } finally {
      setLoadingMore(false);
    }
  };

  return (
    <AnimatePresence>
      {isOpen && endpoint && (
        <div className="fixed inset-0 z-50 flex justify-end">
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.2 }}
            className="absolute inset-0 bg-black/50 backdrop-blur-sm"
            onClick={onClose}
          />

          <motion.div
            initial={{ x: "100%" }}
            animate={{ x: 0 }}
            exit={{ x: "100%" }}
            transition={{ duration: 0.35, ease: [0.16, 1, 0.3, 1] }}
            className="relative flex h-full w-full max-w-2xl flex-col border-l border-slate-200 bg-slate-50 shadow-[-20px_0_60px_-15px_rgba(0,0,0,0.1)]"
          >
            <div className="absolute left-0 inset-y-0 w-px bg-gradient-to-b from-acid-green/60 via-acid-pink/20 to-transparent" />

            <div className="z-10 flex-shrink-0 border-b border-slate-200 bg-white p-6 shadow-sm">
              <div className="flex items-start justify-between">
                <div className="min-w-0 flex-1">
                  <div className="mb-2 flex items-center gap-3">
                    <span className="font-mono text-lg font-bold text-slate-900">
                      /{endpoint.slug}
                    </span>
                    <span
                      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold uppercase tracking-wide ${
                        endpoint.is_active
                          ? "border-acid-green/30 bg-acid-green/10 text-slate-900"
                          : "border-slate-200 bg-slate-100 text-slate-500"
                      }`}
                    >
                      {endpoint.is_active ? "Active" : "Inactive"}
                    </span>
                  </div>
                  <div className="flex items-center gap-2 truncate text-sm text-slate-500">
                    <ExternalLink className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                    <span className="truncate">{endpoint.target_url}</span>
                  </div>
                </div>
                <button
                  onClick={onClose}
                  className="ml-4 shrink-0 rounded-lg border border-transparent p-2 transition-colors hover:border-slate-200 hover:bg-slate-100"
                >
                  <X className="h-4 w-4 text-slate-400" />
                </button>
              </div>

              <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
                <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2">
                  <p className="text-[10px] font-bold uppercase tracking-wide text-slate-500">
                    Webhook URL
                  </p>
                  <div className="mt-1.5 flex items-center gap-2">
                    <code className="flex-1 truncate rounded bg-white px-2 py-1 font-mono text-[11px] text-slate-700">
                      {webhookUrl}
                    </code>
                    <button
                      onClick={handleCopyWebhookUrl}
                      className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2 py-1 text-[11px] font-semibold text-slate-700 hover:bg-slate-100"
                      title="Copy webhook URL"
                    >
                      {copiedWebhook ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                      {copiedWebhook ? "Copied" : "Copy"}
                    </button>
                  </div>
                </div>
                <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2">
                  <p className="text-[10px] font-bold uppercase tracking-wide text-slate-500">
                    Ingress Policies
                  </p>
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    {endpoint.hmac_enabled && (
                      <span className="rounded-md border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-semibold text-slate-700">
                        HMAC
                        {endpoint.ingress_signature_header ? `: ${endpoint.ingress_signature_header}` : ""}
                      </span>
                    )}
                    {endpoint.ingress_ip_allowlist.length > 0 && (
                      <span className="rounded-md border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-semibold text-slate-700">
                        IP allowlist: {endpoint.ingress_ip_allowlist.length}
                      </span>
                    )}
                    {endpoint.ingress_content_type_allowlist.length > 0 && (
                      <span className="rounded-md border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-semibold text-slate-700">
                        Content-Type: {endpoint.ingress_content_type_allowlist.length}
                      </span>
                    )}
                    {(endpoint.ingress_method_allowlist?.length ?? 0) > 0 && (
                      <span className="rounded-md border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-semibold text-slate-700">
                        Methods: {endpoint.ingress_method_allowlist?.join(", ")}
                      </span>
                    )}
                    {endpoint.ingress_max_payload_bytes != null && (
                      <span className="rounded-md border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-semibold text-slate-700">
                        Max payload: {formatBytes(endpoint.ingress_max_payload_bytes)}
                      </span>
                    )}
                    {endpoint.ingress_rate_limit_rps != null && endpoint.ingress_rate_limit_rps > 0 && (
                      <span className="rounded-md border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-semibold text-slate-700">
                        Rate limit: {endpoint.ingress_rate_limit_rps} RPS
                      </span>
                    )}
                    {(endpoint.delivery_circuit_breaker_threshold ?? 0) > 0 && (
                      <span className="rounded-md border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-semibold text-slate-700">
                        Circuit breaker: {endpoint.delivery_circuit_breaker_threshold} fails / {(endpoint.delivery_circuit_breaker_open_seconds ?? 60)}s
                      </span>
                    )}
                    {!endpoint.hmac_enabled &&
                      endpoint.ingress_ip_allowlist.length === 0 &&
                      endpoint.ingress_content_type_allowlist.length === 0 &&
                      (endpoint.ingress_method_allowlist?.length ?? 0) === 0 &&
                      endpoint.ingress_max_payload_bytes == null &&
                      (endpoint.ingress_rate_limit_rps == null || endpoint.ingress_rate_limit_rps <= 0) &&
                      (endpoint.delivery_circuit_breaker_threshold == null || endpoint.delivery_circuit_breaker_threshold <= 0) && (
                        <span className="rounded-md border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-semibold text-slate-500">
                          No endpoint policies configured
                        </span>
                      )}
                  </div>
                </div>
              </div>

              <div className="mt-4 flex flex-wrap items-center gap-6 border-t border-slate-200 pt-4">
                <div>
                  <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                    Events (loaded / visible)
                  </span>
                  <p className="text-lg font-bold text-slate-900">
                    {events.length} / {visibleEvents.length}
                  </p>
                </div>
                <div>
                  <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                    Success Rate
                  </span>
                  <p className="text-lg font-bold text-emerald-600">
                    {calculateSuccessRate(visibleEvents)}
                  </p>
                </div>
                <div>
                  <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                    Avg. Response
                  </span>
                  <p className="text-lg font-bold text-slate-900">
                    {calculateAvgResponse(visibleEvents)}
                  </p>
                </div>
                <div className="ml-auto flex flex-wrap items-center justify-end gap-2">
                  {!canTriggerTest && (
                    <div className="rounded-md border border-amber-200 bg-amber-50 px-2.5 py-1 text-[11px] font-semibold text-amber-700">
                      Test delivery disabled by permissions
                    </div>
                  )}
                  {!canReplay && (
                    <div className="rounded-md border border-amber-200 bg-amber-50 px-2.5 py-1 text-[11px] font-semibold text-amber-700">
                      Replay disabled by permissions
                    </div>
                  )}
                  <button
                    onClick={handleTriggerTest}
                    disabled={!canTriggerTest || triggeringTest}
                    title={
                      !canTriggerTest
                        ? "Permission endpoints:write is required to send test delivery"
                        : undefined
                    }
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-semibold text-slate-700 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    {triggeringTest ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : null}
                    {triggeringTest ? "Sending..." : "Send Test Event"}
                  </button>
                </div>
              </div>

              <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-[1fr_auto]">
                <label className="relative block">
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
                  <input
                    value={searchQuery}
                    onChange={(event) => setSearchQuery(event.target.value)}
                    placeholder="Search event id / delivery id / headers"
                    className="h-9 w-full rounded-lg border border-slate-200 bg-white pl-8 pr-3 text-xs text-slate-900 outline-none focus:border-acid-green focus:ring-2 focus:ring-acid-green/20"
                  />
                </label>
                <select
                  value={statusFilter}
                  onChange={(event) => setStatusFilter(event.target.value as EventStatusFilter)}
                  className="h-9 rounded-lg border border-slate-200 bg-white px-3 text-xs text-slate-900 outline-none focus:border-acid-green focus:ring-2 focus:ring-acid-green/20"
                >
                  <option value="all">All statuses</option>
                  <option value="failed">Failed</option>
                  <option value="pending">Pending / Retry</option>
                  <option value="successful">Only successful</option>
                  <option value="manual">Manual replay attempts</option>
                </select>
              </div>

              {actionMessage && (
                <div className="mt-3 rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-700">
                  {actionMessage}
                </div>
              )}
            </div>

            <div className="flex-1 overflow-y-auto custom-scrollbar">
              {loading ? (
                <div className="flex h-full items-center justify-center">
                  <Loader2 className="h-8 w-8 animate-spin text-acid-green" />
                </div>
              ) : events.length === 0 ? (
                <div className="flex h-full flex-col items-center justify-center px-6 text-center">
                  <Clock className="mb-4 h-10 w-10 text-slate-300" />
                  <p className="mb-1 text-lg font-bold text-slate-900">No events yet</p>
                  <p className="text-sm text-slate-500">
                    Events will appear here once webhooks are received.
                  </p>
                </div>
              ) : visibleEvents.length === 0 ? (
                <div className="flex h-full flex-col items-center justify-center px-6 text-center">
                  <Search className="mb-4 h-10 w-10 text-slate-300" />
                  <p className="mb-1 text-lg font-bold text-slate-900">
                    No events match current filters
                  </p>
                  <p className="text-sm text-slate-500">
                    Adjust status/search filters or load older pages.
                  </p>
                </div>
              ) : (
                <div className="space-y-2 p-4">
                  {visibleEvents.map((event, index) => (
                    <EventItem
                      key={event.id}
                      event={event}
                      index={index}
                      canReplay={canReplay}
                      onReplayResult={setActionMessage}
                    />
                  ))}
                  {nextCursor && (
                    <div className="pt-2">
                      <button
                        onClick={handleLoadMore}
                        disabled={loadingMore}
                        className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-bold text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                      >
                        {loadingMore ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : null}
                        {loadingMore ? "Loading..." : "Load More Events"}
                      </button>
                    </div>
                  )}
                </div>
              )}
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}

function EventItem({
  event,
  index,
  canReplay,
  onReplayResult,
}: {
  event: WebhookEvent;
  index: number;
  canReplay: boolean;
  onReplayResult: (message: string) => void;
}) {
  const [expanded, setExpanded] = useState(index === 0);

  const date = new Date(event.created_at);
  const timeStr = date.toLocaleTimeString("en-US", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
  const dateStr = date.toLocaleDateString("en-US", {
    month: "short",
    day: "numeric",
  });

  const hasFailure = event.deliveries.some((delivery) => delivery.status === "FAILED");
  const hasPending = event.deliveries.some(
    (delivery) =>
      delivery.status === "PENDING" ||
      delivery.status === "PENDING_RETRY" ||
      delivery.status === "RETRY_IN_PROGRESS",
  );

  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.3, delay: index * 0.03 }}
      className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm"
    >
      <button
        onClick={() => setExpanded(!expanded)}
        className="flex w-full items-center gap-3 p-4 text-left transition-colors hover:bg-slate-50"
      >
        <div className="shrink-0">
          {expanded ? (
            <ChevronDown className="h-4 w-4 text-slate-500" />
          ) : (
            <ChevronRight className="h-4 w-4 text-slate-500" />
          )}
        </div>

        <span className="shrink-0 rounded-md border border-acid-green/35 bg-acid-green/15 px-2 py-0.5 font-mono text-xs text-slate-900">
          {event.http_method}
        </span>

        <div className="shrink-0">
          <div
            className={`h-2 w-2 rounded-full ${
              hasFailure
                ? "bg-red-400 shadow-[0_0_6px_rgba(248,113,113,0.5)]"
                : hasPending
                  ? "bg-amber-400 shadow-[0_0_6px_rgba(251,191,36,0.5)]"
                  : "bg-emerald-400 shadow-[0_0_6px_rgba(52,211,153,0.5)]"
            }`}
          />
        </div>

        <div className="flex min-w-0 flex-1 items-center gap-3">
          <span className="truncate text-sm text-slate-600">{formatBytes(event.payload_size_bytes)}</span>
          <span className="text-xs text-slate-600">|</span>
          <span className="text-xs text-slate-500">
            {event.deliveries.length} deliver{event.deliveries.length === 1 ? "y" : "ies"}
          </span>
        </div>

        <div className="shrink-0 text-right">
          <span className="text-xs text-slate-500">
            {dateStr} {timeStr}
          </span>
        </div>
      </button>

      <AnimatePresence>
        {expanded && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: "auto", opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ duration: 0.25, ease: [0.16, 1, 0.3, 1] }}
            className="overflow-hidden"
          >
            <div className="space-y-3 border-t border-slate-100 bg-white px-4 pb-4 pt-3">
              {event.payload_text !== null && (
                <PayloadViewer
                  label="Request Payload"
                  content={event.payload_text}
                  encoding={event.payload_encoding}
                  truncated={Boolean(event.payload_truncated)}
                  rawSizeBytes={event.payload_size_bytes}
                  downloadUrl={`/api/events/${event.id}/payload`}
                  icon={<Code className="h-3.5 w-3.5" />}
                />
              )}

              {event.headers && Object.keys(event.headers).length > 0 && (
                <HeadersViewer headers={event.headers} />
              )}

              {event.deliveries.map((delivery) => (
                <DeliveryItem
                  key={delivery.id}
                  delivery={delivery}
                  canReplay={canReplay}
                  onReplayResult={onReplayResult}
                />
              ))}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </motion.div>
  );
}

function PayloadViewer({
  label,
  content,
  encoding = "utf8",
  truncated = false,
  rawSizeBytes,
  downloadUrl,
  icon,
}: {
  label: string;
  content: string;
  encoding?: "utf8" | "base64" | "unavailable";
  truncated?: boolean;
  rawSizeBytes?: number;
  downloadUrl?: string;
  icon: ReactNode;
}) {
  const [collapsed, setCollapsed] = useState(true);
  const maxPreviewLen = 500;
  const isLong = content.length > maxPreviewLen;
  const displayed = collapsed && isLong ? `${content.slice(0, maxPreviewLen)}…` : content;

  let formatted = displayed;
  if (encoding === "utf8") {
    try {
      const parsed = JSON.parse(content);
      const pretty = JSON.stringify(parsed, null, 2);
      formatted = collapsed && isLong ? `${pretty.slice(0, maxPreviewLen)}…` : pretty;
    } catch {
      // payload is not JSON
    }
  }

  return (
    <div className="overflow-hidden rounded-lg border border-slate-200 bg-slate-50">
      <div className="flex items-center gap-2 border-b border-slate-200 bg-white px-3 py-2">
        <span className="text-slate-500">{icon}</span>
        <span className="text-xs font-bold text-slate-700">{label}</span>
        {encoding !== "utf8" && (
          <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[10px] font-semibold uppercase text-slate-500">
            {encoding}
          </span>
        )}
        {truncated && (
          <span className="rounded-full bg-amber-100 px-2 py-0.5 text-[10px] font-semibold uppercase text-amber-700">
            Preview
          </span>
        )}
        <span className="ml-auto rounded-full bg-slate-100 px-2 py-0.5 text-[10px] font-semibold text-slate-400">
          {rawSizeBytes != null
            ? formatBytes(rawSizeBytes)
            : content.length > 1024
              ? `${(content.length / 1024).toFixed(1)} KB`
              : `${content.length} B`}
        </span>
        {downloadUrl && (
          <a
            href={downloadUrl}
            onClick={(event) => event.stopPropagation()}
            className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2 py-1 text-[10px] font-semibold text-slate-600 hover:bg-slate-100"
          >
            <Download className="h-3 w-3" />
            Download
          </a>
        )}
      </div>
      <pre className="custom-scrollbar max-h-64 overflow-y-auto whitespace-pre-wrap break-all px-3 py-3 font-mono text-xs text-slate-700">
        {formatted}
      </pre>
      {encoding === "base64" && (
        <div className="border-t border-slate-200 bg-white px-3 py-2 text-[11px] text-slate-500">
          Binary payload preview is shown as base64.
        </div>
      )}
      {isLong && (
        <button
          onClick={() => setCollapsed(!collapsed)}
          className="w-full border-t border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-200/50"
        >
          {collapsed ? "Show full payload" : "Collapse"}
        </button>
      )}
    </div>
  );
}

function HeadersViewer({ headers }: { headers: Record<string, string[]> }) {
  const [show, setShow] = useState(false);
  const entries = Object.entries(headers);
  const redactedCount = entries.filter(([, values]) =>
    values.some((value) => value.includes("[REDACTED]")),
  ).length;

  return (
    <div className="overflow-hidden rounded-lg border border-slate-200 bg-slate-50 shadow-sm">
      <button
        onClick={() => setShow(!show)}
        className="flex w-full items-center gap-2 bg-white px-3 py-2.5 text-left transition-colors hover:bg-slate-100"
      >
        <FileText className="h-3.5 w-3.5 text-slate-400" />
        <span className="text-xs font-bold text-slate-700">Headers</span>
        {redactedCount > 0 && (
          <span className="rounded-full border border-amber-200 bg-amber-50 px-2 py-0.5 text-[10px] font-semibold uppercase text-amber-700">
            {redactedCount} masked
          </span>
        )}
        <span className="ml-auto rounded-full bg-slate-100 px-2 py-0.5 text-[10px] font-semibold text-slate-400">
          {entries.length} headers
        </span>
        {show ? (
          <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
        ) : (
          <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
        )}
      </button>
      {show && (
        <div className="custom-scrollbar max-h-48 space-y-1.5 overflow-y-auto border-t border-slate-200 bg-slate-50 px-4 py-3">
          {entries.map(([name, values]) => (
            <div key={name} className="flex gap-2 text-xs">
              <span className="shrink-0 font-mono font-semibold text-slate-500">{name}:</span>
              <span className="break-all font-mono text-slate-800">{values.join(", ")}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function DeliveryItem({
  delivery,
  canReplay,
  onReplayResult,
}: {
  delivery: Delivery;
  canReplay: boolean;
  onReplayResult: (message: string) => void;
}) {
  const [replaying, setReplaying] = useState(false);

  const handleReplay = async (event: MouseEvent) => {
    event.stopPropagation();
    if (!canReplay) {
      return;
    }
    const confirmed = window.confirm(
      "Queue replay for this delivery?\n\nReplay will run through guarded queue path.",
    );
    if (!confirmed) {
      return;
    }
    setReplaying(true);
    try {
      const csrfToken = readBrowserCookie(CSRF_COOKIE_NAME);
      const headers: Record<string, string> = {};
      if (csrfToken) {
        headers[CSRF_HEADER_NAME] = csrfToken;
      }
      const response = await fetch(`/api/v1/deliveries/${delivery.id}/replay`, {
        method: "POST",
        headers,
      });
      if (response.ok) {
        onReplayResult("Replay queued.");
        return;
      }
      const payload = await response.json().catch(() => ({}));
      onReplayResult(
        typeof payload?.error === "string" ? payload.error : `Replay failed (${response.status})`,
      );
    } catch (error) {
      console.error("Failed to replay delivery", error);
      onReplayResult("Replay failed to queue.");
    } finally {
      setTimeout(() => setReplaying(false), 500);
    }
  };

  const date = new Date(delivery.created_at);
  const timeStr = date.toLocaleTimeString("en-US", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });

  return (
    <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
      <div className="flex items-center gap-3 p-3.5">
        <StatusBadge status={delivery.status} />
        <span
          className={`font-mono text-xs font-bold ${
            delivery.response_status_code
              ? delivery.response_status_code < 400
                ? "text-emerald-600"
                : "text-red-600"
              : "text-slate-400"
          }`}
        >
          {delivery.response_status_code ?? "—"}
        </span>

        <div className="flex items-center gap-1 border-l border-slate-200 pl-3 text-xs font-medium text-slate-500">
          <Clock className="h-3.5 w-3.5 text-slate-400" />
          {delivery.response_time_ms != null ? `${delivery.response_time_ms}ms` : "—"}
        </div>

        {delivery.is_manual && (
          <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 text-[10px] font-bold uppercase text-slate-500">
            Manual Replay
          </span>
        )}

        <div className="flex-1" />

        <span className="text-xs font-medium text-slate-400">{timeStr}</span>

        <button
          onClick={handleReplay}
          disabled={replaying || !canReplay}
          title={
            !canReplay ? "Permission deliveries:replay is required to replay deliveries" : undefined
          }
          className="flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-bold text-slate-700 shadow-sm transition-all duration-200 hover:border-slate-300 hover:bg-slate-50 disabled:opacity-50"
        >
          {replaying ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin text-acid-green" />
          ) : (
            <RotateCcw className="h-3.5 w-3.5 text-slate-400" />
          )}
          Replay
        </button>
      </div>

      {delivery.response_body && (
        <div className="border-t border-slate-100 bg-slate-50 p-2">
          <PayloadViewer
            label="Response Body"
            content={delivery.response_body}
            icon={<FileText className="h-3.5 w-3.5" />}
          />
        </div>
      )}
    </div>
  );
}

function StatusBadge({ status }: { status: Delivery["status"] }) {
  const config = {
    SUCCESS: {
      bg: "bg-acid-green/20",
      border: "border-acid-green/40",
      text: "text-slate-900",
      dot: "bg-acid-green",
    },
    FAILED: {
      bg: "bg-red-50",
      border: "border-red-200",
      text: "text-red-700",
      dot: "bg-red-500",
    },
    PENDING: {
      bg: "bg-amber-50",
      border: "border-amber-200",
      text: "text-amber-700",
      dot: "bg-amber-500",
    },
    PENDING_RETRY: {
      bg: "bg-orange-50",
      border: "border-orange-200",
      text: "text-orange-700",
      dot: "bg-orange-500",
    },
    RETRY_IN_PROGRESS: {
      bg: "bg-blue-50",
      border: "border-blue-200",
      text: "text-blue-700",
      dot: "bg-blue-500",
    },
    FILTERED: {
      bg: "bg-cyan-50",
      border: "border-cyan-200",
      text: "text-cyan-700",
      dot: "bg-cyan-500",
    },
  };
  const c = config[status];

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] ${c.bg} ${c.border} ${c.text}`}
    >
      <div className={`h-1.5 w-1.5 rounded-full ${c.dot}`} />
      {status}
    </span>
  );
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function calculateSuccessRate(events: WebhookEvent[]): string {
  const deliveries = events.flatMap((event) => event.deliveries);
  if (deliveries.length === 0) {
    return "—";
  }
  const successful = deliveries.filter((delivery) => delivery.status === "SUCCESS").length;
  return `${Math.round((successful / deliveries.length) * 100)}%`;
}

function calculateAvgResponse(events: WebhookEvent[]): string {
  const times = events
    .flatMap((event) => event.deliveries)
    .map((delivery) => delivery.response_time_ms)
    .filter((value): value is number => value != null);
  if (times.length === 0) {
    return "—";
  }
  const avg = Math.round(times.reduce((sum, current) => sum + current, 0) / times.length);
  return `${avg}ms`;
}
