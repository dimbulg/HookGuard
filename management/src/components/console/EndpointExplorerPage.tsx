"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  Clock3,
  Copy,
  Download,
  Loader2,
  Pencil,
  RefreshCw,
  RotateCcw,
  Search,
  Send,
  Shield,
  Terminal,
} from "lucide-react";
import { ConsoleShell } from "@/components/console/ConsoleShell";
import { EndpointFormModal } from "@/components/console/EndpointFormModal";
import { useAuthContext } from "@/components/console/useAuthContext";
import { buildReplayCurlCommand, getProviderPreset } from "@/lib/providers";
import type {
  Delivery,
  DeliveryAttemptDiff,
  Endpoint,
  PayloadPreviewState,
  WebhookEventDetails,
  WebhookEventListItem,
} from "@/components/hookguard/types";
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME, readBrowserCookie } from "@/lib/csrf";

type EventsCursor = {
  cursor_created_at: string;
  cursor_event_id: string;
};

type EventsResponse = {
  items: WebhookEventListItem[];
  next_cursor: EventsCursor | null;
};

type EventStatusFilter = "all" | "failed" | "pending" | "successful" | "manual" | "filtered";

const EVENTS_PAGE_LIMIT = 25;
const PREVIEW_MAX_BYTES = 32 * 1024;
const EVENTS_VIRTUAL_ROW_HEIGHT = 44;
const EVENTS_VIRTUAL_VIEWPORT_HEIGHT = 440;
const EVENTS_VIRTUAL_OVERSCAN = 8;

const STATUS_FILTER_OPTIONS: Array<{ value: EventStatusFilter; label: string }> = [
  { value: "all", label: "All statuses" },
  { value: "failed", label: "Failed" },
  { value: "pending", label: "Pending" },
  { value: "successful", label: "Successful" },
  { value: "filtered", label: "Filtered" },
  { value: "manual", label: "Manual replay" },
];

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

function formatTimestamp(value: string | null | undefined): string {
  if (!value) {
    return "-";
  }
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return "-";
  }
  return parsed.toLocaleString();
}

function formatBytes(value: number): string {
  if (!Number.isFinite(value) || value <= 0) {
    return "0 B";
  }
  if (value < 1024) {
    return `${value} B`;
  }
  if (value < 1024 * 1024) {
    return `${(value / 1024).toFixed(1)} KB`;
  }
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
}

function statusClass(status: string | null | undefined): string {
  const normalized = (status ?? "").toUpperCase();
  if (normalized === "SUCCESS") {
    return "border-emerald-300/30 bg-emerald-300/10 text-emerald-200";
  }
  if (normalized === "FAILED") {
    return "border-rose-300/30 bg-rose-300/10 text-rose-200";
  }
  if (normalized === "FILTERED") {
    return "border-cyan-300/30 bg-cyan-300/10 text-cyan-200";
  }
  return "border-amber-300/30 bg-amber-300/10 text-amber-100";
}

function parseEventsResponse(raw: unknown): EventsResponse {
  if (!raw || typeof raw !== "object") {
    return { items: [], next_cursor: null };
  }
  const payload = raw as { items?: unknown; next_cursor?: unknown };
  const nextRaw = payload.next_cursor;
  const nextCursor =
    nextRaw &&
    typeof nextRaw === "object" &&
    typeof (nextRaw as { cursor_created_at?: unknown }).cursor_created_at === "string" &&
    typeof (nextRaw as { cursor_event_id?: unknown }).cursor_event_id === "string"
      ? {
          cursor_created_at: String((nextRaw as { cursor_created_at: string }).cursor_created_at),
          cursor_event_id: String((nextRaw as { cursor_event_id: string }).cursor_event_id),
        }
      : null;

  return {
    items: Array.isArray(payload.items) ? (payload.items as WebhookEventListItem[]) : [],
    next_cursor: nextCursor,
  };
}

function normalizePreviewFromDetails(eventDetails: WebhookEventDetails): PayloadPreviewState | null {
  if (!eventDetails.payload_preview) {
    return null;
  }
  return {
    payload_text: eventDetails.payload_preview.payloadText,
    payload_encoding: eventDetails.payload_preview.payloadEncoding,
    payload_truncated: eventDetails.payload_preview.payloadTruncated,
    payload_preview_bytes: eventDetails.payload_preview.payloadPreviewBytes,
    payload_size_bytes: eventDetails.payload_size_bytes,
    content_type: null,
    download_url: eventDetails.payload_download_url,
  };
}

function buildAttemptDiff(deliveries: Delivery[]): DeliveryAttemptDiff | null {
  if (deliveries.length < 2) {
    return null;
  }
  const current = deliveries[0];
  const previous = deliveries[1];
  return {
    from_delivery_id: previous.id,
    to_delivery_id: current.id,
    changed_status: current.status !== previous.status,
    changed_response_code: current.response_status_code !== previous.response_status_code,
    changed_response_time: current.response_time_ms !== previous.response_time_ms,
    changed_manual_flag: current.is_manual !== previous.is_manual,
  };
}

function cleanPreviewText(value: string | null): string {
  if (typeof value !== "string") {
    return "";
  }
  return value;
}

export function EndpointExplorerPage({ endpointId }: { endpointId: string }) {
  const auth = useAuthContext();

  const [endpoint, setEndpoint] = useState<Endpoint | null>(null);
  const [endpointLoading, setEndpointLoading] = useState(true);
  const [endpointError, setEndpointError] = useState<string | null>(null);

  const [events, setEvents] = useState<WebhookEventListItem[]>([]);
  const [nextCursor, setNextCursor] = useState<EventsCursor | null>(null);
  const [eventsLoading, setEventsLoading] = useState(false);
  const [eventsLoadingMore, setEventsLoadingMore] = useState(false);
  const [eventsError, setEventsError] = useState<string | null>(null);
  const [eventsScrollTop, setEventsScrollTop] = useState(0);

  const [statusFilter, setStatusFilter] = useState<EventStatusFilter>("all");
  const [searchInput, setSearchInput] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [fromInput, setFromInput] = useState("");
  const [toInput, setToInput] = useState("");
  const [reloadToken, setReloadToken] = useState(0);

  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [eventDetails, setEventDetails] = useState<WebhookEventDetails | null>(null);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const [detailsError, setDetailsError] = useState<string | null>(null);

  const [previewState, setPreviewState] = useState<PayloadPreviewState | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);

  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [triggeringTest, setTriggeringTest] = useState(false);
  const [replayingDeliveryId, setReplayingDeliveryId] = useState<string | null>(null);
  const [rotationSecret, setRotationSecret] = useState("");
  const [rotationGraceSeconds, setRotationGraceSeconds] = useState("900");
  const [rotatingSecret, setRotatingSecret] = useState(false);
  const [editModalOpen, setEditModalOpen] = useState(false);
  const [copiedCurl, setCopiedCurl] = useState(false);

  const canReplay = auth.permissions.includes("deliveries:replay");
  const canTriggerTest = auth.permissions.includes("endpoints:write");
  const canReadPayload = auth.permissions.includes("events:payload:read");

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setSearchQuery(searchInput.trim());
    }, 250);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  useEffect(() => {
    if (auth.loading) {
      return;
    }

    let active = true;
    setEndpointLoading(true);
    setEndpointError(null);

    fetch("/api/endpoints", { cache: "no-store" })
      .then(async (response) => {
        if (!response.ok) {
          const payload = await response.json().catch(() => ({}));
          throw new Error(
            typeof payload?.error === "string"
              ? payload.error
              : `Failed to fetch endpoints (${response.status})`,
          );
        }
        return response.json();
      })
      .then((payload) => {
        if (!active) {
          return;
        }
        const list = Array.isArray(payload) ? (payload as Endpoint[]) : [];
        const match = list.find((item) => item.id === endpointId) ?? null;
        if (!match) {
          setEndpoint(null);
          setEndpointError("Endpoint not found or outside current scope.");
        } else {
          setEndpoint(match);
        }
      })
      .catch((error) => {
        if (!active) {
          return;
        }
        const message = error instanceof Error ? error.message : "Failed to load endpoint";
        setEndpointError(message);
      })
      .finally(() => {
        if (active) {
          setEndpointLoading(false);
        }
      });

    return () => {
      active = false;
    };
  }, [auth.loading, endpointId]);

  const fetchEventsPage = useCallback(
    async (cursor: EventsCursor | null): Promise<EventsResponse> => {
      if (!endpoint) {
        return { items: [], next_cursor: null };
      }
      const params = new URLSearchParams();
      params.set("limit", String(EVENTS_PAGE_LIMIT));
      params.set("status", statusFilter);
      params.set("include_payload_preview", "false");
      if (searchQuery) {
        params.set("search", searchQuery);
      }
      const fromISO = toISOOrNull(fromInput);
      if (fromISO) {
        params.set("from", fromISO);
      }
      const toISO = toISOOrNull(toInput);
      if (toISO) {
        params.set("to", toISO);
      }
      if (cursor) {
        params.set("cursor_created_at", cursor.cursor_created_at);
        params.set("cursor_event_id", cursor.cursor_event_id);
      }

      const response = await fetch(`/api/endpoints/${endpoint.id}/events?${params.toString()}`, {
        cache: "no-store",
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(
          typeof payload?.error === "string"
            ? payload.error
            : `Failed to fetch events (${response.status})`,
        );
      }
      return parseEventsResponse(payload);
    },
    [endpoint, fromInput, searchQuery, statusFilter, toInput],
  );

  useEffect(() => {
    if (!endpoint) {
      setEvents([]);
      setNextCursor(null);
      return;
    }

    let active = true;
    setEventsLoading(true);
    setEventsError(null);

    fetchEventsPage(null)
      .then((response) => {
        if (!active) {
          return;
        }
        setEvents(response.items);
        setNextCursor(response.next_cursor);
        if (response.items.length > 0) {
          setSelectedEventId((current) => {
            if (current && response.items.some((item) => item.id === current)) {
              return current;
            }
            return response.items[0].id;
          });
        } else {
          setSelectedEventId(null);
        }
      })
      .catch((error) => {
        if (!active) {
          return;
        }
        const message = error instanceof Error ? error.message : "Failed to fetch events";
        setEventsError(message);
        setEvents([]);
        setNextCursor(null);
      })
      .finally(() => {
        if (active) {
          setEventsLoading(false);
        }
      });

    return () => {
      active = false;
    };
  }, [endpoint, fetchEventsPage, reloadToken]);

  useEffect(() => {
    if (!selectedEventId) {
      setEventDetails(null);
      setPreviewState(null);
      setDetailsError(null);
      setDetailsLoading(false);
      return;
    }

    let active = true;
    setDetailsLoading(true);
    setDetailsError(null);

    fetch(`/api/events/${selectedEventId}/details?preview_bytes=${PREVIEW_MAX_BYTES}`, {
      cache: "no-store",
    })
      .then(async (response) => {
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) {
          throw new Error(
            typeof payload?.error === "string"
              ? payload.error
              : `Failed to fetch event details (${response.status})`,
          );
        }
        return payload as WebhookEventDetails;
      })
      .then((payload) => {
        if (!active) {
          return;
        }
        setEventDetails(payload);
        setPreviewState(normalizePreviewFromDetails(payload));
      })
      .catch((error) => {
        if (!active) {
          return;
        }
        const message = error instanceof Error ? error.message : "Failed to fetch event details";
        setDetailsError(message);
        setEventDetails(null);
        setPreviewState(null);
      })
      .finally(() => {
        if (active) {
          setDetailsLoading(false);
        }
      });

    return () => {
      active = false;
    };
  }, [selectedEventId]);

  const loadMore = async () => {
    if (!nextCursor || eventsLoadingMore) {
      return;
    }
    setEventsLoadingMore(true);
    try {
      const response = await fetchEventsPage(nextCursor);
      setEvents((current) => {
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
          return right.id.localeCompare(left.id);
        });
      });
      setNextCursor(response.next_cursor);
    } catch (error) {
      setEventsError(error instanceof Error ? error.message : "Failed to load more events");
    } finally {
      setEventsLoadingMore(false);
    }
  };

  const loadPayloadPreview = async () => {
    if (!selectedEventId || previewLoading || !canReadPayload) {
      return;
    }
    setPreviewLoading(true);
    setActionMessage(null);
    try {
      const response = await fetch(`/api/events/${selectedEventId}/preview?max_bytes=${PREVIEW_MAX_BYTES}`, {
        cache: "no-store",
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(
          typeof payload?.error === "string"
            ? payload.error
            : `Failed to fetch payload preview (${response.status})`,
        );
      }
      setPreviewState({
        payload_text:
          typeof payload?.payload_text === "string" || payload?.payload_text === null
            ? payload.payload_text
            : null,
        payload_encoding:
          payload?.payload_encoding === "utf8" ||
          payload?.payload_encoding === "base64" ||
          payload?.payload_encoding === "unavailable"
            ? payload.payload_encoding
            : "unavailable",
        payload_truncated: Boolean(payload?.payload_truncated),
        payload_preview_bytes: Number.isFinite(Number(payload?.payload_preview_bytes))
          ? Math.max(0, Math.trunc(Number(payload.payload_preview_bytes)))
          : 0,
        payload_size_bytes: Number.isFinite(Number(payload?.payload_size_bytes))
          ? Math.max(0, Math.trunc(Number(payload.payload_size_bytes)))
          : 0,
        content_type: typeof payload?.content_type === "string" ? payload.content_type : null,
        download_url:
          typeof payload?.download_url === "string"
            ? payload.download_url
            : eventDetails?.payload_download_url ?? null,
      });
    } catch (error) {
      setActionMessage(error instanceof Error ? error.message : "Failed to load payload preview");
    } finally {
      setPreviewLoading(false);
    }
  };

  const handleReplayDelivery = async (deliveryID: string) => {
    if (!canReplay || replayingDeliveryId) {
      return;
    }
    const confirmed = window.confirm(
      "Replay this delivery through the shared queue?\n\nThis operation respects backlog and retry admission controls.",
    );
    if (!confirmed) {
      return;
    }

    setReplayingDeliveryId(deliveryID);
    setActionMessage(null);
    try {
      const headers: Record<string, string> = {};
      const csrfToken = readBrowserCookie(CSRF_COOKIE_NAME);
      if (csrfToken) {
        headers[CSRF_HEADER_NAME] = csrfToken;
      }
      const response = await fetch(`/api/v1/deliveries/${deliveryID}/replay`, {
        method: "POST",
        headers,
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(
          typeof payload?.error === "string"
            ? payload.error
            : `Replay failed (${response.status})`,
        );
      }
      setActionMessage("Replay accepted and queued.");
      setReloadToken((current) => current + 1);
    } catch (error) {
      setActionMessage(error instanceof Error ? error.message : "Replay failed");
    } finally {
      setReplayingDeliveryId(null);
    }
  };

  const handleTestDelivery = async () => {
    if (!endpoint || !canTriggerTest || triggeringTest) {
      return;
    }
    const confirmed = window.confirm(
      "Send a synthetic test delivery to this endpoint?\n\nIt uses the same queue and retry pipeline as production traffic.",
    );
    if (!confirmed) {
      return;
    }

    setTriggeringTest(true);
    setActionMessage(null);
    try {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
      };
      const csrfToken = readBrowserCookie(CSRF_COOKIE_NAME);
      if (csrfToken) {
        headers[CSRF_HEADER_NAME] = csrfToken;
      }
      const response = await fetch(`/api/endpoints/${endpoint.id}/test-delivery`, {
        method: "POST",
        headers,
        body: JSON.stringify({ http_method: "POST" }),
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(
          typeof payload?.error === "string"
            ? payload.error
            : `Test delivery failed (${response.status})`,
        );
      }
      const statusText =
        typeof payload?.status === "string" && payload.status.trim().length > 0
          ? payload.status
          : "QUEUED";
      setActionMessage(`Test delivery accepted (${statusText}).`);
      setReloadToken((current) => current + 1);
    } catch (error) {
      setActionMessage(error instanceof Error ? error.message : "Test delivery failed");
    } finally {
      setTriggeringTest(false);
    }
  };

  const handleRotateHMACSecret = async () => {
    if (!endpoint || !canTriggerTest || rotatingSecret) {
      return;
    }
    const newSecret = rotationSecret.trim();
    if (!newSecret) {
      setActionMessage("New HMAC secret is required for rotation.");
      return;
    }
    const parsedGraceSeconds = Number(rotationGraceSeconds.trim() || "0");
    if (!Number.isInteger(parsedGraceSeconds) || parsedGraceSeconds < 0 || parsedGraceSeconds > 604800) {
      setActionMessage("Grace seconds must be an integer between 0 and 604800.");
      return;
    }

    const confirmed = window.confirm(
      "Rotate endpoint HMAC secret?\n\nCurrent secret can remain valid for the configured grace window.",
    );
    if (!confirmed) {
      return;
    }

    setRotatingSecret(true);
    setActionMessage(null);
    try {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
      };
      const csrfToken = readBrowserCookie(CSRF_COOKIE_NAME);
      if (csrfToken) {
        headers[CSRF_HEADER_NAME] = csrfToken;
      }
      const response = await fetch(`/api/endpoints/${endpoint.id}/hmac/rotate`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          new_ingress_hmac_secret: newSecret,
          grace_period_seconds: parsedGraceSeconds,
        }),
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(
          typeof payload?.error === "string"
            ? payload.error
            : `HMAC rotation failed (${response.status})`,
        );
      }
      setEndpoint(payload as Endpoint);
      setRotationSecret("");
      setActionMessage("HMAC secret rotated successfully.");
    } catch (error) {
      setActionMessage(error instanceof Error ? error.message : "HMAC rotation failed");
    } finally {
      setRotatingSecret(false);
    }
  };

  const selectedEventSummary = useMemo(
    () => events.find((item) => item.id === selectedEventId) ?? null,
    [events, selectedEventId],
  );

  const eventsWindow = useMemo(() => {
    const total = events.length;
    if (total === 0) {
      return {
        visibleRows: [] as WebhookEventListItem[],
        topPadding: 0,
        bottomPadding: 0,
      };
    }

    const estimatedVisible = Math.ceil(EVENTS_VIRTUAL_VIEWPORT_HEIGHT / EVENTS_VIRTUAL_ROW_HEIGHT);
    const start = Math.max(
      0,
      Math.floor(eventsScrollTop / EVENTS_VIRTUAL_ROW_HEIGHT) - EVENTS_VIRTUAL_OVERSCAN,
    );
    const end = Math.min(
      total,
      start + estimatedVisible + EVENTS_VIRTUAL_OVERSCAN * 2,
    );
    return {
      visibleRows: events.slice(start, end),
      topPadding: start * EVENTS_VIRTUAL_ROW_HEIGHT,
      bottomPadding: Math.max(0, (total - end) * EVENTS_VIRTUAL_ROW_HEIGHT),
    };
  }, [events, eventsScrollTop]);

  const attemptDiff = useMemo(() => {
    if (!eventDetails) {
      return null;
    }
    return buildAttemptDiff(eventDetails.deliveries);
  }, [eventDetails]);

  const handleCopyAsCurl = async () => {
    if (!eventDetails) return;
    const cmd = buildReplayCurlCommand({
      url: eventDetails.endpoint_target_url,
      method: eventDetails.http_method,
      headers: eventDetails.headers,
      payloadText: previewState?.payload_text ?? eventDetails.payload_preview?.payloadText ?? null,
    });
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedCurl(true);
      setTimeout(() => setCopiedCurl(false), 1800);
    } catch {
      setActionMessage("Copy failed in this browser context.");
    }
  };

  const rightSlot = (
    <>
      {canTriggerTest && endpoint ? (
        <button
          type="button"
          onClick={() => setEditModalOpen(true)}
          className="inline-flex items-center gap-2 rounded-lg border border-white/15 bg-white/[0.04] px-3 py-2 text-sm text-slate-200 hover:bg-white/[0.08]"
        >
          <Pencil className="h-4 w-4" />
          Edit endpoint
        </button>
      ) : null}
      <button
        type="button"
        onClick={() => setReloadToken((current) => current + 1)}
        className="inline-flex items-center gap-2 rounded-lg border border-white/15 bg-white/[0.04] px-3 py-2 text-sm text-slate-200 hover:bg-white/[0.08]"
      >
        <RefreshCw className="h-4 w-4" />
        Refresh
      </button>
      <button
        type="button"
        onClick={handleTestDelivery}
        disabled={!canTriggerTest || triggeringTest || !endpoint}
        className="inline-flex items-center gap-2 rounded-lg bg-acid-green px-3.5 py-2 text-sm font-semibold text-[#060911] hover:bg-[#d8ff33] disabled:cursor-not-allowed disabled:opacity-50"
      >
        {triggeringTest ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />}
        Send test event
      </button>
    </>
  );

  if (auth.loading || endpointLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 text-slate-200">
        <div className="inline-flex items-center gap-2 text-sm">
          <Loader2 className="h-4 w-4 animate-spin" />
          Loading endpoint explorer...
        </div>
      </div>
    );
  }

  return (
    <ConsoleShell
      title={endpoint ? `Endpoint /${endpoint.slug}` : "Endpoint Explorer"}
      subtitle="Cursor-based event search, delivery drill-down, and safe replay controls"
      organizationId={auth.organizationId}
      rightSlot={rightSlot}
    >
      {endpointError ? (
        <section className="rounded-xl border border-rose-300/30 bg-rose-500/10 p-4 text-sm text-rose-100">
          <p>{endpointError}</p>
          <Link href="/" className="mt-3 inline-flex rounded border border-rose-300/40 px-2 py-1 text-xs hover:bg-rose-400/20">
            Back to dashboard
          </Link>
        </section>
      ) : null}

      {actionMessage ? (
        <section className="rounded-xl border border-white/15 bg-white/5 px-4 py-3 text-sm text-slate-200">
          {actionMessage}
        </section>
      ) : null}

      {endpoint ? (
        <section className="grid gap-5 lg:grid-cols-[1.2fr_1fr]">
          <article className="rounded-xl border border-white/10 bg-slate-900/55 p-4">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-lg font-semibold text-slate-100">Event Explorer</h2>
                <p className="text-xs text-slate-400">Lightweight list view with cursor pagination</p>
              </div>
              <span className="rounded border border-white/15 bg-white/5 px-2 py-1 font-mono text-xs text-slate-300">
                loaded: {events.length}
              </span>
            </div>

            <div className="mb-4 grid gap-2 md:grid-cols-2 xl:grid-cols-5">
              <label className="relative xl:col-span-2">
                <Search className="pointer-events-none absolute left-2 top-2.5 h-4 w-4 text-slate-500" />
                <input
                  value={searchInput}
                  onChange={(event) => setSearchInput(event.target.value)}
                  placeholder="Search by event id, delivery id, method"
                  className="h-9 w-full rounded-md border border-white/15 bg-slate-950/60 pl-8 pr-2 text-sm text-slate-100 outline-none ring-emerald-300/40 placeholder:text-slate-500 focus:ring"
                />
              </label>
              <select
                value={statusFilter}
                onChange={(event) => setStatusFilter(event.target.value as EventStatusFilter)}
                aria-label="Event status filter"
                className="h-9 rounded-md border border-white/15 bg-slate-950/60 px-2 text-sm text-slate-200 outline-none ring-emerald-300/40 focus:ring"
              >
                {STATUS_FILTER_OPTIONS.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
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
            </div>

            {eventsError ? (
              <div className="mb-3 rounded border border-rose-300/30 bg-rose-400/10 px-3 py-2 text-xs text-rose-200">
                {eventsError}
              </div>
            ) : null}

            <div className="rounded-md border border-white/10">
              <div
                className="max-h-[440px] overflow-auto"
                onScroll={(event) => setEventsScrollTop(event.currentTarget.scrollTop)}
              >
                <table className="min-w-full text-sm">
                  <thead>
                    <tr className="border-b border-white/10 bg-slate-950/70 text-left text-xs uppercase tracking-wide text-slate-400">
                      <th className="px-3 py-2">Created</th>
                      <th className="px-3 py-2">Method</th>
                      <th className="px-3 py-2">Payload</th>
                      <th className="px-3 py-2">Attempts</th>
                      <th className="px-3 py-2">Last status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {eventsWindow.topPadding > 0 ? (
                      <tr>
                        <td colSpan={5} style={{ height: `${eventsWindow.topPadding}px` }} />
                      </tr>
                    ) : null}

                    {eventsWindow.visibleRows.map((event) => {
                      const active = event.id === selectedEventId;
                      return (
                        <tr
                          key={event.id}
                          className={`cursor-pointer border-b border-white/5 ${
                            active ? "bg-emerald-300/10" : "hover:bg-white/[0.04]"
                          }`}
                          onClick={() => setSelectedEventId(event.id)}
                        >
                          <td className="px-3 py-2 text-xs text-slate-300">{formatTimestamp(event.created_at)}</td>
                          <td className="px-3 py-2 font-mono text-xs text-slate-200">{event.http_method}</td>
                          <td className="px-3 py-2 text-xs text-slate-300">{formatBytes(event.payload_size_bytes)}</td>
                          <td className="px-3 py-2 text-xs text-slate-300">{event.delivery_summary.total}</td>
                          <td className="px-3 py-2 text-xs">
                            <span className={`rounded border px-2 py-0.5 ${statusClass(event.delivery_summary.last_status)}`}>
                              {event.delivery_summary.last_status ?? "PENDING"}
                            </span>
                          </td>
                        </tr>
                      );
                    })}

                    {eventsWindow.bottomPadding > 0 ? (
                      <tr>
                        <td colSpan={5} style={{ height: `${eventsWindow.bottomPadding}px` }} />
                      </tr>
                    ) : null}

                    {!eventsLoading && events.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="px-3 py-8 text-center text-sm text-slate-400">
                          No events found for the selected filters.
                        </td>
                      </tr>
                    ) : null}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="mt-3 flex items-center justify-between">
              <div className="text-xs text-slate-400">
                {eventsLoading ? "Loading events..." : `Loaded ${events.length} records`}
              </div>
              {nextCursor ? (
                <button
                  type="button"
                  onClick={loadMore}
                  disabled={eventsLoadingMore}
                  className="inline-flex items-center gap-2 rounded border border-white/15 bg-white/5 px-3 py-1.5 text-xs text-slate-200 hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-60"
                >
                  {eventsLoadingMore ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : null}
                  Load more
                </button>
              ) : null}
            </div>
          </article>

          <article className="rounded-xl border border-white/10 bg-slate-900/55 p-4">
            <div className="mb-3 flex items-center justify-between gap-2">
              <div>
                <h2 className="text-lg font-semibold text-slate-100">Event Details</h2>
                <p className="text-xs text-slate-400">Lazy payload preview and delivery attempt drill-down</p>
              </div>
              {selectedEventSummary ? (
                <span className="rounded border border-white/15 bg-white/5 px-2 py-1 font-mono text-[11px] text-slate-300">
                  {selectedEventSummary.id.slice(0, 8)}
                </span>
              ) : null}
            </div>

            {detailsLoading ? (
              <div className="flex items-center gap-2 rounded border border-white/10 bg-slate-950/40 px-3 py-3 text-sm text-slate-300">
                <Loader2 className="h-4 w-4 animate-spin" />
                Loading details...
              </div>
            ) : null}

            {detailsError ? (
              <div className="rounded border border-rose-300/30 bg-rose-400/10 px-3 py-2 text-sm text-rose-200">
                {detailsError}
              </div>
            ) : null}

            {!detailsLoading && !eventDetails ? (
              <div className="rounded border border-dashed border-white/15 bg-slate-950/40 px-3 py-8 text-center text-sm text-slate-400">
                Select an event from the list to inspect headers, attempts, and payload preview.
              </div>
            ) : null}

            {eventDetails ? (
              <div className="space-y-4">
                <div className="grid gap-2 text-xs text-slate-300 sm:grid-cols-2">
                  <div className="rounded border border-white/10 bg-slate-950/40 p-2">
                    <p className="text-slate-400">Method</p>
                    <p className="font-mono">{eventDetails.http_method}</p>
                  </div>
                  <div className="rounded border border-white/10 bg-slate-950/40 p-2">
                    <p className="text-slate-400">Created</p>
                    <p>{formatTimestamp(eventDetails.created_at)}</p>
                  </div>
                  <div className="rounded border border-white/10 bg-slate-950/40 p-2">
                    <p className="text-slate-400">Payload size</p>
                    <p>{formatBytes(eventDetails.payload_size_bytes)}</p>
                  </div>
                  <div className="rounded border border-white/10 bg-slate-950/40 p-2">
                    <p className="text-slate-400">Payload retained</p>
                    <p>{eventDetails.payload_retained ? "yes" : "no"}</p>
                  </div>
                  {eventDetails.idempotency_key ? (
                    <div className="rounded border border-cyan-400/20 bg-cyan-500/10 p-2 sm:col-span-2">
                      <p className="text-cyan-200/80">Idempotency key</p>
                      <p className="truncate font-mono text-cyan-100">{eventDetails.idempotency_key}</p>
                    </div>
                  ) : null}
                </div>

                <div className="rounded border border-white/10 bg-slate-950/40 p-3">
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-slate-200">Payload Preview</h3>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={handleCopyAsCurl}
                        className="inline-flex items-center gap-1 rounded border border-white/15 bg-white/5 px-2 py-1 text-xs text-slate-200 hover:bg-white/10"
                      >
                        {copiedCurl ? <Check className="h-3 w-3 text-acid-green" /> : <Copy className="h-3 w-3" />}
                        {copiedCurl ? "Copied cURL" : "Copy as cURL"}
                      </button>
                      <button
                        type="button"
                        onClick={loadPayloadPreview}
                        disabled={!canReadPayload || previewLoading}
                        className="inline-flex items-center gap-1 rounded border border-white/15 bg-white/5 px-2 py-1 text-xs text-slate-200 hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        {previewLoading ? <Loader2 className="h-3 w-3 animate-spin" /> : <Clock3 className="h-3 w-3" />}
                        Load/refresh preview
                      </button>
                      <a
                        href={previewState?.download_url ?? eventDetails.payload_download_url}
                        className="inline-flex items-center gap-1 rounded border border-white/15 bg-white/5 px-2 py-1 text-xs text-slate-200 hover:bg-white/10"
                      >
                        <Download className="h-3 w-3" />
                        Download
                      </a>
                    </div>
                  </div>

                  {eventDetails.payload_preview_permission_required ? (
                    <p className="rounded border border-amber-300/30 bg-amber-400/10 px-2 py-1 text-xs text-amber-100">
                      Missing permission `events:payload:read`.
                    </p>
                  ) : null}

                  {previewState ? (
                    <>
                      <div className="mb-2 flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                        <span className="rounded border border-white/15 px-1.5 py-0.5">encoding: {previewState.payload_encoding}</span>
                        <span className="rounded border border-white/15 px-1.5 py-0.5">preview: {formatBytes(previewState.payload_preview_bytes)}</span>
                        <span className="rounded border border-white/15 px-1.5 py-0.5">total: {formatBytes(previewState.payload_size_bytes)}</span>
                        {previewState.payload_truncated ? (
                          <span className="rounded border border-amber-300/30 bg-amber-400/10 px-1.5 py-0.5 text-amber-100">truncated</span>
                        ) : null}
                      </div>
                      <pre className="max-h-52 overflow-auto rounded bg-black/40 p-2 font-mono text-[11px] text-slate-200">
                        {cleanPreviewText(previewState.payload_text) || "(empty payload)"}
                      </pre>
                    </>
                  ) : (
                    <p className="text-xs text-slate-400">No payload preview loaded.</p>
                  )}
                </div>

                <div className="rounded border border-white/10 bg-slate-950/40 p-3">
                  <div className="mb-2 flex items-center gap-2 text-sm font-semibold text-slate-200">
                    <Shield className="h-4 w-4 text-emerald-200" />
                    Ingress Policy Snapshot
                  </div>
                  <div className="grid gap-2 text-xs text-slate-300 sm:grid-cols-2">
                    <p>Provider: {getProviderPreset(endpoint?.ingress_provider).label}</p>
                    <p>Outbound signing: {endpoint?.outbound_signing_enabled ? "Standard Webhooks v1" : "unsigned"}</p>
                    <p>
                      Edge dedupe:{" "}
                      {(endpoint?.ingress_dedupe_window_sec ?? 0) > 0
                        ? `${endpoint?.ingress_dedupe_window_sec}s window`
                        : "disabled"}
                    </p>
                    <p>
                      Delivery timeout:{" "}
                      {endpoint?.delivery_timeout_ms ? `${endpoint.delivery_timeout_ms}ms` : "default"}
                    </p>
                    <p>
                      Filter rules:{" "}
                      {endpoint?.delivery_filter_rules
                        ? `${endpoint.delivery_filter_rules.event_types?.length ?? 0} types · ${endpoint.delivery_filter_rules.conditions?.length ?? 0} conds`
                        : "none"}
                    </p>
                    <p>
                      Custom headers:{" "}
                      {endpoint?.outbound_custom_header_keys?.length
                        ? endpoint.outbound_custom_header_keys.join(", ")
                        : "none"}
                    </p>
                    <p>HMAC: {endpoint?.hmac_enabled ? endpoint.ingress_signature_header ?? "enabled" : "disabled"}</p>
                    <p>
                      HMAC previous:{" "}
                      {endpoint?.ingress_hmac_previous_active
                        ? `active until ${formatTimestamp(endpoint.ingress_hmac_secret_previous_expires_at ?? null)}`
                        : "inactive"}
                    </p>
                    <p>IP allowlist: {endpoint?.ingress_ip_allowlist.length ?? 0}</p>
                    <p>Content-Type allowlist: {endpoint?.ingress_content_type_allowlist.length ?? 0}</p>
                    <p>Fanout targets: {endpoint?.fanout_target_count ?? 1}</p>
                    <p>Endpoint active: {endpoint?.is_active ? "yes" : "no"}</p>
                  </div>
                  {(endpoint?.fanout_target_urls?.length ?? 0) > 0 ? (
                    <div className="mt-2 rounded border border-white/10 bg-black/20 p-2">
                      <p className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-slate-400">
                        Additional Targets
                      </p>
                      <div className="space-y-1 text-[11px] text-slate-300">
                        {endpoint?.fanout_target_urls?.map((targetUrl) => (
                          <p key={targetUrl} className="font-mono break-all">{targetUrl}</p>
                        ))}
                      </div>
                    </div>
                  ) : null}
                  {canTriggerTest ? (
                    <div className="mt-3 rounded border border-white/10 bg-black/20 p-2">
                      <p className="mb-2 text-[11px] font-semibold uppercase tracking-wide text-slate-400">
                        Rotate HMAC Secret
                      </p>
                      <div className="grid gap-2 sm:grid-cols-[1fr_140px_auto]">
                        <input
                          type="password"
                          value={rotationSecret}
                          onChange={(event) => setRotationSecret(event.target.value)}
                          placeholder="new shared secret"
                          className="rounded border border-white/15 bg-black/30 px-2 py-1.5 text-xs text-slate-100 outline-none focus:border-acid-green"
                          disabled={rotatingSecret}
                        />
                        <input
                          type="number"
                          min={0}
                          max={604800}
                          value={rotationGraceSeconds}
                          onChange={(event) => setRotationGraceSeconds(event.target.value)}
                          placeholder="grace seconds"
                          className="rounded border border-white/15 bg-black/30 px-2 py-1.5 text-xs text-slate-100 outline-none focus:border-acid-green"
                          disabled={rotatingSecret}
                        />
                        <button
                          type="button"
                          onClick={handleRotateHMACSecret}
                          disabled={rotatingSecret || !rotationSecret.trim()}
                          className="inline-flex items-center justify-center gap-1 rounded border border-white/20 bg-white/5 px-2 py-1.5 text-xs text-slate-100 hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          {rotatingSecret ? <Loader2 className="h-3 w-3 animate-spin" /> : <Shield className="h-3 w-3" />}
                          Rotate
                        </button>
                      </div>
                      <p className="mt-1 text-[11px] text-slate-500">
                        During grace window both old and new signatures are accepted.
                      </p>
                    </div>
                  ) : (
                    <p className="mt-2 text-[11px] text-slate-500">
                      Missing permission <code>endpoints:write</code> to rotate HMAC secret.
                    </p>
                  )}
                </div>

                <div className="rounded border border-white/10 bg-slate-950/40 p-3">
                  <h3 className="mb-2 text-sm font-semibold text-slate-200">Delivery Attempts</h3>
                  {eventDetails.deliveries.length === 0 ? (
                    <p className="text-xs text-slate-400">No delivery attempts yet.</p>
                  ) : (
                    <div className="space-y-2">
                      {eventDetails.deliveries.map((delivery) => (
                        <div
                          key={delivery.id}
                          className="grid gap-2 rounded border border-white/10 bg-black/20 p-2 text-xs text-slate-300 sm:grid-cols-[1fr_auto]"
                        >
                          <div className="space-y-1">
                            <p className="font-mono text-[11px] text-slate-400">{delivery.id}</p>
                            <div className="flex flex-wrap items-center gap-2">
                              <span className={`rounded border px-1.5 py-0.5 ${statusClass(delivery.status)}`}>
                                {delivery.status}
                              </span>
                              <span>HTTP {delivery.response_status_code ?? "-"}</span>
                              <span>{delivery.response_time_ms ?? 0} ms</span>
                              {delivery.is_manual ? (
                                <span className="rounded border border-blue-300/30 bg-blue-400/10 px-1.5 py-0.5 text-blue-100">manual</span>
                              ) : null}
                              <span>{formatTimestamp(delivery.created_at)}</span>
                            </div>
                            {delivery.target_url ? (
                              <p className="font-mono text-[11px] text-slate-500 break-all">
                                target: {delivery.target_url}
                              </p>
                            ) : null}
                            {delivery.response_body ? (
                              <p className="line-clamp-2 text-[11px] text-slate-500">{delivery.response_body}</p>
                            ) : null}
                          </div>
                          <div className="flex items-start justify-end">
                            <button
                              type="button"
                              onClick={() => handleReplayDelivery(delivery.id)}
                              disabled={!canReplay || replayingDeliveryId === delivery.id}
                              className="inline-flex items-center gap-1 rounded border border-white/15 bg-white/5 px-2 py-1 text-xs text-slate-200 hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-50"
                            >
                              {replayingDeliveryId === delivery.id ? (
                                <Loader2 className="h-3 w-3 animate-spin" />
                              ) : (
                                <RotateCcw className="h-3 w-3" />
                              )}
                              Replay
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {attemptDiff ? (
                  <div className="rounded border border-white/10 bg-slate-950/40 p-3">
                    <h3 className="mb-2 text-sm font-semibold text-slate-200">Latest Attempt Diff</h3>
                    <div className="grid gap-2 text-xs text-slate-300 sm:grid-cols-2">
                      <DiffFlag label="Status" changed={attemptDiff.changed_status} />
                      <DiffFlag label="Response code" changed={attemptDiff.changed_response_code} />
                      <DiffFlag label="Response time" changed={attemptDiff.changed_response_time} />
                      <DiffFlag label="Manual flag" changed={attemptDiff.changed_manual_flag} />
                    </div>
                    <p className="mt-2 text-[11px] text-slate-500">
                      from {attemptDiff.from_delivery_id.slice(0, 8)} to {attemptDiff.to_delivery_id.slice(0, 8)}
                    </p>
                  </div>
                ) : null}

                <details className="rounded border border-white/10 bg-slate-950/40 p-3 text-xs text-slate-300">
                  <summary className="cursor-pointer text-sm font-semibold text-slate-200">Headers and query params</summary>
                  <div className="mt-2 grid gap-3 md:grid-cols-2">
                    <div>
                      <h4 className="mb-1 text-[11px] uppercase tracking-wide text-slate-500">Headers</h4>
                      <pre className="max-h-44 overflow-auto rounded bg-black/40 p-2 font-mono text-[11px] text-slate-200">
                        {JSON.stringify(eventDetails.headers, null, 2)}
                      </pre>
                    </div>
                    <div>
                      <h4 className="mb-1 text-[11px] uppercase tracking-wide text-slate-500">Query params</h4>
                      <pre className="max-h-44 overflow-auto rounded bg-black/40 p-2 font-mono text-[11px] text-slate-200">
                        {JSON.stringify(eventDetails.query_params, null, 2)}
                      </pre>
                    </div>
                  </div>
                </details>
              </div>
            ) : null}
          </article>
        </section>
      ) : null}

      {!endpoint && !endpointError ? (
        <section className="rounded-xl border border-white/10 bg-slate-900/55 p-5 text-sm text-slate-300">
          <div className="inline-flex items-center gap-2">
            <Loader2 className="h-4 w-4 animate-spin" />
            Resolving endpoint access...
          </div>
        </section>
      ) : null}

      {!canReplay ? (
        <section className="rounded-xl border border-amber-300/30 bg-amber-400/10 px-4 py-3 text-xs text-amber-100">
          Replay actions are disabled: missing permission `deliveries:replay`.
        </section>
      ) : null}

      {endpoint && !endpoint.is_active ? (
        <section className="rounded-xl border border-amber-300/30 bg-amber-400/10 px-4 py-3 text-xs text-amber-100">
          <AlertTriangle className="mr-1 inline h-3.5 w-3.5" />
          Endpoint is inactive. New ingress events and test deliveries are blocked.
        </section>
      ) : null}

      {endpoint ? (
        <section className="rounded-xl border border-white/10 bg-[#0b101b] p-4">
          <div className="mb-2 flex items-center gap-2 text-sm font-semibold text-white">
            <Terminal className="h-4 w-4 text-acid-green" />
            Quick Integration Snippets
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            <div>
              <p className="mb-1 text-[11px] uppercase tracking-wide text-slate-400">
                1. Trigger signed test webhook (CLI)
              </p>
              <pre className="overflow-x-auto rounded-lg border border-white/[0.08] bg-[#060911] p-2.5 font-mono text-[11px] text-slate-200">
{`hookguard trigger --url http://localhost:8080/i/${endpoint.slug} \\
  --provider ${endpoint.ingress_provider ?? "generic"} --secret "$SIGNING_SECRET"`}
              </pre>
            </div>
            <div>
              <p className="mb-1 text-[11px] uppercase tracking-wide text-slate-400">
                2. Verify outbound Standard Webhooks (TypeScript)
              </p>
              <pre className="overflow-x-auto rounded-lg border border-white/[0.08] bg-[#060911] p-2.5 font-mono text-[11px] text-slate-200">
{`import { verifyStandardWebhook } from "@hugart/hookguard-client";
await verifyStandardWebhook(rawBody, req.headers, process.env.OUTBOUND_SECRET!);`}
              </pre>
            </div>
          </div>
        </section>
      ) : null}

      <EndpointFormModal
        isOpen={editModalOpen}
        endpoint={endpoint}
        canManage={canTriggerTest}
        onClose={() => setEditModalOpen(false)}
        onSaved={(updated) => {
          setEndpoint(updated);
          setEditModalOpen(false);
          setActionMessage(`Updated endpoint /${updated.slug}.`);
        }}
      />
    </ConsoleShell>
  );
}

function DiffFlag({ label, changed }: { label: string; changed: boolean }) {
  return (
    <div className="flex items-center justify-between rounded border border-white/10 bg-black/20 px-2 py-1">
      <span>{label}</span>
      {changed ? (
        <span className="inline-flex items-center gap-1 text-amber-200">
          <AlertTriangle className="h-3 w-3" />
          changed
        </span>
      ) : (
        <span className="inline-flex items-center gap-1 text-emerald-200">
          <Check className="h-3 w-3" />
          same
        </span>
      )}
    </div>
  );
}
