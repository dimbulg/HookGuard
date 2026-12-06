"use client";

import { motion } from "motion/react";
import { ExternalLink, Activity, Copy, Check, ChevronRight } from "lucide-react";
import { useState } from "react";
import type { Endpoint } from "./types";

interface EndpointCardProps {
  endpoint: Endpoint;
  index: number;
  onViewLogs: (endpoint: Endpoint) => void;
}

const INGRESS_BASE_URL = process.env.NEXT_PUBLIC_INGRESS_URL ?? '';

export function EndpointCard({ endpoint, index, onViewLogs }: EndpointCardProps) {
  const [copied, setCopied] = useState(false);

  const webhookUrl = `${INGRESS_BASE_URL}/i/${endpoint.slug}`;

  const handleCopy = (e: React.MouseEvent) => {
    e.stopPropagation();
    navigator.clipboard.writeText(webhookUrl);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const timeAgo = getTimeAgo(endpoint.created_at);

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.4, delay: index * 0.08 }}
      className="group relative rounded-2xl border border-slate-200 bg-white p-5 transition-all duration-300 hover:border-acid-green/50 hover:shadow-[0_8px_30px_rgb(0,0,0,0.06)] hover:-translate-y-1 cursor-pointer"
      onClick={() => onViewLogs(endpoint)}
    >
      {/* Top row */}
      <div className="flex items-start justify-between mb-4">
        <div className="flex items-center gap-3">
          {/* Status indicator */}
          <div className="relative flex items-center justify-center">
            <div
              className={`w-2.5 h-2.5 rounded-full ${endpoint.is_active
                ? "bg-acid-green shadow-[0_0_8px_rgba(204,255,0,0.8)]"
                : "bg-slate-300"
                }`}
            />
          </div>
          <span
            className={`text-xs tracking-wide uppercase font-semibold ${endpoint.is_active ? "text-slate-900" : "text-slate-400"
              }`}
          >
            {endpoint.is_active ? "Active" : "Inactive"}
          </span>
        </div>
        <span className="text-xs text-slate-400 font-medium">{timeAgo}</span>
      </div>

      {/* Slug */}
      <div className="mb-3">
        <span className="font-mono text-slate-900 font-bold tracking-tight text-lg">
          /{endpoint.slug}
        </span>
      </div>

      {/* Target URL */}
      <div className="flex items-center gap-2 mb-4 min-w-0">
        <ExternalLink className="w-4 h-4 text-slate-400 shrink-0" />
        <span className="text-sm text-slate-500 font-medium truncate">
          {endpoint.target_url}
        </span>
      </div>

      {/* Webhook URL with copy */}
      <div className="flex items-center gap-2 px-3 py-2.5 rounded-xl bg-slate-50 border border-slate-200 mb-4 transition-all group-hover:border-acid-green/40 group-hover:bg-acid-green/5">
        <Activity className="w-4 h-4 text-acid-pink shrink-0" />
        <code className="text-xs text-slate-700 font-mono flex-1 truncate">
          {webhookUrl}
        </code>
        <button
          onClick={handleCopy}
          className="p-1.5 rounded-md hover:bg-slate-200 transition-colors shrink-0"
          title="Copy webhook URL"
        >
          {copied ? (
            <Check className="w-4 h-4 text-acid-green" />
          ) : (
            <Copy className="w-4 h-4 text-slate-400" />
          )}
        </button>
      </div>

      {(endpoint.hmac_enabled ||
        (endpoint.fanout_target_count ?? 1) > 1 ||
        endpoint.ingress_ip_allowlist.length > 0 ||
        endpoint.ingress_content_type_allowlist.length > 0 ||
        (endpoint.ingress_method_allowlist?.length ?? 0) > 0 ||
        endpoint.ingress_max_payload_bytes != null ||
        endpoint.ingress_rate_limit_rps != null ||
        (endpoint.delivery_circuit_breaker_threshold ?? 0) > 0) && (
        <div className="flex flex-wrap gap-1.5 mb-4">
          {endpoint.hmac_enabled && (
            <span className="inline-flex items-center rounded-md border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] font-semibold text-slate-600">
              HMAC
            </span>
          )}
          {(endpoint.fanout_target_count ?? 1) > 1 && (
            <span className="inline-flex items-center rounded-md border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] font-semibold text-slate-600">
              Fanout x{endpoint.fanout_target_count}
            </span>
          )}
          {endpoint.ingress_ip_allowlist.length > 0 && (
            <span className="inline-flex items-center rounded-md border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] font-semibold text-slate-600">
              IP Allowlist
            </span>
          )}
          {endpoint.ingress_content_type_allowlist.length > 0 && (
            <span className="inline-flex items-center rounded-md border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] font-semibold text-slate-600">
              Content-Type Filter
            </span>
          )}
          {(endpoint.ingress_method_allowlist?.length ?? 0) > 0 && (
            <span className="inline-flex items-center rounded-md border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] font-semibold text-slate-600">
              Method Filter
            </span>
          )}
          {endpoint.ingress_max_payload_bytes != null && (
            <span className="inline-flex items-center rounded-md border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] font-semibold text-slate-600">
              Max Payload
            </span>
          )}
          {endpoint.ingress_rate_limit_rps != null && endpoint.ingress_rate_limit_rps > 0 && (
            <span className="inline-flex items-center rounded-md border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] font-semibold text-slate-600">
              RPS Limit
            </span>
          )}
          {(endpoint.delivery_circuit_breaker_threshold ?? 0) > 0 && (
            <span className="inline-flex items-center rounded-md border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] font-semibold text-slate-600">
              Circuit Breaker
            </span>
          )}
        </div>
      )}

      {/* View Logs button */}
      <button
        onClick={(e) => {
          e.stopPropagation();
          onViewLogs(endpoint);
        }}
        className="flex items-center gap-2 text-sm font-semibold text-slate-500 hover:text-acid-pink transition-colors group/btn"
      >
        View Logs
        <ChevronRight className="w-4 h-4 transition-transform group-hover/btn:translate-x-1" />
      </button>
    </motion.div>
  );
}

function getTimeAgo(dateString: string): string {
  const now = new Date();
  const date = new Date(dateString);
  const diffMs = now.getTime() - date.getTime();
  const diffMins = Math.floor(diffMs / 60000);
  const diffHours = Math.floor(diffMs / 3600000);
  const diffDays = Math.floor(diffMs / 86400000);

  if (diffMins < 1) return "just now";
  if (diffMins < 60) return `${diffMins}m ago`;
  if (diffHours < 24) return `${diffHours}h ago`;
  if (diffDays < 7) return `${diffDays}d ago`;
  return date.toLocaleDateString("en-US", { month: "short", day: "numeric" });
}
