"use client";

import { Webhook, Plus } from "lucide-react";
import { motion } from "motion/react";

interface EmptyStateProps {
  canManage: boolean;
  disabledReason?: string;
  onCreateEndpoint: () => void;
}

export function EmptyState({ canManage, disabledReason, onCreateEndpoint }: EmptyStateProps) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.5 }}
      className="flex flex-col items-center justify-center py-24 px-6"
    >
      {/* Glowing icon container */}
      <div className="relative mb-8">
        <div className="absolute inset-0 rounded-full bg-acid-green/20 blur-2xl scale-150" />
        <div className="relative flex items-center justify-center w-24 h-24 rounded-3xl bg-white border border-slate-200 shadow-xl shadow-acid-green/10">
          <Webhook className="w-10 h-10 text-acid-pink" />
        </div>
      </div>

      <h2 className="text-slate-900 font-bold mb-2 text-center text-xl">No endpoints yet</h2>
      <p className="text-slate-500 text-center max-w-md mb-8">
        {canManage
          ? "Create your first endpoint to start receiving, storing, and forwarding webhooks. It only takes a few seconds."
          : "No endpoints are configured yet. Sign in with a key that can create endpoints."}
      </p>

      <button
        onClick={onCreateEndpoint}
        disabled={!canManage}
        title={!canManage ? disabledReason ?? "Permission endpoints:write is required to create endpoints" : undefined}
        className="group relative inline-flex items-center gap-2 px-6 py-3.5 rounded-xl bg-acid-green text-slate-900 font-bold transition-all duration-300 shadow-[0_4px_20px_rgba(204,255,0,0.4)] hover:shadow-[0_6px_25px_rgba(204,255,0,0.6)] hover:bg-[#bbf000] hover:-translate-y-1 active:translate-y-0 disabled:cursor-not-allowed disabled:opacity-60 disabled:hover:translate-y-0 disabled:hover:shadow-[0_4px_20px_rgba(204,255,0,0.4)]"
      >
        <Plus className="w-5 h-5 transition-transform group-hover:rotate-90 duration-300" />
        {canManage ? "Create Your First Endpoint" : "Create Access Required"}
      </button>
    </motion.div>
  );
}
