"use client";

import { useState } from "react";
import { Loader2, KeyRound, Sparkles } from "lucide-react";
import { BrandLogo } from "@/components/hookguard/BrandLogo";

export default function LoginPage() {
  const [apiKey, setApiKey] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!apiKey.trim()) return;

    setLoading(true);
    setError("");

    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ key: apiKey }),
      });

      if (res.ok) {
        window.location.href = "/";
      } else {
        const data = await res.json();
        setError(data.error || "Invalid API key");
      }
    } catch {
      setError("Connection error. Please try again.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="relative min-h-screen overflow-hidden bg-[#f8ffd8] font-sans">
      <div className="absolute inset-0 bg-[radial-gradient(circle_at_14%_14%,rgba(204,255,0,0.48),transparent_38%),radial-gradient(circle_at_86%_86%,rgba(3,2,19,0.14),transparent_42%)]" />

      <div className="pointer-events-none absolute inset-0 overflow-hidden">
        <div className="absolute -right-24 -top-24 h-72 w-72 rounded-full bg-acid-green/45 blur-3xl" />
        <div className="absolute -left-24 top-1/3 h-64 w-64 rounded-full bg-acid-green/20 blur-3xl" />
        <div className="absolute bottom-0 left-1/2 h-64 w-[34rem] -translate-x-1/2 rounded-full bg-slate-900/10 blur-3xl" />
      </div>

      <div className="relative z-10 flex min-h-screen items-center justify-center px-4 py-10">
        <div className="w-full max-w-md">
          <BrandLogo
            size={56}
            priority
            className="mb-8 justify-center gap-4"
            wordmarkClassName="text-3xl text-slate-900 font-semibold tracking-tight"
          />

          <div className="relative overflow-hidden rounded-[28px] border border-slate-900/10 bg-white/85 p-7 shadow-[0_24px_70px_rgba(3,2,19,0.16)] backdrop-blur-xl">
            <div className="absolute inset-x-0 top-0 h-1 bg-gradient-to-r from-acid-green via-[#dafd5f] to-acid-green" />

            <div className="mb-6 flex items-start gap-3">
              <div className="mt-0.5 flex h-11 w-11 items-center justify-center rounded-xl border border-acid-green bg-acid-green shadow-[0_8px_20px_rgba(204,255,0,0.35)]">
                <KeyRound className="h-5 w-5 text-slate-900" />
              </div>
              <div>
                <h2 className="text-lg font-semibold text-slate-900">API Sign In</h2>
                <p className="text-sm text-slate-500">
                  Enter an API key to access the management dashboard.
                </p>
              </div>
            </div>

            <form onSubmit={handleSubmit}>
              <div className="mb-4">
                <label className="mb-2 block text-sm font-medium text-slate-700">API Key</label>
                <input
                  type="password"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder="hg_xxxxxxxxxxxxxxxx"
                  className="h-11 w-full rounded-xl border border-slate-300/90 bg-white px-4 font-mono text-sm text-slate-900 outline-none transition-all duration-200 placeholder:text-slate-400 focus:border-acid-green focus:ring-4 focus:ring-acid-green/20"
                  required
                  autoFocus
                />
                <p className="mt-2 text-xs text-slate-500">
                  Configure keys with{" "}
                  <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-900">
                    HOOKGUARD_API_KEY
                  </code>
                  {" "}or{" "}
                  <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-900">
                    HOOKGUARD_READONLY_API_KEY
                  </code>
                  . For multi-tenant mode you can set{" "}
                  <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-900">
                    HOOKGUARD_AUTH_KEYS_JSON
                  </code>
                  .
                </p>
              </div>

              {error && (
                <div className="mb-4 rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-700">
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={!apiKey.trim() || loading}
                className="group relative flex w-full items-center justify-center gap-2 overflow-hidden rounded-xl border border-acid-green bg-acid-green px-5 py-2.5 text-sm font-semibold text-slate-900 transition-all duration-300 hover:-translate-y-0.5 hover:shadow-[0_12px_28px_rgba(204,255,0,0.45)] hover:bg-[#c4f400] active:translate-y-0 disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:translate-y-0 disabled:hover:shadow-none"
              >
                <span className="absolute inset-y-0 right-0 w-1/3 bg-gradient-to-l from-white/35 to-transparent opacity-70 transition-opacity group-hover:opacity-100" />
                {loading ? (
                  <span className="relative flex items-center gap-2">
                    <Loader2 className="h-4 w-4 animate-spin" />
                    Signing in...
                  </span>
                ) : (
                  <span className="relative flex items-center gap-2">
                    <Sparkles className="h-4 w-4" />
                    Sign In
                  </span>
                )}
              </button>
            </form>
          </div>
        </div>
      </div>
    </div>
  );
}
