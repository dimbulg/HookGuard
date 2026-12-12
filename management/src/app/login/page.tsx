"use client";

import { useState } from "react";
import { ArrowRight, KeyRound, Loader2, ShieldCheck } from "lucide-react";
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
    <div className="relative flex min-h-screen items-center justify-center overflow-hidden bg-[#060911] px-4 py-10 text-slate-100 antialiased">
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 bg-[radial-gradient(ellipse_55%_45%_at_50%_0%,rgba(204,255,0,0.12),transparent_65%),radial-gradient(ellipse_50%_40%_at_90%_95%,rgba(16,185,129,0.1),transparent_60%)]"
      />

      <main className="relative z-10 w-full max-w-md">
        <div className="mb-8 flex flex-col items-center text-center">
          <BrandLogo
            size={48}
            priority
            className="gap-3.5"
            wordmarkClassName="text-2xl font-semibold tracking-tight text-white"
          />
          <p className="mt-2.5 text-sm text-slate-400">
            Self-hosted webhook gateway &amp; delivery control plane
          </p>
        </div>

        <div className="overflow-hidden rounded-2xl border border-white/12 bg-[#0b101b] p-7 shadow-2xl">
          <div className="mb-6 flex items-start gap-3">
            <div className="mt-0.5 flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-acid-green/35 bg-acid-green/15 text-acid-green">
              <KeyRound className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-lg font-semibold text-white">Control Plane Sign In</h1>
              <p className="mt-0.5 text-xs text-slate-400">
                Authenticate with an admin, read-only, or tenant-scoped API key.
              </p>
            </div>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label htmlFor="api-key-input" className="mb-1.5 block text-xs font-medium text-slate-200">
                API Key
              </label>
              <input
                id="api-key-input"
                type="password"
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                placeholder="hg_xxxxxxxxxxxxxxxx"
                className="h-11 w-full rounded-xl border border-white/15 bg-[#060911] px-4 font-mono text-sm text-white outline-none transition-colors placeholder:text-slate-500 focus:border-acid-green/70 focus:ring-2 focus:ring-acid-green/20"
                required
                autoFocus
              />
              <p className="mt-2 text-xs leading-relaxed text-slate-400">
                Configured via{" "}
                <code className="rounded bg-white/[0.07] px-1.5 py-0.5 font-mono text-[11px] text-slate-200">
                  HOOKGUARD_API_KEY
                </code>
                ,{" "}
                <code className="rounded bg-white/[0.07] px-1.5 py-0.5 font-mono text-[11px] text-slate-200">
                  HOOKGUARD_READONLY_API_KEY
                </code>
                , or{" "}
                <code className="rounded bg-white/[0.07] px-1.5 py-0.5 font-mono text-[11px] text-slate-200">
                  HOOKGUARD_AUTH_KEYS_JSON
                </code>
                .
              </p>
            </div>

            {error ? (
              <div
                role="alert"
                className="rounded-lg border border-rose-400/35 bg-rose-500/15 px-3 py-2 text-xs text-rose-200"
              >
                {error}
              </div>
            ) : null}

            <button
              type="submit"
              disabled={!apiKey.trim() || loading}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-acid-green px-5 py-2.5 text-sm font-semibold text-[#060911] transition-colors hover:bg-[#d8ff33] disabled:cursor-not-allowed disabled:opacity-45"
            >
              {loading ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  Signing in...
                </>
              ) : (
                <>
                  Sign In
                  <ArrowRight className="h-4 w-4" />
                </>
              )}
            </button>
          </form>

          <div className="mt-5 flex items-center gap-2 border-t border-white/[0.08] pt-4 text-[11px] text-slate-400">
            <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
            <span>HMAC-signed HTTP-only cookie session with CSRF protection</span>
          </div>
        </div>
      </main>
    </div>
  );
}
