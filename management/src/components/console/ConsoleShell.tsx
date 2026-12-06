"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { ReactNode, useMemo, useState } from "react";
import { BarChart3, Bell, Database, FileClock, Home, Loader2, LogOut } from "lucide-react";
import { BrandLogo } from "@/components/hookguard/BrandLogo";
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME, readBrowserCookie } from "@/lib/csrf";

type NavItem = {
  href: string;
  label: string;
  icon: ReactNode;
};

const NAV_ITEMS: NavItem[] = [
  { href: "/", label: "Dashboard", icon: <Home className="h-4 w-4" /> },
  { href: "/dlq", label: "DLQ Inbox", icon: <Database className="h-4 w-4" /> },
  { href: "/audit", label: "Audit Trail", icon: <FileClock className="h-4 w-4" /> },
];

type ConsoleShellProps = {
  title: string;
  subtitle?: string;
  organizationId?: string;
  rightSlot?: ReactNode;
  children: ReactNode;
};

export function ConsoleShell({
  title,
  subtitle,
  organizationId,
  rightSlot,
  children,
}: ConsoleShellProps) {
  const pathname = usePathname();
  const router = useRouter();
  const [loggingOut, setLoggingOut] = useState(false);

  const activeHref = useMemo(() => {
    if (!pathname) {
      return "/";
    }
    if (pathname.startsWith("/audit")) {
      return "/audit";
    }
    if (pathname.startsWith("/dlq")) {
      return "/dlq";
    }
    return "/";
  }, [pathname]);

  const handleLogout = async () => {
    if (loggingOut) {
      return;
    }
    setLoggingOut(true);
    try {
      const csrfToken = readBrowserCookie(CSRF_COOKIE_NAME);
      const headers: Record<string, string> = {};
      if (csrfToken) {
        headers[CSRF_HEADER_NAME] = csrfToken;
      }
      await fetch("/api/auth/logout", {
        method: "POST",
        headers,
      });
    } finally {
      router.push("/login");
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <div className="pointer-events-none fixed inset-0 bg-[radial-gradient(circle_at_5%_10%,rgba(16,185,129,0.22),transparent_45%),radial-gradient(circle_at_95%_90%,rgba(59,130,246,0.16),transparent_45%),linear-gradient(180deg,#020617_0%,#030712_100%)]" />
      <div className="relative z-10">
        <header className="sticky top-0 z-30 border-b border-white/10 bg-slate-950/90 backdrop-blur-xl">
          <div className="mx-auto flex w-full max-w-[1600px] flex-col gap-4 px-4 py-4 md:px-6">
            <div className="flex items-center justify-between gap-4">
              <div className="flex items-center gap-3">
                <Link href="/" className="transition-opacity hover:opacity-90">
                  <BrandLogo
                    size={36}
                    priority
                    className="gap-2"
                    wordmarkClassName="text-slate-100 font-semibold tracking-tight"
                  />
                </Link>
                <span className="inline-flex items-center gap-1 rounded-full border border-emerald-300/20 bg-emerald-300/10 px-2.5 py-1 text-[11px] font-semibold uppercase tracking-[0.08em] text-emerald-200">
                  <BarChart3 className="h-3 w-3" />
                  Production Console
                </span>
              </div>

              <div className="flex items-center gap-2">
                {organizationId ? (
                  <span className="hidden rounded-md border border-white/15 bg-white/5 px-2 py-1 font-mono text-[11px] text-slate-300 sm:inline-flex">
                    org: {organizationId.slice(0, 8)}
                  </span>
                ) : null}
                <button
                  type="button"
                  onClick={handleLogout}
                  disabled={loggingOut}
                  className="inline-flex items-center gap-2 rounded-md border border-white/20 bg-white/5 px-3 py-2 text-sm font-semibold text-slate-100 transition-colors hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-60"
                >
                  {loggingOut ? <Loader2 className="h-4 w-4 animate-spin" /> : <LogOut className="h-4 w-4" />}
                  Sign out
                </button>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <nav className="flex flex-wrap items-center gap-2">
                {NAV_ITEMS.map((item) => {
                  const active = item.href === activeHref;
                  return (
                    <Link
                      key={item.href}
                      href={item.href}
                      className={`inline-flex items-center gap-2 rounded-md border px-3 py-2 text-sm transition-colors ${
                        active
                          ? "border-emerald-300/50 bg-emerald-300/15 text-emerald-100"
                          : "border-white/15 bg-white/5 text-slate-300 hover:bg-white/10 hover:text-slate-100"
                      }`}
                    >
                      {item.icon}
                      {item.label}
                    </Link>
                  );
                })}
              </nav>

              <div className="flex items-center gap-2 text-xs text-slate-400">
                <Bell className="h-3.5 w-3.5" />
                {subtitle ?? "Operational visibility and safe controls"}
              </div>
            </div>
          </div>
        </header>

        <main className="mx-auto flex w-full max-w-[1600px] flex-col gap-5 px-4 py-6 md:px-6 md:py-8">
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <h1 className="text-2xl font-semibold tracking-tight text-slate-50 md:text-3xl">{title}</h1>
              {subtitle ? <p className="mt-1 text-sm text-slate-400">{subtitle}</p> : null}
            </div>
            {rightSlot ? <div className="flex items-center gap-2">{rightSlot}</div> : null}
          </div>
          {children}
        </main>
      </div>
    </div>
  );
}
