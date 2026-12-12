"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { ReactNode, useMemo, useState } from "react";
import { Database, FileClock, Home, Loader2, LogOut, Terminal } from "lucide-react";
import { BrandLogo } from "@/components/hookguard/BrandLogo";
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME, readBrowserCookie } from "@/lib/csrf";

type NavItem = {
  href: string;
  label: string;
  icon: ReactNode;
};

const NAV_ITEMS: NavItem[] = [
  { href: "/", label: "Dashboard", icon: <Home className="h-4 w-4" /> },
  { href: "/playground", label: "Playground", icon: <Terminal className="h-4 w-4" /> },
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
    if (pathname.startsWith("/playground")) {
      return "/playground";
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
    <div className="min-h-screen bg-[#060911] text-slate-100 antialiased">
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 bg-[radial-gradient(ellipse_60%_40%_at_12%_0%,rgba(204,255,0,0.08),transparent_60%),radial-gradient(ellipse_50%_40%_at_92%_100%,rgba(16,185,129,0.08),transparent_60%)]"
      />
      <div className="relative z-10 flex min-h-screen flex-col">
        <header className="sticky top-0 z-30 border-b border-white/[0.08] bg-[#060911]/90 backdrop-blur-md">
          <div className="mx-auto flex w-full max-w-[1440px] flex-wrap items-center justify-between gap-4 px-4 py-3 md:px-6">
            <div className="flex items-center gap-6">
              <Link href="/" className="transition-opacity hover:opacity-90">
                <BrandLogo
                  size={32}
                  priority
                  className="gap-2.5"
                  wordmarkClassName="text-base font-semibold tracking-tight text-white"
                />
              </Link>

              <nav aria-label="Primary navigation" className="flex flex-wrap items-center gap-1">
                {NAV_ITEMS.map((item) => {
                  const active = item.href === activeHref;
                  return (
                    <Link
                      key={item.href}
                      href={item.href}
                      aria-current={active ? "page" : undefined}
                      className={`inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-sm font-medium transition-colors duration-150 ${
                        active
                          ? "bg-acid-green/15 text-acid-green ring-1 ring-inset ring-acid-green/35"
                          : "text-slate-300 hover:bg-white/[0.06] hover:text-white"
                      }`}
                    >
                      {item.icon}
                      {item.label}
                    </Link>
                  );
                })}
              </nav>
            </div>

            <div className="flex items-center gap-2.5">
              {organizationId ? (
                <span className="hidden rounded-md border border-white/10 bg-white/[0.04] px-2.5 py-1 font-mono text-xs text-slate-300 sm:inline-flex">
                  org:{organizationId.slice(0, 8)}
                </span>
              ) : null}
              <button
                type="button"
                onClick={handleLogout}
                disabled={loggingOut}
                className="inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.04] px-3 py-1.5 text-sm font-medium text-slate-200 transition-colors duration-150 hover:border-white/25 hover:bg-white/[0.08] hover:text-white disabled:cursor-not-allowed disabled:opacity-60"
              >
                {loggingOut ? <Loader2 className="h-4 w-4 animate-spin" /> : <LogOut className="h-4 w-4" />}
                Sign out
              </button>
            </div>
          </div>
        </header>

        <main className="mx-auto flex w-full max-w-[1440px] flex-1 flex-col gap-6 px-4 py-6 md:px-6 md:py-8">
          <div className="flex flex-wrap items-end justify-between gap-4 border-b border-white/[0.07] pb-5">
            <div>
              <h1 className="text-2xl font-semibold tracking-[-0.02em] text-white md:text-[28px]">
                {title}
              </h1>
              {subtitle ? <p className="mt-1 text-sm text-slate-400">{subtitle}</p> : null}
            </div>
            {rightSlot ? <div className="flex flex-wrap items-center gap-2">{rightSlot}</div> : null}
          </div>
          {children}
        </main>
      </div>
    </div>
  );
}
