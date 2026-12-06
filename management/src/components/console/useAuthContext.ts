"use client";

import { useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import type { AuthPermission } from "@/components/hookguard/types";

const KNOWN_AUTH_PERMISSIONS = new Set<AuthPermission>([
  "management:write",
  "endpoints:read",
  "endpoints:write",
  "events:read",
  "events:payload:read",
  "deliveries:replay",
  "audit:read",
  "session:logout",
]);

type AuthContextState = {
  loading: boolean;
  organizationId: string;
  endpointScope: string[] | null;
  permissions: AuthPermission[];
};

function isAuthPermission(value: unknown): value is AuthPermission {
  return typeof value === "string" && KNOWN_AUTH_PERMISSIONS.has(value as AuthPermission);
}

export function useAuthContext(): AuthContextState {
  const router = useRouter();
  const [loading, setLoading] = useState(true);
  const [organizationId, setOrganizationId] = useState("");
  const [endpointScope, setEndpointScope] = useState<string[] | null>(null);
  const [permissions, setPermissions] = useState<AuthPermission[]>([]);

  useEffect(() => {
    let active = true;

    const load = async () => {
      try {
        const response = await fetch("/api/auth/check", { cache: "no-store" });
        if (response.status === 401) {
          router.push("/login");
          return;
        }
        if (!response.ok) {
          throw new Error(`auth check failed: ${response.status}`);
        }

        const payload = await response.json().catch(() => ({}));
        if (!active) {
          return;
        }

        setOrganizationId(
          typeof payload?.organization_id === "string" ? payload.organization_id : "",
        );
        setPermissions(
          Array.isArray(payload?.permissions)
            ? payload.permissions.filter(isAuthPermission)
            : [],
        );
        setEndpointScope(
          Array.isArray(payload?.endpoint_slugs)
            ? payload.endpoint_slugs.filter(
                (entry: unknown): entry is string =>
                  typeof entry === "string" && entry.trim().length > 0,
              )
            : null,
        );
      } catch (error) {
        console.error("Failed to load auth context", error);
        if (active) {
          router.push("/login");
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    };

    load();
    return () => {
      active = false;
    };
  }, [router]);

  return useMemo(
    () => ({
      loading,
      organizationId,
      endpointScope,
      permissions,
    }),
    [loading, organizationId, endpointScope, permissions],
  );
}
