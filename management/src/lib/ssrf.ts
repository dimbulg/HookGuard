import { promises as dns } from 'dns';

const PRIVATE_IP_REGEX = [
    /^127\./,                                          // 127.0.0.0/8  loopback
    /^10\./,                                           // 10.0.0.0/8   RFC 1918
    /^192\.168\./,                                     // 192.168.0.0/16 RFC 1918
    /^172\.(1[6-9]|2\d|3[01])\./,                     // 172.16.0.0/12 RFC 1918
    /^169\.254\./,                                     // 169.254.0.0/16 link-local / cloud metadata
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./,      // 100.64.0.0/10 CGNAT
    /^198\.(1[89])\./,                                 // 198.18.0.0/15 benchmarking range
    /^0\.0\.0\.0$/,                                    // unspecified
    /^::1$/,                                           // IPv6 loopback
    /^::$/,                                            // IPv6 unspecified
    /^fc[0-9a-f]{2}:/i,                               // IPv6 unique local fc00::/7
    /^fd[0-9a-f]{2}:/i,                               // IPv6 unique local
    /^fe80:/i,                                         // IPv6 link-local
];

function isPrivateIP(ip: string): boolean {
    return PRIVATE_IP_REGEX.some(r => r.test(ip));
}

function normalizeAllowlistedHost(host: string): string {
    const normalized = host.trim().toLowerCase();
    if (!normalized) {
        return '';
    }
    if (normalized.startsWith('[') && normalized.endsWith(']')) {
        return normalized.slice(1, -1);
    }
    return normalized;
}

function parseHostAllowlist(raw: string | undefined): Set<string> {
    const allowlist = new Set<string>();
    if (!raw || !raw.trim()) {
        return allowlist;
    }
    for (const token of raw.split(/[,\n;\t\r ]+/g)) {
        const normalized = normalizeAllowlistedHost(token);
        if (!normalized) {
            continue;
        }
        allowlist.add(normalized);
    }
    return allowlist;
}

const SSRF_ALLOWLISTED_HOSTS = parseHostAllowlist(process.env.MANAGEMENT_SSRF_ALLOWLIST_HOSTS);

type DNSResolver = {
    resolve4(hostname: string): Promise<string[]>;
    resolve6(hostname: string): Promise<string[]>;
};

const defaultDNSResolver: DNSResolver = {
    resolve4(hostname: string) {
        return dns.resolve4(hostname);
    },
    resolve6(hostname: string) {
        return dns.resolve6(hostname);
    },
};

function isAllowlistedHost(hostname: string): boolean {
    return SSRF_ALLOWLISTED_HOSTS.has(normalizeAllowlistedHost(hostname));
}

/**
 * Validates that a URL is safe from SSRF attacks.
 * Performs both static hostname checks and DNS resolution checks to prevent
 * DNS rebinding attacks where a hostname resolves to a private IP address.
 */
export async function validateSSRFSafe(
    urlStr: string,
    resolver: DNSResolver = defaultDNSResolver,
): Promise<{ ok: true } | { ok: false; error: string }> {
    let parsed: URL;
    try {
        parsed = new URL(urlStr);
    } catch {
        return { ok: false, error: 'target_url must be a valid URL' };
    }

    if (!['http:', 'https:'].includes(parsed.protocol)) {
        return { ok: false, error: 'target_url must use http or https protocol' };
    }

    const hostname = parsed.hostname;
    if (isAllowlistedHost(hostname)) {
        return { ok: true };
    }

    // Reject obvious private/internal hostnames without DNS lookup
    if (
        hostname === 'localhost' ||
        hostname.endsWith('.internal') ||
        hostname.endsWith('.local') ||
        isPrivateIP(hostname)
    ) {
        return { ok: false, error: 'target_url must not point to private/internal addresses' };
    }

    // Resolve all DNS records and verify none point to private addresses.
    // This prevents DNS rebinding: attacker registers evil.com → 10.0.0.1.
    const addresses: string[] = [];
    try {
        const [v4, v6] = await Promise.all([
            resolver.resolve4(hostname).catch(() => [] as string[]),
            resolver.resolve6(hostname).catch(() => [] as string[]),
        ]);
        addresses.push(...v4, ...v6);
    } catch {
        return { ok: false, error: 'Unable to resolve target hostname' };
    }

    if (addresses.length === 0) {
        return { ok: false, error: 'Unable to resolve target hostname' };
    }

    for (const addr of addresses) {
        if (isPrivateIP(addr)) {
            return { ok: false, error: 'target_url resolves to a private/internal address' };
        }
    }

    return { ok: true };
}
