import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

type Resolver = {
    resolve4: ReturnType<typeof vi.fn<(hostname: string) => Promise<string[]>>>;
    resolve6: ReturnType<typeof vi.fn<(hostname: string) => Promise<string[]>>>;
};

function createResolver(): Resolver {
    return {
        resolve4: vi.fn<(hostname: string) => Promise<string[]>>().mockResolvedValue([]),
        resolve6: vi.fn<(hostname: string) => Promise<string[]>>().mockResolvedValue([]),
    };
}

async function loadSSRFLib(allowlistRaw?: string) {
    vi.resetModules();
    if (allowlistRaw == null) {
        delete process.env.MANAGEMENT_SSRF_ALLOWLIST_HOSTS;
    } else {
        process.env.MANAGEMENT_SSRF_ALLOWLIST_HOSTS = allowlistRaw;
    }
    return import('@/lib/ssrf');
}

describe('validateSSRFSafe', () => {
    const originalAllowlist = process.env.MANAGEMENT_SSRF_ALLOWLIST_HOSTS;

    beforeEach(() => {
        if (originalAllowlist == null) {
            delete process.env.MANAGEMENT_SSRF_ALLOWLIST_HOSTS;
        } else {
            process.env.MANAGEMENT_SSRF_ALLOWLIST_HOSTS = originalAllowlist;
        }
    });

    afterEach(() => {
        if (originalAllowlist == null) {
            delete process.env.MANAGEMENT_SSRF_ALLOWLIST_HOSTS;
        } else {
            process.env.MANAGEMENT_SSRF_ALLOWLIST_HOSTS = originalAllowlist;
        }
    });

    it('rejects invalid URL format', async () => {
        const resolver = createResolver();
        const { validateSSRFSafe } = await loadSSRFLib();

        const result = await validateSSRFSafe('not-a-url', resolver);
        expect(result.ok).toBe(false);
        if (!result.ok) {
            expect(result.error).toContain('valid URL');
        }
        expect(resolver.resolve4).not.toHaveBeenCalled();
        expect(resolver.resolve6).not.toHaveBeenCalled();
    });

    it('rejects explicit private hostnames without DNS lookup', async () => {
        const resolver = createResolver();
        const { validateSSRFSafe } = await loadSSRFLib();

        const result = await validateSSRFSafe('http://localhost:8080/hook', resolver);
        expect(result.ok).toBe(false);
        expect(resolver.resolve4).not.toHaveBeenCalled();
        expect(resolver.resolve6).not.toHaveBeenCalled();
    });

    it('rejects hostnames that resolve to private IP (DNS rebinding defense)', async () => {
        const resolver = createResolver();
        resolver.resolve4.mockResolvedValue(['10.0.0.9']);
        resolver.resolve6.mockResolvedValue([]);
        const { validateSSRFSafe } = await loadSSRFLib();

        const result = await validateSSRFSafe('https://evil.example.com/webhook', resolver);
        expect(result.ok).toBe(false);
        if (!result.ok) {
            expect(result.error).toContain('resolves to a private/internal address');
        }
    });

    it('allows public-resolving hostnames', async () => {
        const resolver = createResolver();
        resolver.resolve4.mockResolvedValue(['93.184.216.34']);
        resolver.resolve6.mockResolvedValue(['2606:2800:220:1:248:1893:25c8:1946']);
        const { validateSSRFSafe } = await loadSSRFLib();

        const result = await validateSSRFSafe('https://example.com/hook', resolver);
        expect(result).toEqual({ ok: true });
    });

    it('allows explicitly allowlisted hostnames before DNS checks', async () => {
        const resolver = createResolver();
        resolver.resolve4.mockResolvedValue(['10.0.0.11']);
        resolver.resolve6.mockResolvedValue([]);
        const { validateSSRFSafe } = await loadSSRFLib('internal.gateway.local,metrics.internal');

        const result = await validateSSRFSafe('http://internal.gateway.local/hook', resolver);
        expect(result).toEqual({ ok: true });
        expect(resolver.resolve4).not.toHaveBeenCalled();
        expect(resolver.resolve6).not.toHaveBeenCalled();
    });
});
