export const CSRF_COOKIE_NAME = 'hookguard_csrf';
export const CSRF_HEADER_NAME = 'x-hookguard-csrf';

export function isUnsafeMethod(method: string): boolean {
    const normalized = method.trim().toUpperCase();
    return normalized === 'POST' || normalized === 'PUT' || normalized === 'PATCH' || normalized === 'DELETE';
}

export function isSameOrigin(originHeader: string, expectedOrigin: string): boolean {
    const origin = originHeader.trim().toLowerCase();
    const expected = expectedOrigin.trim().toLowerCase();
    if (!origin || !expected) return false;
    return origin === expected;
}

export function readBrowserCookie(name: string): string | null {
    if (typeof document === 'undefined') {
        return null;
    }
    const encodedName = encodeURIComponent(name) + '=';
    const parts = document.cookie.split(';');
    for (const rawPart of parts) {
        const part = rawPart.trim();
        if (!part.startsWith(encodedName)) continue;
        const value = part.slice(encodedName.length);
        if (!value) return null;
        try {
            return decodeURIComponent(value);
        } catch {
            return value;
        }
    }
    return null;
}
