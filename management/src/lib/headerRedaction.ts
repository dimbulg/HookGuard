const REDACTED_MARKER = '[REDACTED]';

const sensitiveHeaderPatterns: RegExp[] = [
    /^authorization$/i,
    /^proxy-authorization$/i,
    /^cookie$/i,
    /^set-cookie$/i,
    /^x-api-key$/i,
    /^x-auth-token$/i,
    /^x-session-token$/i,
    /^x-csrf-token$/i,
    /^x-hub-signature/i,
    /^x-signature/i,
    /secret/i,
    /token/i,
    /password/i,
    /api[-_]?key/i,
];

export function isSensitiveHeaderName(name: string): boolean {
    const normalized = name.trim();
    if (!normalized) {
        return false;
    }
    for (const pattern of sensitiveHeaderPatterns) {
        if (pattern.test(normalized)) {
            return true;
        }
    }
    return false;
}

function maskHeaderValue(value: string): string {
    const normalized = value.trim();
    if (!normalized) {
        return REDACTED_MARKER;
    }
    if (normalized.length <= 10) {
        return REDACTED_MARKER;
    }
    return `${normalized.slice(0, 4)}...${normalized.slice(-2)} ${REDACTED_MARKER}`;
}

export function redactHeadersForDisplay(
    headers: Record<string, string[]>,
): Record<string, string[]> {
    const output: Record<string, string[]> = {};
    for (const [rawName, values] of Object.entries(headers)) {
        const name = rawName.trim();
        if (!name || !Array.isArray(values)) {
            continue;
        }
        if (isSensitiveHeaderName(name)) {
            output[name] = values.length > 0
                ? values.map((value) => maskHeaderValue(String(value)))
                : [REDACTED_MARKER];
            continue;
        }
        output[name] = values
            .slice(0, 16)
            .map((value) => String(value).slice(0, 512));
    }
    return output;
}
