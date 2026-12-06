import { describe, expect, it } from 'vitest';
import { isSensitiveHeaderName, redactHeadersForDisplay } from '@/lib/headerRedaction';

describe('headerRedaction', () => {
    it('detects sensitive header names', () => {
        expect(isSensitiveHeaderName('authorization')).toBe(true);
        expect(isSensitiveHeaderName('x-hub-signature-256')).toBe(true);
        expect(isSensitiveHeaderName('x-api-key')).toBe(true);
        expect(isSensitiveHeaderName('content-type')).toBe(false);
    });

    it('redacts sensitive headers and preserves non-sensitive values', () => {
        const output = redactHeadersForDisplay({
            authorization: ['Bearer super-secret-token-value'],
            cookie: ['session=abcdef'],
            'content-type': ['application/json'],
            'x-request-id': ['req_123'],
        });

        expect(output.authorization[0]).toContain('[REDACTED]');
        expect(output.cookie[0]).toContain('[REDACTED]');
        expect(output['content-type'][0]).toBe('application/json');
        expect(output['x-request-id'][0]).toBe('req_123');
    });
});
