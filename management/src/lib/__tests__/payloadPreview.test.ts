import { describe, expect, it } from 'vitest';
import { buildPayloadPreview } from '@/lib/payloadPreview';

describe('buildPayloadPreview', () => {
    it('returns unavailable when payload is not retained', () => {
        const preview = buildPayloadPreview(null, 0, false);
        expect(preview).toEqual({
            payloadText: null,
            payloadEncoding: 'unavailable',
            payloadTruncated: false,
            payloadPreviewBytes: 0,
        });
    });

    it('returns utf8 preview for valid utf8 bytes', () => {
        const preview = buildPayloadPreview(Buffer.from('{"ok":true}', 'utf8'), 11, true);
        expect(preview.payloadEncoding).toBe('utf8');
        expect(preview.payloadText).toBe('{"ok":true}');
        expect(preview.payloadTruncated).toBe(false);
        expect(preview.payloadPreviewBytes).toBe(11);
    });

    it('returns base64 preview for non-utf8 payload bytes', () => {
        const binary = Buffer.from([0xff, 0xfe, 0xfd, 0x00, 0x01]);
        const preview = buildPayloadPreview(binary, binary.length, true);
        expect(preview.payloadEncoding).toBe('base64');
        expect(preview.payloadText).toBe(binary.toString('base64'));
        expect(preview.payloadTruncated).toBe(false);
        expect(preview.payloadPreviewBytes).toBe(binary.length);
    });

    it('marks truncated preview when preview bytes are smaller than payload size', () => {
        const preview = buildPayloadPreview(Buffer.from('abc', 'utf8'), 10, true);
        expect(preview.payloadEncoding).toBe('utf8');
        expect(preview.payloadTruncated).toBe(true);
        expect(preview.payloadPreviewBytes).toBe(3);
    });
});
