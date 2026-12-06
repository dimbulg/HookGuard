export type PayloadPreview = {
    payloadText: string | null;
    payloadEncoding: 'utf8' | 'base64' | 'unavailable';
    payloadTruncated: boolean;
    payloadPreviewBytes: number;
};

export function buildPayloadPreview(
    payloadPreviewBytes: Buffer | null,
    payloadSizeBytes: number,
    hasPayload: boolean,
): PayloadPreview {
    if (!hasPayload) {
        return {
            payloadText: null,
            payloadEncoding: 'unavailable',
            payloadTruncated: false,
            payloadPreviewBytes: 0,
        };
    }

    const payload = payloadPreviewBytes ?? Buffer.alloc(0);
    if (payload.length === 0) {
        return {
            payloadText: '',
            payloadEncoding: 'utf8',
            payloadTruncated: payloadSizeBytes > 0,
            payloadPreviewBytes: 0,
        };
    }

    const truncated = payloadSizeBytes > payload.length;

    // Strict UTF-8 validation so binary payloads are represented safely.
    let decodedUTF8: string | null = null;
    try {
        decodedUTF8 = new TextDecoder('utf-8', { fatal: true }).decode(payload);
    } catch {
        decodedUTF8 = null;
    }

    if (decodedUTF8 != null) {
        return {
            payloadText: decodedUTF8,
            payloadEncoding: 'utf8',
            payloadTruncated: truncated,
            payloadPreviewBytes: payload.length,
        };
    }

    return {
        payloadText: payload.toString('base64'),
        payloadEncoding: 'base64',
        payloadTruncated: truncated,
        payloadPreviewBytes: payload.length,
    };
}
