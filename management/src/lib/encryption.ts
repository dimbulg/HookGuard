import { createDecipheriv } from 'crypto';

const ENCRYPTION_VERSION = 'aes-gcm-v1';
const GCM_TAG_BYTES = 16;

const encryptionKey = loadEncryptionKey();

type HeaderMap = Record<string, string[]>;

type EncryptedHeadersEnvelope = {
    hookguard_encrypted?: boolean;
    version?: string;
    nonce?: string;
    ciphertext?: string;
};

function loadEncryptionKey(): Buffer | null {
    const raw = process.env.HOOKGUARD_ENCRYPTION_KEY?.trim();
    if (!raw) {
        return null;
    }
    const key = decodeBase64(raw);
    if (key.length !== 32) {
        throw new Error(`HOOKGUARD_ENCRYPTION_KEY must decode to 32 bytes, got ${key.length}`);
    }
    return key;
}

function decodeBase64(input: string): Buffer {
    const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
    return Buffer.from(normalized, 'base64');
}

function decryptAESGCM(ciphertextWithTag: Buffer, nonce: Buffer): Buffer {
    if (!encryptionKey) {
        throw new Error('HOOKGUARD_ENCRYPTION_KEY is required to decrypt encrypted events');
    }
    if (ciphertextWithTag.length < GCM_TAG_BYTES) {
        throw new Error('ciphertext too short for AES-GCM auth tag');
    }
    const ciphertext = ciphertextWithTag.subarray(0, ciphertextWithTag.length - GCM_TAG_BYTES);
    const authTag = ciphertextWithTag.subarray(ciphertextWithTag.length - GCM_TAG_BYTES);

    const decipher = createDecipheriv('aes-256-gcm', encryptionKey, nonce);
    decipher.setAuthTag(authTag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

function normalizeHeaders(headers: unknown): HeaderMap {
    if (!headers || typeof headers !== 'object') {
        return {};
    }

    const out: HeaderMap = {};
    for (const [key, value] of Object.entries(headers as Record<string, unknown>)) {
        if (Array.isArray(value)) {
            out[key] = value.map((item) => String(item));
            continue;
        }
        if (value == null) {
            out[key] = [];
            continue;
        }
        out[key] = [String(value)];
    }

    return out;
}

export function decryptHeadersFromDB(headers: unknown, version: string | null): HeaderMap {
    const trimmedVersion = version?.trim() ?? '';
    if (!trimmedVersion) {
        return normalizeHeaders(headers);
    }

    if (trimmedVersion !== ENCRYPTION_VERSION) {
        throw new Error(`unsupported encryption version: ${trimmedVersion}`);
    }

    const envelope = (headers ?? {}) as EncryptedHeadersEnvelope;
    if (!envelope.hookguard_encrypted || !envelope.nonce || !envelope.ciphertext) {
        throw new Error('invalid encrypted headers envelope');
    }

    const nonce = decodeBase64(envelope.nonce);
    const ciphertext = decodeBase64(envelope.ciphertext);
    const plaintext = decryptAESGCM(ciphertext, nonce);

    const parsed = JSON.parse(plaintext.toString('utf8'));
    return normalizeHeaders(parsed);
}

export function decryptPayloadFromDB(payload: Buffer | null, payloadNonce: Buffer | null, version: string | null): Buffer | null {
    if (!payload) {
        return null;
    }

    const trimmedVersion = version?.trim() ?? '';
    if (!trimmedVersion) {
        return payload;
    }

    if (trimmedVersion !== ENCRYPTION_VERSION) {
        throw new Error(`unsupported encryption version: ${trimmedVersion}`);
    }

    if (!payloadNonce) {
        throw new Error('encrypted payload missing nonce');
    }

    return decryptAESGCM(payload, payloadNonce);
}
