import { createCipheriv, randomBytes } from 'crypto';

const ENDPOINT_SECRET_ENCRYPTION_VERSION = 'aes-gcm-v1';
const GCM_TAG_BYTES = 16;
const GCM_NONCE_BYTES = 12;
const KEY_BYTES = 32;

function decodeBase64(input: string): Buffer {
    const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
    return Buffer.from(normalized, 'base64');
}

function loadEncryptionKey(): Buffer | null {
    const raw = process.env.HOOKGUARD_ENCRYPTION_KEY?.trim();
    if (!raw) {
        return null;
    }
    const key = decodeBase64(raw);
    if (key.length !== KEY_BYTES) {
        throw new Error(`HOOKGUARD_ENCRYPTION_KEY must decode to ${KEY_BYTES} bytes, got ${key.length}`);
    }
    return key;
}

type EncryptedEndpointSecret = {
    ciphertext: Buffer;
    nonce: Buffer;
    version: string;
};

export function encryptEndpointSecret(secret: string): EncryptedEndpointSecret {
    const key = loadEncryptionKey();
    if (!key) {
        throw new Error('HOOKGUARD_ENCRYPTION_KEY is required to store ingress_hmac_secret');
    }
    const nonce = randomBytes(GCM_NONCE_BYTES);
    const cipher = createCipheriv('aes-256-gcm', key, nonce);
    const ciphertext = Buffer.concat([cipher.update(secret, 'utf8'), cipher.final(), cipher.getAuthTag()]);
    if (ciphertext.length < GCM_TAG_BYTES) {
        throw new Error('encrypted ingress_hmac_secret is unexpectedly short');
    }
    return {
        ciphertext,
        nonce,
        version: ENDPOINT_SECRET_ENCRYPTION_VERSION,
    };
}

