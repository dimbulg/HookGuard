import type Redis from 'ioredis';

/**
 * Ensures an ioredis client created with `lazyConnect: true` and
 * `enableOfflineQueue: false` completes its connection handshake before
 * commands are sent, avoiding cold-start "Stream isn't writeable" errors.
 */
export async function ensureRedisConnected(redis: Redis): Promise<void> {
    if (redis.status === 'ready') {
        return;
    }
    if (redis.status === 'wait' || redis.status === 'end' || redis.status === 'close') {
        await redis.connect();
        return;
    }

    await new Promise<void>((resolve, reject) => {
        const cleanup = () => {
            redis.off('ready', onReady);
            redis.off('error', onError);
            redis.off('close', onClose);
            redis.off('end', onEnd);
        };
        const onReady = () => {
            cleanup();
            resolve();
        };
        const onError = (error: Error) => {
            cleanup();
            reject(error);
        };
        const onClose = () => {
            cleanup();
            reject(new Error('Redis connection closed before ready'));
        };
        const onEnd = () => {
            cleanup();
            reject(new Error('Redis connection ended before ready'));
        };

        redis.once('ready', onReady);
        redis.once('error', onError);
        redis.once('close', onClose);
        redis.once('end', onEnd);
    });
}
