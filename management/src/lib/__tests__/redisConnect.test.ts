import { EventEmitter } from 'node:events';
import { describe, expect, it, vi } from 'vitest';
import type Redis from 'ioredis';
import { ensureRedisConnected } from '@/lib/redisConnect';

describe('ensureRedisConnected', () => {
    it('returns immediately when status is already ready', async () => {
        const connect = vi.fn(async () => {});
        const redis = Object.assign(new EventEmitter(), { status: 'ready', connect }) as unknown as Redis;
        await ensureRedisConnected(redis);
        expect(connect).not.toHaveBeenCalled();
    });

    it('calls connect() when status is wait', async () => {
        const connect = vi.fn(async () => {});
        const redis = Object.assign(new EventEmitter(), { status: 'wait', connect }) as unknown as Redis;
        await ensureRedisConnected(redis);
        expect(connect).toHaveBeenCalledTimes(1);
    });

    it('waits for ready event when status is connecting', async () => {
        const emitter = new EventEmitter();
        const connect = vi.fn(async () => {});
        const redis = Object.assign(emitter, { status: 'connecting', connect }) as unknown as Redis;
        const promise = ensureRedisConnected(redis);
        emitter.emit('ready');
        await expect(promise).resolves.toBeUndefined();
        expect(connect).not.toHaveBeenCalled();
    });
});
