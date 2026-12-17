import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { sql } from 'drizzle-orm';
import { afterEach, describe, expect, it } from 'vitest';
import { z } from 'zod';

import { createAesGcmEncryptor } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import { serverEnvSchema } from '#core/server/index.js';

import { createDb } from './client.js';

const tempDirs: string[] = [];
const masterKey = Buffer.alloc(32).toString('base64');
const credentialId = '00000000-0000-4000-8000-000000000001';
const roomyCredential = { requestsPerMinute: 600, googleCallsPerMinute: 600, googleCallsPerDay: 20_000 };

const counterRowsSchema = z.object({
  rows: z.object({ bucket: z.string(), count: z.number() }).array(),
});

const okCount = (results: readonly { ok: boolean }[]): number => results.filter((result) => result.ok).length;

const tempDataDir = async (): Promise<string> => {
  const dir = await mkdtemp(join(tmpdir(), 'ztab-rate-limit-'));
  tempDirs.push(dir);
  return dir;
};

afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

describe('PGlite rate limit port', () => {
  it('counts inbound and outbound buckets separately across minute and day windows', async () => {
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: await tempDataDir() });
    const db = await createDb(env, createAesGcmEncryptor(masterKey), sha256Hasher);
    try {
      await db.migrate();
      await expect(
        db.rateLimits.peekInboundBucket(credentialId, { requestsPerMinute: 1 }, '2026-09-22T08:00:00.000Z'),
      ).resolves.toEqual({ ok: true, value: undefined });
      await expect(
        db.rateLimits.consumeInboundRequest(credentialId, { requestsPerMinute: 1 }, '2026-09-22T08:00:15.000Z'),
      ).resolves.toEqual({ ok: true, value: undefined });
      await expect(
        db.rateLimits.consumeInboundRequest(credentialId, { requestsPerMinute: 1 }, '2026-09-22T08:00:45.000Z'),
      ).resolves.toMatchObject({ ok: false, error: { code: 'rate_limited' } });
      await expect(
        db.rateLimits.checkOutboundCall(
          credentialId,
          { requestsPerMinute: 600, googleCallsPerMinute: 1, googleCallsPerDay: 2 },
          '2026-09-22T08:00:45.000Z',
        ),
      ).resolves.toEqual({ ok: true, value: undefined });
      await expect(
        db.rateLimits.checkOutboundCall(
          credentialId,
          { requestsPerMinute: 600, googleCallsPerMinute: 1, googleCallsPerDay: 2 },
          '2026-09-22T08:00:55.000Z',
        ),
      ).resolves.toMatchObject({ ok: false, error: { code: 'rate_limited' } });
      await expect(
        db.rateLimits.checkOutboundCall(
          credentialId,
          { requestsPerMinute: 600, googleCallsPerMinute: 1, googleCallsPerDay: 2 },
          '2026-09-22T08:01:00.000Z',
        ),
      ).resolves.toEqual({ ok: true, value: undefined });
      await expect(
        db.rateLimits.checkOutboundCall(
          credentialId,
          { requestsPerMinute: 600, googleCallsPerMinute: 10, googleCallsPerDay: 2 },
          '2026-09-22T08:02:00.000Z',
        ),
      ).resolves.toMatchObject({ ok: false, error: { code: 'rate_limited' } });
    } finally {
      await db.close();
    }
  }, 30_000);

  it('reports per-secret bucket usage for the current minute and day windows only', async () => {
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: await tempDataDir() });
    const db = await createDb(env, createAesGcmEncryptor(masterKey), sha256Hasher);
    try {
      await db.migrate();
      await expect(db.rateLimits.secretBucketUsage?.(credentialId, '2026-09-22T08:00:30.000Z')).resolves.toEqual({
        callsPerMinute: 0,
        callsPerDay: 0,
      });
      await db.execute(sql`
        insert into rate_limit_counters (credential_id, bucket, window_start, count) values
          (${credentialId}, 'secret_calls_per_minute', '2026-09-22T08:00:00.000Z', 3),
          (${credentialId}, 'secret_calls_per_minute', '2026-09-22T07:59:00.000Z', 9),
          (${credentialId}, 'secret_calls_per_day', '2026-09-22T00:00:00.000Z', 12),
          (${credentialId}, 'google_calls_per_minute', '2026-09-22T08:00:00.000Z', 40)
      `);
      await expect(db.rateLimits.secretBucketUsage?.(credentialId, '2026-09-22T08:00:30.000Z')).resolves.toEqual({
        callsPerMinute: 3,
        callsPerDay: 12,
      });
    } finally {
      await db.close();
    }
  }, 30_000);

  it('keeps the minute and day outbound buckets independent at midnight', async () => {
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: await tempDataDir() });
    const db = await createDb(env, createAesGcmEncryptor(masterKey), sha256Hasher);
    try {
      await db.migrate();
      await expect(
        db.rateLimits.checkOutboundCall(
          credentialId,
          { requestsPerMinute: 600, googleCallsPerMinute: 1, googleCallsPerDay: 5 },
          '2026-09-22T00:00:30.000Z',
        ),
      ).resolves.toEqual({ ok: true, value: undefined });

      const counters = counterRowsSchema.parse(
        await db.execute(sql`select bucket, count from rate_limit_counters order by bucket`),
      );

      expect(counters.rows).toEqual([
        { bucket: 'google_calls_per_day', count: 1 },
        { bucket: 'google_calls_per_minute', count: 1 },
      ]);
    } finally {
      await db.close();
    }
  }, 30_000);

  it('never lets concurrent consumers exceed the inbound limit', async () => {
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: await tempDataDir() });
    const db = await createDb(env, createAesGcmEncryptor(masterKey), sha256Hasher);
    try {
      await db.migrate();
      const results = await Promise.all(
        Array.from({ length: 50 }, () =>
          db.rateLimits.consumeInboundRequest(credentialId, { requestsPerMinute: 5 }, '2026-09-22T08:00:00.000Z'),
        ),
      );

      expect(okCount(results)).toBe(5);
      expect(results.length - okCount(results)).toBe(45);
      const counters = counterRowsSchema.parse(
        await db.execute(sql`select bucket, count from rate_limit_counters order by bucket`),
      );
      expect(counters.rows).toEqual([{ bucket: 'requests_per_minute', count: 5 }]);
    } finally {
      await db.close();
    }
  }, 30_000);

  it('never lets concurrent outbound callers exceed the google quota', async () => {
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: await tempDataDir() });
    const db = await createDb(env, createAesGcmEncryptor(masterKey), sha256Hasher);
    try {
      await db.migrate();
      const results = await Promise.all(
        Array.from({ length: 50 }, () =>
          db.rateLimits.checkOutboundCall(
            credentialId,
            { requestsPerMinute: 600, googleCallsPerMinute: 3, googleCallsPerDay: 20_000 },
            '2026-09-22T08:00:00.000Z',
          ),
        ),
      );

      expect(okCount(results)).toBe(3);
      const counters = counterRowsSchema.parse(
        await db.execute(sql`select bucket, count from rate_limit_counters where bucket = 'google_calls_per_minute'`),
      );
      expect(counters.rows).toEqual([{ bucket: 'google_calls_per_minute', count: 3 }]);
    } finally {
      await db.close();
    }
  }, 30_000);

  it('tracks failed authentication buckets by peer and credential id', async () => {
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: await tempDataDir() });
    const db = await createDb(env, createAesGcmEncryptor(masterKey), sha256Hasher);
    try {
      await db.migrate();
      const input = {
        peerKey: '203.0.113.7',
        credentialId,
        limit: 2,
        nowIso: '2026-09-22T08:00:00.000Z',
      };
      await expect(db.rateLimits.peekFailedAuthentication?.(input)).resolves.toEqual({ ok: true, value: undefined });
      await expect(db.rateLimits.consumeFailedAuthentication?.(input)).resolves.toEqual({ ok: true, value: undefined });
      await expect(db.rateLimits.consumeFailedAuthentication?.(input)).resolves.toEqual({ ok: true, value: undefined });
      await expect(db.rateLimits.peekFailedAuthentication?.(input)).resolves.toMatchObject({
        ok: false,
        error: { code: 'rate_limited' },
      });
      const peerOnly = { ...input, credentialId: null, peerKey: '198.51.100.9' };
      await expect(db.rateLimits.consumeFailedAuthentication?.(peerOnly)).resolves.toEqual({ ok: true, value: undefined });
      const counters = counterRowsSchema.parse(
        await db.execute(sql`select bucket, count from rate_limit_counters where bucket like 'failed_auth_%' order by bucket, count`),
      );
      expect(counters.rows).toEqual([
        { bucket: 'failed_auth_credential', count: 2 },
        { bucket: 'failed_auth_peer', count: 1 },
        { bucket: 'failed_auth_peer', count: 2 },
      ]);
    } finally {
      await db.close();
    }
  }, 30_000);

  it('tracks owner failed authentication in a separate peer bucket', async () => {
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: await tempDataDir() });
    const db = await createDb(env, createAesGcmEncryptor(masterKey), sha256Hasher);
    try {
      await db.migrate();
      const input = {
        peerKey: '127.0.0.1',
        limit: 1,
        nowIso: '2026-09-22T08:00:00.000Z',
      };
      await expect(db.rateLimits.consumeFailedOwnerAuthentication?.({ ...input, limit: 0 })).resolves.toMatchObject({
        ok: false,
        error: { code: 'rate_limited', details: { bucket: 'failed_auth_owner_peer' } },
      });
      await expect(db.rateLimits.peekFailedOwnerAuthentication?.(input)).resolves.toEqual({ ok: true, value: undefined });
      await expect(db.rateLimits.consumeFailedOwnerAuthentication?.(input)).resolves.toEqual({ ok: true, value: undefined });
      await expect(db.rateLimits.peekFailedOwnerAuthentication?.(input)).resolves.toMatchObject({
        ok: false,
        error: { code: 'rate_limited', details: { bucket: 'failed_auth_owner_peer' } },
      });
      const counters = counterRowsSchema.parse(
        await db.execute(sql`select bucket, count from rate_limit_counters where bucket = 'failed_auth_owner_peer'`),
      );
      expect(counters.rows).toEqual([{ bucket: 'failed_auth_owner_peer', count: 1 }]);

      await expect(db.rateLimits.claimFailedOwnerAuthenticationOverflow?.(input)).resolves.toBe(true);
      await expect(db.rateLimits.claimFailedOwnerAuthenticationOverflow?.(input)).resolves.toBe(false);
      await expect(db.rateLimits.peekFailedOwnerAuthentication?.(input)).resolves.toMatchObject({ ok: false });
      const nextWindow = { ...input, nowIso: '2026-09-22T08:01:00.000Z' };
      await expect(db.rateLimits.consumeFailedOwnerAuthentication?.(nextWindow)).resolves.toEqual({ ok: true, value: undefined });
      const concurrentClaims = await Promise.all(
        Array.from({ length: 5 }, () => db.rateLimits.claimFailedOwnerAuthenticationOverflow?.(nextWindow) ?? Promise.resolve(false)),
      );
      expect(concurrentClaims.filter((claimed) => claimed)).toHaveLength(1);
    } finally {
      await db.close();
    }
  }, 30_000);

  it('keeps the global buckets under the reserved id with a two-window sliding approximation', async () => {
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: await tempDataDir() });
    const db = await createDb(env, createAesGcmEncryptor(masterKey), sha256Hasher);
    const consume = (bucket: 'global_requests_per_minute' | 'global_owner_requests_per_minute', nowIso: string, times: number) =>
      Promise.all(Array.from({ length: times }, () => db.globalRateLimits.consume({ bucket, limit: 4, nowIso })));
    try {
      await db.migrate();
      await expect(
        db.globalRateLimits.consume({ bucket: 'global_requests_per_minute', limit: 0, nowIso: '2026-09-22T08:00:00.000Z' }),
      ).resolves.toMatchObject({ ok: false, error: { code: 'rate_limited', details: { bucket: 'global_requests_per_minute', limit: 0 } } });

      expect(okCount(await consume('global_requests_per_minute', '2026-09-22T07:58:30.000Z', 1))).toBe(1);
      expect(okCount(await consume('global_requests_per_minute', '2026-09-22T08:00:50.000Z', 6))).toBe(4);
      expect(okCount(await consume('global_owner_requests_per_minute', '2026-09-22T08:00:50.000Z', 1))).toBe(1);
      expect(okCount(await consume('global_requests_per_minute', '2026-09-22T08:01:00.000Z', 3))).toBe(0);
      expect(okCount(await consume('global_requests_per_minute', '2026-09-22T08:01:30.000Z', 3))).toBe(2);
      expect(okCount(await consume('global_requests_per_minute', '2026-09-22T08:01:45.000Z', 3))).toBe(1);
      expect(okCount(await consume('global_requests_per_minute', '2026-09-22T08:03:00.000Z', 5))).toBe(4);

      const counters = z
        .object({ rows: z.object({ credential_id: z.string(), bucket: z.string(), window_minute: z.string(), count: z.number() }).array() })
        .parse(
          await db.execute(
            sql`select credential_id, bucket, to_char(window_start at time zone 'UTC', 'HH24:MI') as window_minute, count from rate_limit_counters where bucket like 'global_%' order by bucket, window_start`,
          ),
        );
      expect(counters.rows).toEqual([
        {
          credential_id: '00000000-0000-4000-8000-000000000000',
          bucket: 'global_owner_requests_per_minute',
          window_minute: '08:00',
          count: 1,
        },
        {
          credential_id: '00000000-0000-4000-8000-000000000000',
          bucket: 'global_requests_per_minute',
          window_minute: '08:03',
          count: 4,
        },
      ]);
    } finally {
      await db.close();
    }
  }, 30_000);

  it('rejects instead of counting when the counter table is unavailable', async () => {
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: await tempDataDir() });
    const db = await createDb(env, createAesGcmEncryptor(masterKey), sha256Hasher);
    try {
      await db.migrate();
      await db.execute(sql`drop table rate_limit_counters`);
      await expect(
        db.globalRateLimits.consume({ bucket: 'global_requests_per_minute', limit: 4, nowIso: '2026-09-22T08:00:00.000Z' }),
      ).rejects.toThrow();
      await expect(db.rateLimits.checkOutboundCall(credentialId, roomyCredential, '2026-09-22T08:00:00.000Z')).rejects.toThrow();
    } finally {
      await db.close();
    }
  }, 30_000);
});
