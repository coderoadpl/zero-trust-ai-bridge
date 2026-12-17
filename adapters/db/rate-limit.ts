import { createHash } from 'node:crypto';

import { and, eq, sql } from 'drizzle-orm';
import type { NodePgDatabase } from 'drizzle-orm/node-postgres';
import type { PgliteDatabase } from 'drizzle-orm/pglite';
import { z } from 'zod';

import { err, ok, rateLimited } from '#core/domain/index.js';
import type { AppError, CredentialRateLimit, Result } from '#core/domain/index.js';
import type { GlobalRateLimitBucket, GlobalRateLimitPort, RateLimitPort } from '#core/server/index.js';

import * as schema from './schema.js';

type LedgerDb = PgliteDatabase<typeof schema> | NodePgDatabase<typeof schema>;

type Bucket =
  | 'requests_per_minute'
  | 'google_calls_per_minute'
  | 'google_calls_per_day'
  | 'failed_auth_peer'
  | 'failed_auth_credential'
  | 'failed_auth_owner_peer'
  | 'secret_calls_per_minute'
  | 'secret_calls_per_day';

const globalRateLimitId = '00000000-0000-4000-8000-000000000000';

const countSchema = z.object({ count: z.number() });

const keyUuid = (value: string): string => {
  const hex = createHash('sha256').update(value).digest('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
};

const minuteWindow = (nowIso: string): string => {
  const date = new Date(nowIso);
  date.setUTCSeconds(0, 0);
  return date.toISOString();
};

const previousMinuteWindow = (windowStartIso: string): string =>
  new Date(Date.parse(windowStartIso) - 60_000).toISOString();

const elapsedMinuteFraction = (nowIso: string, windowStartIso: string): number =>
  (Date.parse(nowIso) - Date.parse(windowStartIso)) / 60_000;

const dayWindow = (nowIso: string): string => {
  const date = new Date(nowIso);
  date.setUTCHours(0, 0, 0, 0);
  return date.toISOString();
};

const bucketCount = async (db: LedgerDb, keyId: string, bucket: Bucket, windowStart: string): Promise<number> => {
  const rows = await db
    .select({ count: schema.rateLimitCounters.count })
    .from(schema.rateLimitCounters)
    .where(
      and(
        eq(schema.rateLimitCounters.credentialId, keyId),
        eq(schema.rateLimitCounters.bucket, bucket),
        eq(schema.rateLimitCounters.windowStart, windowStart),
      ),
    );
  return rows[0]?.count ?? 0;
};

const checkBucket = async (
  db: LedgerDb,
  credentialId: string,
  bucket: Bucket,
  windowStart: string,
  limit: number,
  consume: boolean,
): Promise<Result<void, AppError>> => {
  if (limit <= 0) return err(rateLimited('Rate limit exceeded', { bucket, limit }));
  const current = await bucketCount(db, credentialId, bucket, windowStart);
  if (current >= limit) return err(rateLimited('Rate limit exceeded', { bucket, limit }));
  if (!consume) return ok(undefined);
  const consumed = await db.execute(sql`
    insert into rate_limit_counters (credential_id, bucket, window_start, count)
    values (${credentialId}, ${bucket}, ${windowStart}, 1)
    on conflict (credential_id, bucket, window_start)
    do update set count = rate_limit_counters.count + 1
    where rate_limit_counters.count < ${limit}
    returning count
  `);
  const returnedRows = Array.isArray(consumed) ? consumed : consumed.rows;
  return returnedRows.length === 0 ? err(rateLimited('Rate limit exceeded', { bucket, limit })) : ok(undefined);
};

interface BucketCharge {
  keyId: string;
  bucket: Bucket;
  windowStart: string;
  limit: number;
}

class BucketRefused extends Error {
  readonly refusal: AppError;

  constructor(refusal: AppError) {
    super(refusal.message);
    this.refusal = refusal;
  }
}

const consumeAll = async (db: LedgerDb, charges: readonly BucketCharge[]): Promise<Result<void, AppError>> => {
  try {
    await db.transaction(async (tx) => {
      for (const charge of charges) {
        const consumed = await checkBucket(tx, charge.keyId, charge.bucket, charge.windowStart, charge.limit, true);
        // why: throwing rolls back the units earlier buckets already took, so a refused call spends nothing
        if (!consumed.ok) throw new BucketRefused(consumed.error);
      }
    });
    return ok(undefined);
  } catch (cause) {
    if (cause instanceof BucketRefused) return err(cause.refusal);
    throw cause;
  }
};

const outboundCharges = (credentialId: string, limit: CredentialRateLimit, nowIso: string): readonly BucketCharge[] => [
  { keyId: credentialId, bucket: 'google_calls_per_minute', windowStart: minuteWindow(nowIso), limit: limit.googleCallsPerMinute },
  { keyId: credentialId, bucket: 'google_calls_per_day', windowStart: dayWindow(nowIso), limit: limit.googleCallsPerDay },
];

export const createRateLimitPort = (db: LedgerDb): RateLimitPort => ({
  consumeInboundRequest: (credentialId, limit, nowIso) =>
    checkBucket(db, credentialId, 'requests_per_minute', minuteWindow(nowIso), limit.requestsPerMinute, true),
  peekInboundBucket: (credentialId, limit, nowIso) =>
    checkBucket(db, credentialId, 'requests_per_minute', minuteWindow(nowIso), limit.requestsPerMinute, false),
  checkOutboundCall: (credentialId, limit, nowIso) => consumeAll(db, outboundCharges(credentialId, limit, nowIso)),
  peekFailedAuthentication: async (input) => {
    if (input.includePeer !== false) {
      const peer = await checkBucket(db, keyUuid(`peer:${input.peerKey}`), 'failed_auth_peer', minuteWindow(input.nowIso), input.limit, false);
      if (!peer.ok || input.credentialId === null) return peer;
    }
    if (input.credentialId === null) return ok(undefined);
    return checkBucket(db, input.credentialId, 'failed_auth_credential', minuteWindow(input.nowIso), input.limit, false);
  },
  consumeFailedAuthentication: async (input) => {
    if (input.includePeer !== false) {
      const peer = await checkBucket(db, keyUuid(`peer:${input.peerKey}`), 'failed_auth_peer', minuteWindow(input.nowIso), input.limit, true);
      if (!peer.ok || input.credentialId === null) return peer;
    }
    if (input.credentialId === null) return ok(undefined);
    return checkBucket(db, input.credentialId, 'failed_auth_credential', minuteWindow(input.nowIso), input.limit, true);
  },
  peekFailedOwnerAuthentication: (input) =>
    checkBucket(db, keyUuid(`owner-peer:${input.peerKey}`), 'failed_auth_owner_peer', minuteWindow(input.nowIso), input.limit, false),
  consumeFailedOwnerAuthentication: (input) =>
    checkBucket(db, keyUuid(`owner-peer:${input.peerKey}`), 'failed_auth_owner_peer', minuteWindow(input.nowIso), input.limit, true),
  claimFailedOwnerAuthenticationOverflow: async (input) =>
    (await checkBucket(db, keyUuid(`owner-peer:${input.peerKey}`), 'failed_auth_owner_peer', minuteWindow(input.nowIso), input.limit + 1, true)).ok,
  consumeSecretCall: (input) =>
    consumeAll(db, [
      ...outboundCharges(input.credentialId, input.credentialLimit, input.nowIso),
      { keyId: input.secretId, bucket: 'secret_calls_per_minute', windowStart: minuteWindow(input.nowIso), limit: input.secretLimit.callsPerMinute },
      { keyId: input.secretId, bucket: 'secret_calls_per_day', windowStart: dayWindow(input.nowIso), limit: input.secretLimit.callsPerDay },
    ]),
  secretBucketUsage: async (secretId, nowIso) => ({
    callsPerMinute: await bucketCount(db, secretId, 'secret_calls_per_minute', minuteWindow(nowIso)),
    callsPerDay: await bucketCount(db, secretId, 'secret_calls_per_day', dayWindow(nowIso)),
  }),
});

const globalRateLimitExceeded = (bucket: GlobalRateLimitBucket, limit: number): AppError =>
  rateLimited('Global request rate limit exceeded', { bucket, limit });

const consumeSlidingMinuteBucket = async (
  db: LedgerDb,
  bucket: GlobalRateLimitBucket,
  limit: number,
  nowIso: string,
): Promise<Result<void, AppError>> => {
  if (limit <= 0) return err(globalRateLimitExceeded(bucket, limit));
  const currentWindow = minuteWindow(nowIso);
  const previousWindow = previousMinuteWindow(currentWindow);
  const previousWeight = 1 - elapsedMinuteFraction(nowIso, currentWindow);
  const weightedPrevious = sql`coalesce((
    select count from rate_limit_counters
    where credential_id = ${globalRateLimitId}
      and bucket = ${bucket}
      and window_start = ${previousWindow}
  ), 0) * ${previousWeight}::double precision`;
  const consumed = await db.execute(sql`
    insert into rate_limit_counters (credential_id, bucket, window_start, count)
    select ${globalRateLimitId}, ${bucket}, ${currentWindow}, 1
    where (
      coalesce((
        select count from rate_limit_counters
        where credential_id = ${globalRateLimitId}
          and bucket = ${bucket}
          and window_start = ${currentWindow}
      ), 0)
      + ${weightedPrevious}
    ) < ${limit}
    on conflict (credential_id, bucket, window_start)
    do update set count = rate_limit_counters.count + 1
    where (rate_limit_counters.count + ${weightedPrevious}) < ${limit}
    returning count
  `);
  const returnedRows = Array.isArray(consumed) ? consumed : consumed.rows;
  if (returnedRows.length === 0) return err(globalRateLimitExceeded(bucket, limit));
  if (countSchema.safeParse(returnedRows[0]).data?.count === 1) {
    await db.execute(sql`
      delete from rate_limit_counters
      where credential_id = ${globalRateLimitId}
        and bucket = ${bucket}
        and window_start < ${previousWindow}
    `);
  }
  return ok(undefined);
};

export const createGlobalRateLimitPort = (db: LedgerDb): GlobalRateLimitPort => ({
  consume: (input) => consumeSlidingMinuteBucket(db, input.bucket, input.limit, input.nowIso),
});
