import { and, asc, desc, eq, inArray, isNotNull, lte, sql } from 'drizzle-orm';
import type { NodePgDatabase } from 'drizzle-orm/node-postgres';
import type { PgliteDatabase } from 'drizzle-orm/pglite';

import { notificationEventSchema } from '#core/contract/index.js';
import type { NotificationAttemptOutcome, NotificationOutboxPort } from '#core/server/index.js';

import * as schema from './schema.js';

type LedgerDb = PgliteDatabase<typeof schema> | NodePgDatabase<typeof schema>;

const iso = (value: string): string => new Date(value).toISOString();

const outcomeColumns = (outcome: NotificationAttemptOutcome, nowIso: string) => {
  switch (outcome.kind) {
    case 'delivered':
      return { status: 'delivered' as const, nextAttemptAt: null, finishedAt: nowIso };
    case 'failed':
      return { status: 'failed' as const, nextAttemptAt: null, finishedAt: nowIso };
    case 'retry':
      return { status: 'pending' as const, nextAttemptAt: outcome.nextAttemptAt, finishedAt: null };
  }
};

export const createNotificationOutbox = (db: LedgerDb): NotificationOutboxPort => ({
  insert: async (input) => {
    const inserted = await db
      .insert(schema.notificationDeliveries)
      .values({
        id: input.id,
        event: input.event.event,
        dedupeKey: input.dedupeKey,
        payload: notificationEventSchema.parse(input.event),
        status: 'pending',
        attempts: 0,
        createdAt: input.createdAt,
        nextAttemptAt: input.createdAt,
      })
      .onConflictDoNothing()
      .returning();
    return inserted.length > 0;
  },
  claimDue: async (input) => {
    const due = db
      .select({ id: schema.notificationDeliveries.id })
      .from(schema.notificationDeliveries)
      .where(
        and(
          eq(schema.notificationDeliveries.status, 'pending'),
          lte(schema.notificationDeliveries.nextAttemptAt, input.nowIso),
        ),
      )
      .orderBy(asc(schema.notificationDeliveries.nextAttemptAt), asc(schema.notificationDeliveries.createdAt))
      .limit(input.limit)
      .for('update', { skipLocked: true });
    const claimed = await db
      .update(schema.notificationDeliveries)
      .set({
        attempts: sql`${schema.notificationDeliveries.attempts} + 1`,
        nextAttemptAt: input.leaseUntilIso,
      })
      .where(inArray(schema.notificationDeliveries.id, due))
      .returning();
    return claimed
      .map((row) => ({
        id: row.id,
        event: notificationEventSchema.parse(row.payload),
        createdAt: iso(row.createdAt),
        attempt: row.attempts,
      }))
      .sort((left, right) => left.createdAt.localeCompare(right.createdAt));
  },
  recordAttempt: async (input) => {
    await db
      .update(schema.notificationDeliveries)
      .set({ ...outcomeColumns(input.outcome, input.nowIso), lastHttpStatus: input.httpStatus, lastAttemptAt: input.nowIso })
      .where(
        and(
          eq(schema.notificationDeliveries.id, input.id),
          eq(schema.notificationDeliveries.attempts, input.attempt),
          eq(schema.notificationDeliveries.status, 'pending'),
        ),
      );
  },
  latestAttemptDelivered: async () => {
    const rows = await db
      .select({ status: schema.notificationDeliveries.status })
      .from(schema.notificationDeliveries)
      .where(isNotNull(schema.notificationDeliveries.lastAttemptAt))
      .orderBy(desc(schema.notificationDeliveries.lastAttemptAt))
      .limit(1);
    const latest = rows[0];
    return latest === undefined ? null : latest.status === 'delivered';
  },
});
