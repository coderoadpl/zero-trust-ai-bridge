import { createHmac } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';

import { NOTIFICATION_HEADERS, notificationPayloadSchema, type NotificationEvent } from '#core/contract/index.js';
import type {
  AuditAppendInput,
  Clock,
  IdGenerator,
  LedgerRepositories,
  NotificationAttemptOutcome,
  NotificationDelivery,
  NotificationOutboxPort,
  NotifierPort,
} from '#core/server/index.js';

import { logError, logWarn } from './logger.js';

export const NOTIFICATION_RETRY_DELAYS_MS = [30_000, 120_000, 600_000, 3_600_000, 21_600_000] as const;
export const NOTIFICATION_TIMEOUT_MS = 5_000;
const MIN_SECRET_BYTES = 32;
const CLAIM_LEASE_MS = 60_000;
const CLAIM_BATCH = 20;
const DEFAULT_POLL_MS = 5_000;

export const loadNotificationSecret = async (path: string): Promise<string> => {
  const info = await stat(path).catch(() => null);
  if (info === null || !info.isFile()) throw new Error('ZTAB_NOTIFY_WEBHOOK_SECRET_FILE must be an existing regular file');
  const mode = info.mode & 0o777;
  if ((mode & 0o077) !== 0) {
    throw new Error(`ZTAB_NOTIFY_WEBHOOK_SECRET_FILE must have mode 0600; found ${mode.toString(8)}`);
  }
  const secret = (await readFile(path, 'utf8')).trim();
  if (Buffer.byteLength(secret, 'utf8') < MIN_SECRET_BYTES) {
    throw new Error(`ZTAB_NOTIFY_WEBHOOK_SECRET_FILE must hold at least ${String(MIN_SECRET_BYTES)} bytes`);
  }
  return secret;
};

export const notificationSignature = (secret: string, timestamp: string, body: string): string =>
  `v1=${createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex')}`;

export const disabledNotifier: NotifierPort = {
  enabled: false,
  enqueue: () => Promise.resolve(null),
  lastDeliveryFailed: () => Promise.resolve(false),
};

export interface NotificationDispatcher {
  start: () => void;
  dispatchDue: () => Promise<number>;
  close: () => Promise<void>;
}

interface WebhookNotifierInput {
  url: string;
  secret: string;
  outbox: NotificationOutboxPort;
  auditEvents: Pick<LedgerRepositories['auditEvents'], 'append'>;
  clock: Clock;
  ids: IdGenerator;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  pollMs?: number;
}

const addMs = (iso: string, ms: number): string => new Date(Date.parse(iso) + ms).toISOString();

const dedupeKeyFor = (event: NotificationEvent): string | null => {
  if (event.event === 'project.awaiting_approval') return `${event.event}:${event.projectId}`;
  return event.event === 'release.awaiting_approval' ? `${event.event}:${event.releaseId}` : null;
};

const auditSubjectFor = (event: NotificationEvent): AuditAppendInput['subject'] => ({
  ...('projectId' in event ? { projectId: event.projectId } : {}),
  ...('connectionId' in event && event.connectionId !== null ? { connectionId: event.connectionId } : {}),
  ...('releaseId' in event ? { releaseId: event.releaseId, profileId: event.profileId, credentialId: event.credentialId } : {}),
});

const attemptOutcome = (delivered: boolean, attempt: number, finishedAt: string): NotificationAttemptOutcome => {
  if (delivered) return { kind: 'delivered' };
  const delay = NOTIFICATION_RETRY_DELAYS_MS[attempt - 1];
  return delay === undefined ? { kind: 'failed' } : { kind: 'retry', nextAttemptAt: addMs(finishedAt, delay) };
};

export const createWebhookNotifier = (
  input: WebhookNotifierInput,
): { notifier: NotifierPort; dispatcher: NotificationDispatcher } => {
  const fetchImpl = input.fetchImpl ?? fetch;
  const timeoutMs = input.timeoutMs ?? NOTIFICATION_TIMEOUT_MS;
  let interval: ReturnType<typeof setInterval> | null = null;
  let chain: Promise<unknown> = Promise.resolve();
  let queued: Promise<number> | null = null;

  const post = async (delivery: NotificationDelivery): Promise<number | null> => {
    const body = JSON.stringify(
      notificationPayloadSchema.parse({ v: 1, deliveryId: delivery.id, at: delivery.createdAt, ...delivery.event }),
    );
    const timestamp = String(Math.floor(Date.parse(input.clock.nowIso()) / 1000));
    try {
      const response = await fetchImpl(input.url, {
        method: 'POST',
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs),
        headers: {
          'content-type': 'application/json',
          [NOTIFICATION_HEADERS.delivery]: delivery.id,
          [NOTIFICATION_HEADERS.timestamp]: timestamp,
          [NOTIFICATION_HEADERS.signature]: notificationSignature(input.secret, timestamp, body),
        },
        body,
      });
      await response.body?.cancel().catch(() => undefined);
      return response.status;
    } catch {
      return null;
    }
  };

  const attempt = async (delivery: NotificationDelivery): Promise<void> => {
    const httpStatus = await post(delivery);
    const delivered = httpStatus !== null && httpStatus >= 200 && httpStatus < 300;
    const finishedAt = input.clock.nowIso();
    const outcome = attemptOutcome(delivered, delivery.attempt, finishedAt);
    await input.outbox.recordAttempt({ id: delivery.id, attempt: delivery.attempt, httpStatus, nowIso: finishedAt, outcome });
    await input.auditEvents.append({
      id: input.ids.nextId(),
      at: finishedAt,
      actor: { kind: 'system' },
      action: delivered ? 'notification.delivered' : 'notification.failed',
      subject: auditSubjectFor(delivery.event),
      callKind: null,
      payload: {
        deliveryId: delivery.id,
        event: delivery.event.event,
        attempt: delivery.attempt,
        httpStatus,
        ...(delivered ? {} : { willRetry: outcome.kind === 'retry' }),
      },
    });
    if (outcome.kind === 'failed') {
      logWarn({ level: 'warn', event: 'notification.gave_up', deliveryId: delivery.id, attempts: delivery.attempt, httpStatus });
    }
  };

  const runOnce = async (): Promise<number> => {
    queued = null;
    const nowIso = input.clock.nowIso();
    const due = await input.outbox.claimDue({ nowIso, leaseUntilIso: addMs(nowIso, CLAIM_LEASE_MS), limit: CLAIM_BATCH });
    for (const delivery of due) await attempt(delivery);
    return due.length;
  };

  const dispatchDue = (): Promise<number> => {
    if (queued !== null) return queued;
    const run = chain.then(runOnce);
    queued = run;
    chain = run.catch(() => {
      logError({ level: 'error', event: 'notification.dispatch_failed' });
    });
    return run;
  };

  const kick = (): void => {
    if (interval !== null) dispatchDue().catch(() => undefined);
  };

  const notifier: NotifierPort = {
    enabled: true,
    enqueue: async (event) => {
      const id = input.ids.nextId();
      try {
        const inserted = await input.outbox.insert({ id, event, dedupeKey: dedupeKeyFor(event), createdAt: input.clock.nowIso() });
        if (!inserted) return null;
        kick();
        return { deliveryId: id };
      } catch {
        logError({ level: 'error', event: 'notification.enqueue_failed', notificationEvent: event.event });
        return null;
      }
    },
    lastDeliveryFailed: async () => (await input.outbox.latestAttemptDelivered()) === false,
  };

  const dispatcher: NotificationDispatcher = {
    start: () => {
      if (interval !== null) return;
      interval = setInterval(kick, input.pollMs ?? DEFAULT_POLL_MS);
      interval.unref();
      kick();
    },
    dispatchDue,
    close: async () => {
      if (interval !== null) clearInterval(interval);
      interval = null;
      await chain;
    },
  };

  return { notifier, dispatcher };
};
