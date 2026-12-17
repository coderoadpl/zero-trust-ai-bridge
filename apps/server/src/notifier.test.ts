import { createHmac } from 'node:crypto';
import { chmod, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';

import { createAesGcmEncryptor } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import { createDb, type DbHandle } from '#adapters/db/client.js';
import { NOTIFICATION_HEADERS, notificationPayloadSchema, type NotificationEvent } from '#core/contract/index.js';
import { serverEnvSchema, type NotificationOutboxPort } from '#core/server/index.js';

import {
  createWebhookNotifier,
  disabledNotifier,
  loadNotificationSecret,
  NOTIFICATION_RETRY_DELAYS_MS,
  NOTIFICATION_TIMEOUT_MS,
  notificationSignature,
} from './notifier.js';

const masterKey = Buffer.alloc(32).toString('base64');
const secret = 'whsec-0123456789abcdefghijklmnopqrstuvwxyz';
const projectId = '00000000-0000-4000-8000-000000000010';
const connectionId = '00000000-0000-4000-8000-000000000001';
const start = '2026-09-22T08:00:00.000Z';
const notifierTestTimeoutMs = 30_000;
const awaiting: NotificationEvent = {
  event: 'project.awaiting_approval',
  projectId,
  connectionId,
  counts: { items: 2, awaitingApproval: 2, failed: 0 },
  status: 'submitted',
};

interface Received {
  path: string;
  headers: IncomingMessage['headers'];
  body: string;
}

type Responder = (request: IncomingMessage, response: ServerResponse) => void;

interface Receiver {
  url: string;
  port: number;
  received: Received[];
  respondWith: (responder: Responder) => void;
  close: () => Promise<void>;
}

const cleanups: (() => Promise<void>)[] = [];

afterEach(async () => {
  vi.restoreAllMocks();
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

const listenOnEphemeral47xxx = async (server: Server): Promise<number> => {
  for (let attempt = 0; attempt < 50; attempt += 1) {
    const port = 47_000 + Math.floor(Math.random() * 1_000);
    const bound = await new Promise<boolean>((resolve) => {
      const onError = (): void => {
        resolve(false);
      };
      server.once('error', onError);
      server.listen(port, '127.0.0.1', () => {
        server.off('error', onError);
        resolve(true);
      });
    });
    if (bound) return port;
  }
  throw new Error('no free 47xxx port');
};

const startReceiver = async (): Promise<Receiver> => {
  const received: Received[] = [];
  let responder: Responder = (_request, response) => {
    response.writeHead(204).end();
  };
  const sockets = new Set<Socket>();
  const server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on('data', (chunk: Buffer) => chunks.push(chunk));
    request.on('end', () => {
      received.push({ path: request.url ?? '', headers: request.headers, body: Buffer.concat(chunks).toString('utf8') });
      responder(request, response);
    });
  });
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  const port = await listenOnEphemeral47xxx(server);
  const receiver: Receiver = {
    url: `http://127.0.0.1:${String(port)}/hook`,
    port,
    received,
    respondWith: (next) => {
      responder = next;
    },
    close: () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => {
          resolve();
        });
      }),
  };
  cleanups.push(receiver.close);
  return receiver;
};

const openDb = async (): Promise<DbHandle> => {
  const dataDir = await mkdtemp(join(tmpdir(), 'ztab-notifier-'));
  const db = await createDb(
    serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir }),
    createAesGcmEncryptor(masterKey),
    sha256Hasher,
  );
  await db.migrate();
  cleanups.push(async () => {
    await db.close();
    await rm(dataDir, { recursive: true, force: true });
  });
  return db;
};

const fakeClock = () => {
  let current = Date.parse(start);
  return {
    clock: { nowIso: () => new Date(current).toISOString() },
    advance: (ms: number) => {
      current += ms;
    },
    at: (ms: number) => new Date(Date.parse(start) + ms).toISOString(),
  };
};

const sequentialIds = () => {
  let next = 0;
  return {
    nextId: () => {
      next += 1;
      return `00000000-0000-4000-8000-${next.toString(16).padStart(12, '0')}`;
    },
  };
};

const setup = async (url: string, options: { timeoutMs?: number; outbox?: NotificationOutboxPort } = {}) => {
  const db = await openDb();
  const time = fakeClock();
  const { notifier, dispatcher } = createWebhookNotifier({
    url,
    secret,
    outbox: options.outbox ?? db.notificationOutbox,
    auditEvents: db.repositories.auditEvents,
    clock: time.clock,
    ids: sequentialIds(),
    ...(options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs }),
  });
  cleanups.push(dispatcher.close);
  const notificationAudits = async () =>
    (await db.repositories.auditEvents.list()).filter((event) => event.action.startsWith('notification.'));
  return { db, time, notifier, dispatcher, notificationAudits };
};

const closedPortUrl = async (): Promise<string> => {
  const receiver = await startReceiver();
  await receiver.close();
  return receiver.url;
};

const expectedSignature = (timestamp: string, body: string): string =>
  `v1=${createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex')}`;

describe('webhook notifier', () => {
  it('posts a strict payload signed with HMAC-SHA256 over timestamp and body, and audits the delivery without the secret', async () => {
    const receiver = await startReceiver();
    const { notifier, dispatcher, notificationAudits } = await setup(receiver.url);

    const queued = await notifier.enqueue(awaiting);
    expect(queued?.deliveryId).toMatch(/^[0-9a-f-]{36}$/u);
    await expect(dispatcher.dispatchDue()).resolves.toBe(1);

    expect(receiver.received).toHaveLength(1);
    const [request] = receiver.received;
    if (request === undefined) throw new Error('no request');
    const timestamp = String(Date.parse(start) / 1000);
    expect(request.path).toBe('/hook');
    expect(request.headers['content-type']).toBe('application/json');
    expect(request.headers[NOTIFICATION_HEADERS.delivery]).toBe(queued?.deliveryId);
    expect(request.headers[NOTIFICATION_HEADERS.timestamp]).toBe(timestamp);
    expect(request.headers[NOTIFICATION_HEADERS.signature]).toBe(expectedSignature(timestamp, request.body));
    expect(notificationSignature(secret, timestamp, request.body)).toBe(expectedSignature(timestamp, request.body));
    expect(notificationPayloadSchema.parse(JSON.parse(request.body))).toEqual({
      v: 1,
      deliveryId: queued?.deliveryId,
      at: start,
      ...awaiting,
    });

    const audits = await notificationAudits();
    expect(audits).toHaveLength(1);
    expect(audits[0]).toMatchObject({
      action: 'notification.delivered',
      actor: { kind: 'system' },
      subject: { projectId, connectionId },
      payload: { deliveryId: queued?.deliveryId, event: 'project.awaiting_approval', attempt: 1, httpStatus: 204 },
    });
    expect(JSON.stringify(audits)).not.toContain(secret);
    expect(JSON.stringify(audits)).not.toContain(receiver.url);
    await expect(notifier.lastDeliveryFailed()).resolves.toBe(false);
    await expect(dispatcher.dispatchDue()).resolves.toBe(0);
  }, notifierTestTimeoutMs);

  it('delivers an awaiting-approval event of a connection-less project and audits it without a connection subject', async () => {
    const receiver = await startReceiver();
    const { notifier, dispatcher, notificationAudits } = await setup(receiver.url);

    await notifier.enqueue({ ...awaiting, connectionId: null });
    await expect(dispatcher.dispatchDue()).resolves.toBe(1);

    const [request] = receiver.received;
    if (request === undefined) throw new Error('no request');
    expect(notificationPayloadSchema.parse(JSON.parse(request.body))).toMatchObject({ event: 'project.awaiting_approval', connectionId: null });
    const audits = await notificationAudits();
    expect(audits[0]?.subject).toEqual({ projectId });
  }, notifierTestTimeoutMs);

  it('retries at 30 s, 2 min, 10 min, 1 h and 6 h, then marks the delivery failed and audits every attempt', async () => {
    const stderr = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    const receiver = await startReceiver();
    receiver.respondWith((_request, response) => {
      response.writeHead(500).end('receiver broke');
    });
    const { notifier, dispatcher, time, notificationAudits } = await setup(receiver.url);
    const queued = await notifier.enqueue({ event: 'connection.needs_reconnect', connectionId });

    expect(NOTIFICATION_RETRY_DELAYS_MS).toEqual([30_000, 120_000, 600_000, 3_600_000, 21_600_000]);
    await expect(dispatcher.dispatchDue()).resolves.toBe(1);
    for (const delay of NOTIFICATION_RETRY_DELAYS_MS) {
      time.advance(delay - 1);
      await expect(dispatcher.dispatchDue()).resolves.toBe(0);
      time.advance(1);
      await expect(dispatcher.dispatchDue()).resolves.toBe(1);
    }
    time.advance(24 * 3_600_000);
    await expect(dispatcher.dispatchDue()).resolves.toBe(0);

    expect(receiver.received).toHaveLength(6);
    expect(new Set(receiver.received.map((request) => request.headers[NOTIFICATION_HEADERS.delivery]))).toEqual(
      new Set([queued?.deliveryId]),
    );
    for (const request of receiver.received) {
      const timestamp = String(request.headers[NOTIFICATION_HEADERS.timestamp]);
      expect(request.headers[NOTIFICATION_HEADERS.signature]).toBe(expectedSignature(timestamp, request.body));
    }
    expect(receiver.received.map((request) => Number(request.headers[NOTIFICATION_HEADERS.timestamp]) * 1000 - Date.parse(start))).toEqual([
      0, 30_000, 150_000, 750_000, 4_350_000, 25_950_000,
    ]);

    const audits = await notificationAudits();
    expect(audits.map((event) => event.action)).toEqual(Array.from({ length: 6 }, () => 'notification.failed'));
    expect(audits.map((event) => event.payload)).toEqual(
      [1, 2, 3, 4, 5, 6].map((attempt) => ({
        deliveryId: queued?.deliveryId,
        event: 'connection.needs_reconnect',
        attempt,
        httpStatus: 500,
        willRetry: attempt < 6,
      })),
    );
    expect(audits[5]?.subject).toEqual({ connectionId });
    expect(JSON.stringify(audits)).not.toContain(secret);
    await expect(notifier.lastDeliveryFailed()).resolves.toBe(true);
    expect(stderr.mock.calls.map((call) => String(call[0])).join('')).toContain('notification.gave_up');
  }, notifierTestTimeoutMs);

  it('follows no redirect and counts it as a failed attempt', async () => {
    const receiver = await startReceiver();
    receiver.respondWith((_request, response) => {
      response.writeHead(302, { location: `http://127.0.0.1:${String(receiver.port)}/elsewhere` }).end();
    });
    const { notifier, dispatcher, notificationAudits } = await setup(receiver.url);
    await notifier.enqueue({ event: 'test' });

    await expect(dispatcher.dispatchDue()).resolves.toBe(1);

    expect(receiver.received.map((request) => request.path)).toEqual(['/hook']);
    expect((await notificationAudits())[0]).toMatchObject({
      action: 'notification.failed',
      subject: {},
      payload: { attempt: 1, httpStatus: 302, willRetry: true },
    });
  }, notifierTestTimeoutMs);

  it('never reads the response body and abandons a silent receiver after the timeout', async () => {
    expect(NOTIFICATION_TIMEOUT_MS).toBe(5_000);
    const receiver = await startReceiver();
    receiver.respondWith((_request, response) => {
      response.writeHead(200, { 'content-type': 'text/plain' });
      response.write('a body that never ends');
    });
    const streaming = await setup(receiver.url, { timeoutMs: 2_000 });
    await streaming.notifier.enqueue({ event: 'test' });
    const startedAt = performance.now();
    await expect(streaming.dispatcher.dispatchDue()).resolves.toBe(1);
    expect(performance.now() - startedAt).toBeLessThan(1_500);
    expect((await streaming.notificationAudits())[0]).toMatchObject({ action: 'notification.delivered', payload: { httpStatus: 200 } });

    const silent = await startReceiver();
    silent.respondWith(() => undefined);
    const hanging = await setup(silent.url, { timeoutMs: 200 });
    await hanging.notifier.enqueue({ event: 'test' });
    await expect(hanging.dispatcher.dispatchDue()).resolves.toBe(1);
    expect((await hanging.notificationAudits())[0]).toMatchObject({
      action: 'notification.failed',
      payload: { attempt: 1, httpStatus: null, willRetry: true },
    });
  }, notifierTestTimeoutMs);

  it('treats an unreachable receiver as a failed attempt with no status', async () => {
    const { notifier, dispatcher, notificationAudits } = await setup(await closedPortUrl());
    await notifier.enqueue({ event: 'executor.crashed', projectId });

    await expect(dispatcher.dispatchDue()).resolves.toBe(1);

    expect((await notificationAudits())[0]).toMatchObject({
      action: 'notification.failed',
      subject: { projectId },
      payload: { event: 'executor.crashed', attempt: 1, httpStatus: null, willRetry: true },
    });
  }, notifierTestTimeoutMs);

  it('dedupes awaiting-approval deliveries per project and absorbs outbox failures', async () => {
    const receiver = await startReceiver();
    const { notifier } = await setup(receiver.url);
    await expect(notifier.enqueue(awaiting)).resolves.not.toBeNull();
    await expect(notifier.enqueue(awaiting)).resolves.toBeNull();
    await expect(notifier.enqueue({ event: 'test' })).resolves.not.toBeNull();
    await expect(notifier.enqueue({ event: 'test' })).resolves.not.toBeNull();

    const stderr = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    const failing = await setup(receiver.url, {
      outbox: {
        insert: () => Promise.reject(new Error('database is gone')),
        claimDue: () => Promise.reject(new Error('database is gone')),
        recordAttempt: () => Promise.resolve(),
        latestAttemptDelivered: () => Promise.resolve(null),
      },
    });
    await expect(failing.notifier.enqueue({ event: 'test' })).resolves.toBeNull();
    await expect(failing.notifier.lastDeliveryFailed()).resolves.toBe(false);
    await expect(failing.dispatcher.dispatchDue()).rejects.toThrow('database is gone');
    await expect(failing.dispatcher.close()).resolves.toBeUndefined();
    const logged = stderr.mock.calls.map((call) => String(call[0])).join('');
    expect(logged).toContain('notification.enqueue_failed');
    expect(logged).toContain('notification.dispatch_failed');
    expect(logged).not.toContain(secret);
  }, notifierTestTimeoutMs);

  it('dispatches on enqueue once started and on its poll interval, and stops on close', async () => {
    const receiver = await startReceiver();
    const db = await openDb();
    const { notifier, dispatcher } = createWebhookNotifier({
      url: receiver.url,
      secret,
      outbox: db.notificationOutbox,
      auditEvents: db.repositories.auditEvents,
      clock: { nowIso: () => new Date().toISOString() },
      ids: sequentialIds(),
      pollMs: 50,
    });
    await notifier.enqueue({ event: 'test' });
    expect(receiver.received).toHaveLength(0);
    dispatcher.start();
    dispatcher.start();
    await vi.waitFor(() => {
      expect(receiver.received).toHaveLength(1);
    });
    await notifier.enqueue({ event: 'test' });
    await vi.waitFor(() => {
      expect(receiver.received).toHaveLength(2);
    });
    await dispatcher.close();
    await notifier.enqueue({ event: 'test' });
    await new Promise((resolve) => setTimeout(resolve, 150));
    expect(receiver.received).toHaveLength(2);
  }, notifierTestTimeoutMs);

  it('keeps a disabled notifier inert', async () => {
    expect(disabledNotifier.enabled).toBe(false);
    await expect(disabledNotifier.enqueue({ event: 'test' })).resolves.toBeNull();
    await expect(disabledNotifier.lastDeliveryFailed()).resolves.toBe(false);
  });
});

describe('loadNotificationSecret', () => {
  const secretFile = async (contents: string, mode: number): Promise<string> => {
    const dir = await mkdtemp(join(tmpdir(), 'ztab-notify-secret-'));
    cleanups.push(() => rm(dir, { recursive: true, force: true }));
    const file = join(dir, 'secret');
    await writeFile(file, contents, { mode });
    await chmod(file, mode);
    return file;
  };

  it('returns the trimmed secret from a 0600 file of at least 32 bytes', async () => {
    await expect(loadNotificationSecret(await secretFile(`${secret}\n`, 0o600))).resolves.toBe(secret);
  });

  it('refuses a missing file, a directory, a group- or other-readable file and a short secret without echoing it', async () => {
    const missing = join(tmpdir(), 'ztab-notify-secret-missing', 'secret');
    await expect(loadNotificationSecret(missing)).rejects.toThrow('must be an existing regular file');
    await expect(loadNotificationSecret(tmpdir())).rejects.toThrow('must be an existing regular file');
    await expect(loadNotificationSecret(await secretFile(secret, 0o644))).rejects.toThrow('must have mode 0600; found 644');
    await expect(loadNotificationSecret(await secretFile(secret, 0o640))).rejects.toThrow('must have mode 0600; found 640');
    const short = 'too-short-secret';
    const refusal = loadNotificationSecret(await secretFile(`${short}\n`, 0o600));
    await expect(refusal).rejects.toThrow('must hold at least 32 bytes');
    await expect(refusal).rejects.not.toThrow(short);
  });
});
