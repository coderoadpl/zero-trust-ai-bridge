import { afterEach, describe, expect, it, vi } from 'vitest';

import type { NotificationEvent } from '#core/contract/index.js';
import type { AuditAppendInput, NotificationDelivery, NotificationOutboxPort } from '#core/server/index.js';

import { startProjectSweep } from './sweeper.js';
import { createWebhookNotifier } from './notifier.js';

const releaseId = '00000000-0000-4000-8000-000000000081';
const profileId = '00000000-0000-4000-8000-000000000061';
const credentialId = '00000000-0000-4000-8000-000000000071';
const now = '2026-11-20T08:00:00.000Z';

afterEach(() => {
  vi.useRealTimers();
});

describe('release.awaiting_approval delivery', () => {
  it('is deduplicated per release and audited with the release, profile and credential as subject', async () => {
    const inserted: { dedupeKey: string | null; event: NotificationEvent }[] = [];
    const queued: NotificationDelivery[] = [];
    const outbox: NotificationOutboxPort = {
      insert: (input) => {
        inserted.push({ dedupeKey: input.dedupeKey, event: input.event });
        queued.push({ id: input.id, event: input.event, createdAt: input.createdAt, attempt: 1 });
        return Promise.resolve(true);
      },
      claimDue: () => Promise.resolve(queued.splice(0)),
      recordAttempt: () => Promise.resolve(),
      latestAttemptDelivered: () => Promise.resolve(true),
    };
    const audited: AuditAppendInput[] = [];
    const bodies: string[] = [];
    const { notifier, dispatcher } = createWebhookNotifier({
      url: 'http://127.0.0.1:47999/hook',
      secret: 'whsec-0123456789abcdefghijklmnopqrstuvwxyz',
      outbox,
      auditEvents: {
        append: (event) => {
          audited.push(event);
          return Promise.resolve({ ...event, seq: 1, payloadHash: 'p', prevHash: 'h', hash: 'h' });
        },
      },
      clock: { nowIso: () => now },
      ids: { nextId: () => '00000000-0000-4000-8000-0000000000d1' },
      fetchImpl: (_url, init) => {
        bodies.push(typeof init?.body === 'string' ? init.body : '');
        return Promise.resolve(new Response(null, { status: 204 }));
      },
    });
    const event: NotificationEvent = { event: 'release.awaiting_approval', releaseId, profileId, credentialId };
    expect(await notifier.enqueue(event)).toEqual({ deliveryId: '00000000-0000-4000-8000-0000000000d1' });
    await notifier.enqueue({ event: 'test' });
    expect(inserted.map((entry) => entry.dedupeKey)).toEqual([`release.awaiting_approval:${releaseId}`, null]);
    expect(await dispatcher.dispatchDue()).toBe(2);
    expect(audited.map((entry) => [entry.action, entry.subject])).toEqual([
      ['notification.delivered', { releaseId, profileId, credentialId }],
      ['notification.delivered', {}],
    ]);
    expect(JSON.parse(bodies[0] ?? '{}')).toMatchObject({ v: 1, event: 'release.awaiting_approval', releaseId, profileId, credentialId });
    await dispatcher.close();
  });
});

describe('release sweep', () => {
  it('settles overdue releases and lapsed leases on every tick when a release store is wired', () => {
    vi.useFakeTimers();
    const sweepReleases = vi.fn(() => Promise.resolve({ expired: 1, collectExpired: 0, leasesEnded: 0 }));
    const handle = startProjectSweep(
      {
        clock: { nowIso: () => now },
        ids: { nextId: () => '00000000-0000-4000-8000-000000000099' },
        ledgerRetentionDays: 0,
        maintenance: {
          countEncryptedBlobs: () => Promise.reject(new Error('unused')),
          rotateEncryptedBlobs: () => Promise.reject(new Error('unused')),
          sweepRetention: () => Promise.resolve({ records: 0, inputs: 0, preStates: 0, results: 0 }),
        },
        projects: { sweepExpired: () => Promise.resolve({ projects: 0, operations: 0 }) },
        secrets: { destroyExpiredVersions: () => Promise.resolve([]) },
        releases: { sweepReleases },
      },
      60,
    );
    vi.advanceTimersByTime(120_000);
    handle.close();
    expect(sweepReleases).toHaveBeenCalledTimes(2);
    expect(sweepReleases).toHaveBeenCalledWith(expect.objectContaining({ nowIso: now }));
  });
});
