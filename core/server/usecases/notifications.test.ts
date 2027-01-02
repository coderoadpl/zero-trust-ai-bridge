import { describe, expect, it } from 'vitest';

import type { NotificationEvent } from '#core/contract/index.js';
import type { Credential, Project } from '#core/domain/index.js';

import type { NotifierPort, OperationRecordPlaintext } from '../ports.js';
import {
  awaitingApprovalEvent,
  executionFailedEvent,
  reconcileAwaitingApprovalNotifications,
  sendTestNotification,
} from './notifications.js';

const projectId = '00000000-0000-4000-8000-000000000010';
const otherProjectId = '00000000-0000-4000-8000-000000000011';
const connectionId = '00000000-0000-4000-8000-000000000001';
const deliveryId = '00000000-0000-4000-8000-0000000000f1';
const now = '2026-09-22T08:00:00.000Z';
const owner = { actor: { kind: 'owner', authId: null } } as const;

const agentCredential: Credential = {
  id: '00000000-0000-4000-8000-000000000002',
  name: 'agent',
  connectionId,
  secretHash: 'hash',
  executionMode: 'approval',
  grants: [],
  expiresAt: null,
  rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1_200, googleCallsPerDay: 20_000 },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: now,
  lastUsedAt: now,
};

const project = (overrides: Partial<Project> = {}): Project => ({
  id: projectId,
  name: 'Quarterly invoices for ACME',
  credentialId: agentCredential.id,
  connectionId,
  status: 'submitted',
  note: 'Do not tell anyone',
  createdAt: now,
  submittedAt: now,
  decidedAt: null,
  startedAt: null,
  finishedAt: null,
  expiresAt: null,
  projectHash: 'hash',
  previewedAt: null,
  boundExecutionMode: null,
  boundAllowHighRiskAuto: null,
  ...overrides,
});

type Counted = Pick<OperationRecordPlaintext, 'kind' | 'status'>;

const operations: readonly Counted[] = [
  { kind: 'write', status: 'proposed' },
  { kind: 'write', status: 'proposed' },
  { kind: 'write', status: 'failed' },
  { kind: 'read', status: 'executed' },
];

const recordingNotifier = (options: { enabled?: boolean; enqueueResult?: { deliveryId: string } | null } = {}) => {
  const events: NotificationEvent[] = [];
  const notifier: NotifierPort = {
    enabled: options.enabled ?? true,
    enqueue: (event) => {
      events.push(event);
      return Promise.resolve(options.enqueueResult === undefined ? { deliveryId } : options.enqueueResult);
    },
    lastDeliveryFailed: () => Promise.resolve(false),
  };
  return { events, notifier };
};

describe('notification events', () => {
  it('counts only write items and carries ids, counts and status, never the project name or note', () => {
    const event = awaitingApprovalEvent(project(), operations);
    expect(event).toEqual({
      event: 'project.awaiting_approval',
      projectId,
      connectionId,
      counts: { items: 3, awaitingApproval: 2, failed: 1 },
      status: 'submitted',
    });
    expect(JSON.stringify(event)).not.toMatch(/Quarterly|ACME|Do not tell/u);
    expect(awaitingApprovalEvent(project({ status: 'executing' }), operations)).toBeNull();
    expect(awaitingApprovalEvent(project(), [{ kind: 'write', status: 'approved' }])).toBeNull();
  });

  it('reports failed and partially failed terminal statuses only', () => {
    expect(executionFailedEvent(project({ status: 'partially_failed' }), operations)).toMatchObject({
      event: 'project.execution_failed',
      status: 'partially_failed',
      counts: { failed: 1 },
    });
    expect(executionFailedEvent(project({ status: 'failed' }), operations)).toMatchObject({ status: 'failed' });
    expect(executionFailedEvent(project({ status: 'executed' }), operations)).toBeNull();
  });
});

describe('sendTestNotification', () => {
  it('enqueues a test delivery for the owner only', async () => {
    const { events, notifier } = recordingNotifier();
    await expect(sendTestNotification({ notifier }, owner)).resolves.toEqual({ ok: true, value: { deliveryId, event: 'test' } });
    expect(events).toEqual([{ event: 'test' }]);
    await expect(
      sendTestNotification({ notifier }, { actor: { kind: 'agent', credential: agentCredential } }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'forbidden' } });
    expect(events).toHaveLength(1);
  });

  it('refuses with validation while notifications are off and maps an enqueue failure to internal', async () => {
    const disabled = recordingNotifier({ enabled: false });
    await expect(sendTestNotification({ notifier: disabled.notifier }, owner)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'notifications_off' } },
    });
    expect(disabled.events).toEqual([]);
    const failing = recordingNotifier({ enqueueResult: null });
    await expect(sendTestNotification({ notifier: failing.notifier }, owner)).resolves.toMatchObject({
      ok: false,
      error: { code: 'internal' },
    });
  });
});

describe('reconcileAwaitingApprovalNotifications', () => {
  const ledger = (projects: readonly Project[]) => ({
    clock: { nowIso: () => now },
    projects: { list: () => Promise.resolve(projects) },
    operationRecords: {
      listByProjectId: (id: string) =>
        Promise.resolve(id === projectId ? operations.map((operation, index) => ({ ...fullRecord(index), ...operation })) : []),
    },
  });

  it('enqueues awaiting-approval deliveries for submitted projects with proposed items', async () => {
    const { events, notifier } = recordingNotifier();
    const enqueued = await reconcileAwaitingApprovalNotifications({
      notifier,
      ...ledger([project(), project({ id: otherProjectId }), project({ id: otherProjectId, status: 'executed' })]),
    });
    expect(enqueued).toBe(1);
    expect(events).toEqual([expect.objectContaining({ event: 'project.awaiting_approval', projectId })]);
  });

  it.each(['2026-09-22T10:00:00.000Z', '2026-09-22T09:00:00.000Z'])(
    'skips expired projects on restart and sends one reminder for the submission expiring at %s',
    async (expiresAt) => {
      const reminders = new Map<string, NotificationEvent>();
      const notifier: NotifierPort = {
        enabled: true,
        enqueue: (event) => {
          if (event.event !== 'project.awaiting_approval') throw new Error('Unexpected notification');
          if (reminders.has(event.projectId)) return Promise.resolve(null);
          reminders.set(event.projectId, event);
          return Promise.resolve({ deliveryId });
        },
        lastDeliveryFailed: () => Promise.resolve(false),
      };
      const loaded: string[] = [];
      const deps = {
        ...ledger([project({ expiresAt: '2026-09-22T08:59:59.999Z' }), project({ id: otherProjectId, expiresAt })]),
        clock: { nowIso: () => '2026-09-22T09:00:00.000Z' },
        notifier,
        operationRecords: {
          listByProjectId: (id: string) => {
            loaded.push(id);
            return Promise.resolve([{ ...fullRecord(0), projectId: id }]);
          },
        },
      };
      const first = await reconcileAwaitingApprovalNotifications(deps);
      const second = await reconcileAwaitingApprovalNotifications(deps);
      expect([...reminders.keys()]).toEqual([otherProjectId]);
      expect([first, second]).toEqual([1, 0]);
      expect(loaded).toEqual([otherProjectId, otherProjectId]);
    },
  );

  it('counts only deliveries the outbox accepted and does nothing while notifications are off', async () => {
    const existing = recordingNotifier({ enqueueResult: null });
    await expect(reconcileAwaitingApprovalNotifications({ notifier: existing.notifier, ...ledger([project()]) })).resolves.toBe(0);
    expect(existing.events).toHaveLength(1);
    const disabled = recordingNotifier({ enabled: false });
    await expect(reconcileAwaitingApprovalNotifications({ notifier: disabled.notifier, ...ledger([project()]) })).resolves.toBe(0);
    expect(disabled.events).toEqual([]);
  });
});

const fullRecord = (index: number): OperationRecordPlaintext => ({
  id: `00000000-0000-4000-8000-00000000010${String(index)}`,
  projectId,
  sequence: index + 1,
  operationId: 'gmail.messages.modify',
  kind: 'write',
  clientRef: null,
  input: { id: 'secret-message-id', body: 'mail content' },
  inputHash: 'hash',
  status: 'proposed',
  preState: null,
  preStateHash: null,
  preStatePurgedAt: null,
  preview: null,
  previewedAt: null,
  resultPreview: null,
  result: null,
  error: null,
  attempts: 0,
  undoesOperationId: null,
  undoneByOperationId: null,
  boundRegistryVersion: null,
  proposedAt: now,
  decidedAt: null,
  startedAt: null,
  finishedAt: null,
});
