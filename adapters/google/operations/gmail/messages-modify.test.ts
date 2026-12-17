import { describe, expect, it } from 'vitest';

import { ok, type JsonObject } from '#core/domain/index.js';
import { gmailMessagesModifyMeta } from '#core/domain/operations/gmail/index.js';
import type { OperationHandlers, ProviderCtx } from '#core/server/index.js';

import { createFakeGmailProvider, type FakeGmailProvider } from '../../fake/gmail.js';

import { gmailOperationDescriptors } from './index.js';
import { gmailMessagesModifyHandlers } from './messages-modify.js';

const connection = {
  id: '123e4567-e89b-42d3-a456-426614174000',
  label: 'personal',
  accountEmail: 'owner@example.com',
  providers: ['gmail'],
  grantedScopes: ['https://www.googleapis.com/auth/gmail.modify'],
  accessTokenExpiresAt: null,
  status: 'active',
  createdAt: '2026-09-22T08:00:00.000Z',
  lastRefreshedAt: '2026-09-22T08:00:00.000Z',
  lastUsedAt: '2026-09-22T08:00:00.000Z',
} satisfies ProviderCtx['connection'];

const harness = (): { ctx: ProviderCtx; gmail: FakeGmailProvider } => {
  const gmail = createFakeGmailProvider();
  const ctx: ProviderCtx = {
    connection,
    tokenSupplier: {
      withProviderClient: (_provider, useClient) => useClient(gmail),
    },
    audit: { providerCall: () => Promise.resolve(ok(undefined)) },
    quota: { consumeOutboundCall: () => Promise.resolve(ok(undefined)) },
  };
  return { ctx, gmail };
};

const reversibleHandlers = (): Required<Pick<OperationHandlers, 'captureState' | 'execute' | 'undo'>> => {
  const { captureState, execute, undo } = gmailMessagesModifyHandlers;
  if (captureState === undefined || undo === undefined) {
    throw new Error('gmail.messages.modify must declare captureState and undo');
  }
  return { captureState, execute, undo };
};

const { captureState, execute, undo } = reversibleHandlers();

const sortedLabels = (labels: readonly string[]): readonly string[] =>
  [...new Set(labels)].sort((left, right) => left.localeCompare(right));

const LABEL_POOL = ['INBOX', 'UNREAD', 'STARRED', 'IMPORTANT', 'Label_1', 'Label_2', 'Label_3', 'X', 'Y'] as const;

const deterministicRandom = (seed: number): (() => number) => {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 0x1_0000_0000;
  };
};

const subsetOf = (next: () => number, density: number): readonly string[] =>
  LABEL_POOL.filter(() => next() < density);

describe('gmail.messages.modify descriptor', () => {
  it('is a reversible medium-risk write constrainable on the id and both label sets', () => {
    const descriptor = gmailOperationDescriptors.find((entry) => entry.meta.id === 'gmail.messages.modify');

    expect(gmailMessagesModifyMeta.constrainable.map((argument) => argument.path)).toEqual([
      'id',
      'addLabelIds',
      'removeLabelIds',
    ]);
    expect(descriptor?.meta).toMatchObject({
      readOnly: false,
      reversible: true,
      undoReversible: true,
      riskClass: 'medium',
      idempotent: true,
      scopes: ['https://www.googleapis.com/auth/gmail.modify'],
    });
    expect(descriptor?.handlers.captureState).toBeDefined();
    expect(descriptor?.handlers.undo).toBeDefined();
  });
});

describe('gmail.messages.modify capture', () => {
  it('fetches the target as metadata and stores the whole label set with the historyId', async () => {
    const { ctx, gmail } = harness();
    gmail.setMessageLabels('msg-1', ['INBOX', 'UNREAD', 'Label_1']);

    const captured = await captureState(ctx, { id: 'msg-1', addLabelIds: ['X'], removeLabelIds: ['UNREAD'] });

    expect(captured).toEqual({
      ok: true,
      value: { id: 'msg-1', labelIds: ['INBOX', 'Label_1', 'UNREAD'], historyId: '102' },
    });
    expect(gmail.callsOf('messages.get').map((call) => call.args)).toEqual([{ id: 'msg-1', format: 'metadata' }]);
  });
});

describe('gmail.messages.modify undo', () => {
  it('lands on the captured set after a third party changed the message in between', async () => {
    const { ctx, gmail } = harness();
    gmail.setMessageLabels('msg-1', ['INBOX', 'UNREAD', 'Label_1']);
    const input: JsonObject = { id: 'msg-1', addLabelIds: ['X'], removeLabelIds: ['UNREAD'] };

    const captured = await captureState(ctx, input);
    if (!captured.ok) throw new Error(captured.error.message);
    const executed = await execute(ctx, input, null);
    if (!executed.ok) throw new Error(executed.error.message);
    expect(gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'Label_1', 'X']);

    gmail.setMessageLabels('msg-1', ['STARRED', 'X']);
    const undone = await undo(ctx, captured.value, executed.value);

    expect(undone.ok).toBe(true);
    expect(gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'Label_1', 'UNREAD']);
    expect(gmail.callsOf('messages.modify').map((call) => call.args)).toEqual([
      { id: 'msg-1', addLabelIds: ['X'], removeLabelIds: ['UNREAD'] },
      { id: 'msg-1', addLabelIds: ['INBOX', 'Label_1', 'UNREAD'], removeLabelIds: ['STARRED', 'X'] },
    ]);
  });

  it('restores the captured set exactly over 200 generated label sets drifted by a third party', async () => {
    const { ctx, gmail } = harness();
    const next = deterministicRandom(20250920);
    const distinctCaptures = new Set<string>();
    let driftedRounds = 0;

    for (let round = 0; round < 200; round += 1) {
      const captured = subsetOf(next, 0.5);
      const input: JsonObject = {
        id: 'msg-1',
        addLabelIds: subsetOf(next, 0.3),
        removeLabelIds: subsetOf(next, 0.3),
      };
      distinctCaptures.add(captured.join(','));
      gmail.setMessageLabels('msg-1', captured);

      const pre = await captureState(ctx, input);
      if (!pre.ok) throw new Error(pre.error.message);
      const executed = await execute(ctx, input, null);
      if (!executed.ok) throw new Error(executed.error.message);

      const beforeDrift = gmail.labelsForMessage('msg-1').join(',');
      await gmail.modifyMessage({ id: 'msg-1', addLabelIds: subsetOf(next, 0.3), removeLabelIds: subsetOf(next, 0.3) });
      if (gmail.labelsForMessage('msg-1').join(',') !== beforeDrift) driftedRounds += 1;

      const undone = await undo(ctx, pre.value, executed.value);
      if (!undone.ok) throw new Error(undone.error.message);

      expect({ round, labels: gmail.labelsForMessage('msg-1') }).toEqual({ round, labels: sortedLabels(captured) });
    }

    expect(distinctCaptures.size).toBeGreaterThan(50);
    expect(driftedRounds).toBeGreaterThan(100);
  });
});

describe('gmail.messages.modify preview', () => {
  it('re-fetches the message, names the labels it carries and keeps an unnamed id verbatim', async () => {
    const { ctx, gmail } = harness();
    gmail.setMessageLabels('msg-1', ['INBOX', 'Label_gone']);

    const preview = await gmailMessagesModifyHandlers.preview(ctx, { id: 'msg-1', addLabelIds: ['X', 'Made_Up'] });

    expect(preview).toEqual({
      ok: true,
      value: {
        block: {
          kind: 'group',
          blocks: [
            {
              kind: 'resource',
              provider: 'gmail',
              id: 'msg-1',
              title: 'Alpha',
              titleOrigin: 'provider',
              subtitle: 'personal',
              meta: { from: 'alice@example.com', date: '2026-09-22T08:00:00.000Z', labels: 'INBOX, Label_gone' },
              metaOrigin: 'provider',
            },
            { kind: 'diff', label: 'Labels', adding: ['X'], removing: [] },
          ],
        },
        untrusted: [{ label: 'Unknown labels', value: 'Made_Up' }],
      },
    });
    expect(gmail.callsOf('messages.get').map((call) => call.args)).toEqual([{ id: 'msg-1', format: 'metadata' }]);
    expect(gmail.callsOf('labels.list')).toHaveLength(1);
  });

  it('propagates a failed re-fetch instead of rendering the agent input', async () => {
    const { ctx, gmail } = harness();
    gmail.failNext = 'messages.get';
    await expect(gmailMessagesModifyHandlers.preview(ctx, { id: 'msg-1' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });

    gmail.failNext = 'labels.list';
    await expect(gmailMessagesModifyHandlers.preview(ctx, { id: 'msg-1' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });
  });
});
