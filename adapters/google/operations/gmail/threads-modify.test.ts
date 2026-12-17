import { describe, expect, it } from 'vitest';

import { ok, providerError, rateLimited, type JsonObject } from '#core/domain/index.js';
import type { GoogleCallKind, OperationHandlers, ProviderCtx } from '#core/server/index.js';

import { isRetryableFailure } from '../../errors.js';
import { createFakeGmailProvider, type FakeGmailProvider } from '../../fake/gmail.js';

import { gmailThreadsModifyHandlers } from './threads-modify.js';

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

const harness = (): { ctx: ProviderCtx; gmail: FakeGmailProvider; callKinds: GoogleCallKind[] } => {
  const gmail = createFakeGmailProvider();
  const callKinds: GoogleCallKind[] = [];
  const ctx: ProviderCtx = {
    connection,
    tokenSupplier: {
      withProviderClient: (_provider, useClient) => useClient(gmail),
    },
    audit: {
      providerCall: (event) => {
        callKinds.push(event.callKind);
        return Promise.resolve(ok(undefined));
      },
    },
    quota: { consumeOutboundCall: () => Promise.resolve(ok(undefined)) },
  };
  return { ctx, gmail, callKinds };
};

const reversibleHandlers = (): Required<Pick<OperationHandlers, 'captureState' | 'execute' | 'undo'>> => {
  const { captureState, execute, undo } = gmailThreadsModifyHandlers;
  if (captureState === undefined || undo === undefined) {
    throw new Error('gmail.threads.modify must declare captureState and undo');
  }
  return { captureState, execute, undo };
};

const { captureState, execute, undo } = reversibleHandlers();

const input: JsonObject = { id: 'thr-1', addLabelIds: ['X'], removeLabelIds: ['UNREAD'] };

describe('gmail.threads.modify capture', () => {
  it('stores the label set of every message in the thread under its own id', async () => {
    const { ctx, gmail } = harness();
    gmail.setMessageLabels('msg-2', ['INBOX', 'Y']);

    const captured = await captureState(ctx, input);

    expect(captured).toEqual({
      ok: true,
      value: {
        id: 'thr-1',
        messages: [
          { id: 'msg-1', labelIds: ['INBOX', 'UNREAD'], historyId: '101' },
          { id: 'msg-2', labelIds: ['INBOX', 'Y'], historyId: '103' },
        ],
      },
    });
    expect(gmail.callsOf('threads.get').map((call) => call.args)).toEqual([{ id: 'thr-1', format: 'metadata' }]);
  });
});

describe('gmail.threads.modify undo', () => {
  it('restores each captured message set with one messages.modify per captured message', async () => {
    const { ctx, gmail } = harness();
    gmail.setMessageLabels('msg-2', ['INBOX', 'Y']);
    const captured = await captureState(ctx, input);
    if (!captured.ok) throw new Error(captured.error.message);
    const executed = await execute(ctx, input, null);
    if (!executed.ok) throw new Error(executed.error.message);
    expect(gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'X']);
    expect(gmail.labelsForMessage('msg-2')).toEqual(['INBOX', 'X', 'Y']);

    const undone = await undo(ctx, captured.value, executed.value);

    expect(undone.ok).toBe(true);
    expect(gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'UNREAD']);
    expect(gmail.labelsForMessage('msg-2')).toEqual(['INBOX', 'Y']);
    expect(gmail.callsOf('messages.modify').map((call) => call.args)).toEqual([
      { id: 'msg-1', addLabelIds: ['UNREAD'], removeLabelIds: ['X'] },
      { id: 'msg-2', addLabelIds: [], removeLabelIds: ['X'] },
    ]);
  });

  it('leaves a message that joined the thread after capture untouched', async () => {
    const { ctx, gmail } = harness();
    const captured = await captureState(ctx, input);
    if (!captured.ok) throw new Error(captured.error.message);
    const executed = await execute(ctx, input, null);
    if (!executed.ok) throw new Error(executed.error.message);
    gmail.appendToThread('thr-1', { id: 'msg-late', labelIds: ['INBOX', 'UNREAD', 'X'] });

    const undone = await undo(ctx, captured.value, executed.value);

    expect(undone.ok).toBe(true);
    expect(gmail.labelsForMessage('msg-late')).toEqual(['INBOX', 'UNREAD', 'X']);
    expect(gmail.calls.filter((call) => call.args.id === 'msg-late')).toEqual([]);
    expect(gmail.callsOf('messages.modify').map((call) => call.args.id)).toEqual(['msg-1', 'msg-2']);
  });

  it('reports the per-message outcome when one restore fails and succeeds on retry', async () => {
    const { ctx, gmail } = harness();
    const captured = await captureState(ctx, input);
    if (!captured.ok) throw new Error(captured.error.message);
    const executed = await execute(ctx, input, null);
    if (!executed.ok) throw new Error(executed.error.message);
    gmail.failWith('messages.modify', providerError('Fake Gmail failure for messages.modify'));

    const failed = await undo(ctx, captured.value, executed.value);

    expect(failed).toEqual({
      ok: false,
      error: {
        code: 'provider_error',
        message: 'Restored 1 of 2 thread messages',
        details: {
          messages: [
            { id: 'msg-1', status: 'failed', code: 'provider_error' },
            { id: 'msg-2', status: 'restored' },
          ],
        },
      },
    });
    expect(gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'X']);
    expect(gmail.labelsForMessage('msg-2')).toEqual(['INBOX']);

    const retried = await undo(ctx, captured.value, executed.value);

    expect(retried.ok).toBe(true);
    expect(gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'UNREAD']);
    expect(gmail.labelsForMessage('msg-2')).toEqual(['INBOX']);
  });

  it('keeps the taxonomy code of the first failure so the owner can tell a retryable cause', async () => {
    const { ctx, gmail } = harness();
    const captured = await captureState(ctx, input);
    if (!captured.ok) throw new Error(captured.error.message);
    gmail.failWith('messages.get', rateLimited('Google rate limit exceeded'));

    const failed = await undo(ctx, captured.value, {});

    expect(failed).toMatchObject({
      ok: false,
      error: {
        code: 'rate_limited',
        details: {
          messages: [
            { id: 'msg-1', status: 'failed', code: 'rate_limited' },
            { id: 'msg-2', status: 'restored' },
          ],
        },
      },
    });
    if (failed.ok) throw new Error('undo must report the partial failure');
    expect(isRetryableFailure(failed.error)).toBe(false);
  });

  it('carries the provider status of the first failure so the aggregate stays classifiable', async () => {
    const { ctx, gmail } = harness();
    const captured = await captureState(ctx, input);
    if (!captured.ok) throw new Error(captured.error.message);
    const throttled = rateLimited('Google rate limit exceeded', { status: 429 });
    gmail.failWith('messages.get', throttled, throttled, throttled);

    const failed = await undo(ctx, captured.value, {});

    expect(failed).toMatchObject({ ok: false, error: { code: 'rate_limited', details: { status: 429 } } });
    if (failed.ok) throw new Error('undo must report the partial failure');
    expect(isRetryableFailure(failed.error)).toBe(true);
  });
});

describe('gmail.threads.modify preview', () => {
  it('counts the messages Google reports and renders the label diff by name', async () => {
    const { ctx, gmail, callKinds } = harness();
    gmail.appendToThread('thr-1', { id: 'msg-late', labelIds: ['INBOX'] });

    const preview = await gmailThreadsModifyHandlers.preview(ctx, input);

    expect(preview).toEqual({
      ok: true,
      value: {
        block: {
          kind: 'group',
          blocks: [
            {
              kind: 'resource',
              provider: 'gmail',
              id: 'thr-1',
              title: 'Alpha',
              titleOrigin: 'provider',
              subtitle: 'personal',
              meta: { from: 'alice@example.com', date: '2026-09-22T08:00:00.000Z', labels: 'INBOX, UNREAD' },
              metaOrigin: 'provider',
            },
            { kind: 'count', label: 'Affected messages', value: 3 },
            { kind: 'diff', label: 'Labels', adding: ['X'], removing: ['UNREAD'] },
          ],
        },
        untrusted: [],
      },
    });
    expect(gmail.callsOf('threads.get')).toHaveLength(1);
    expect(callKinds).toEqual(['preview', 'preview']);
  });

  it('renders a label the account does not know as untrusted agent text', async () => {
    const { ctx } = harness();

    const preview = await gmailThreadsModifyHandlers.preview(ctx, { id: 'thr-1', addLabelIds: ['Made_Up'] });

    expect(preview).toMatchObject({
      ok: true,
      value: {
        block: {
          blocks: [{ kind: 'resource' }, { kind: 'count', value: 2 }, { kind: 'diff', adding: [], removing: [] }],
        },
        untrusted: [{ label: 'Unknown labels', value: 'Made_Up' }],
      },
    });
  });

  it('propagates a provider failure from the re-fetch instead of rendering stale input', async () => {
    const { ctx, gmail } = harness();
    gmail.failNext = 'threads.get';

    await expect(gmailThreadsModifyHandlers.preview(ctx, input)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });

    gmail.failNext = 'labels.list';
    await expect(gmailThreadsModifyHandlers.preview(ctx, input)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });
  });
});
