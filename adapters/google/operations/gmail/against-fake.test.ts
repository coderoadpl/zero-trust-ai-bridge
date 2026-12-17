import { describe, expect, it } from 'vitest';

import { err, internal, notFound, ok, type JsonValue } from '#core/domain/index.js';
import type { GoogleCallKind, ProviderCtx } from '#core/server/index.js';

import { createFakeGmailProvider, type FakeGmailProvider } from '../../fake/gmail.js';

import { gmailLabelsListHandlers } from './labels-list.js';
import { gmailMessagesModifyHandlers } from './messages-modify.js';
import { gmailMessagesGetHandlers, gmailMessagesListHandlers, gmailThreadsGetHandlers } from './messages-read.js';
import { gmailMessagesSendHandlers } from './messages-send.js';
import { gmailMessagesTrashHandlers, gmailMessagesUntrashHandlers } from './trash.js';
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

interface Harness {
  ctx: ProviderCtx;
  gmail: FakeGmailProvider;
  audited: { callKind: GoogleCallKind; request: JsonValue }[];
}

const harness = (options: { auditFails?: boolean; client?: unknown } = {}): Harness => {
  const gmail = createFakeGmailProvider();
  const audited: { callKind: GoogleCallKind; request: JsonValue }[] = [];
  const ctx: ProviderCtx = {
    connection,
    tokenSupplier: {
      withProviderClient: (_provider, useClient) => useClient(options.client ?? gmail),
    },
    audit: {
      providerCall: (event) => {
        audited.push({ callKind: event.callKind, request: event.request });
        return Promise.resolve(options.auditFails === true ? err(internal('Audit sink is down')) : ok(undefined));
      },
    },
    quota: { consumeOutboundCall: () => Promise.resolve(ok(undefined)) },
  };
  return { ctx, gmail, audited };
};

describe('gmail read handlers against the fake', () => {
  it('lists messages, gets messages and gets threads', async () => {
    const { ctx, gmail, audited } = harness();

    expect(gmailMessagesListHandlers.resourceSelector({ labelIds: ['INBOX'] })).toEqual([]);
    await expect(gmailMessagesListHandlers.execute(ctx, { labelIds: ['UNREAD'] }, null)).resolves.toMatchObject({
      ok: true,
      value: { messages: [{ id: 'msg-1' }, { id: 'msg-3' }] },
    });
    await expect(gmailMessagesListHandlers.preview(ctx, {})).resolves.toEqual({
      ok: true,
      value: {
        block: { kind: 'unavailable', reason: 'Read operations are served directly and are never previewed' },
        untrusted: [],
      },
    });

    expect(gmailMessagesGetHandlers.resourceSelector({ id: 'msg-1' })).toEqual(['msg-1']);
    expect(gmailMessagesGetHandlers.resourceSelector({})).toEqual([]);
    await expect(gmailMessagesGetHandlers.execute(ctx, { id: 'msg-1', format: 'metadata' }, null)).resolves.toMatchObject({
      ok: true,
      value: { id: 'msg-1', subject: 'Alpha' },
    });
    await expect(gmailMessagesGetHandlers.preview(ctx, { id: 'msg-1' })).resolves.toEqual({
      ok: true,
      value: {
        block: { kind: 'resource', provider: 'gmail', id: 'msg-1', title: 'msg-1', subtitle: 'personal', meta: {} },
        untrusted: [],
      },
    });

    expect(gmailThreadsGetHandlers.resourceSelector({ id: 'thr-1' })).toEqual(['thr-1']);
    expect(gmailThreadsGetHandlers.resourceSelector({})).toEqual([]);
    await expect(gmailThreadsGetHandlers.execute(ctx, { id: 'thr-1' }, null)).resolves.toMatchObject({
      ok: true,
      value: { id: 'thr-1' },
    });
    await expect(gmailThreadsGetHandlers.preview(ctx, { id: 'thr-1' })).resolves.toMatchObject({
      ok: true,
      value: { block: { kind: 'resource', id: 'thr-1' } },
    });

    await expect(gmailLabelsListHandlers.execute(ctx, {}, null)).resolves.toMatchObject({ ok: true });
    expect(gmail.calls.map((call) => call.kind)).toEqual([
      'messages.list',
      'messages.get',
      'threads.get',
      'labels.list',
    ]);
    expect(audited.map((event) => event.callKind)).toEqual(['execute', 'execute', 'execute', 'execute']);
  });

  it('rejects malformed read inputs before calling the provider', async () => {
    const { ctx, gmail } = harness();

    await expect(gmailMessagesListHandlers.execute(ctx, { maxResults: -1 }, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(gmailMessagesGetHandlers.execute(ctx, {}, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(gmailMessagesGetHandlers.preview(ctx, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(gmailThreadsGetHandlers.execute(ctx, {}, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(gmailThreadsGetHandlers.preview(ctx, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });

    expect(gmail.calls).toHaveLength(0);
  });
});

describe('gmail message list pagination', () => {
  it('collects every page up to the cap and stores each page body', async () => {
    const { ctx, gmail } = harness();
    gmail.pageSize = 2;

    const listed = await gmailMessagesListHandlers.execute(ctx, { maxResults: 10 }, null);

    expect(listed).toEqual({
      ok: true,
      value: {
        messages: [
          { id: 'msg-1', threadId: 'thr-1' },
          { id: 'msg-2', threadId: 'thr-1' },
          { id: 'msg-3', threadId: 'thr-2' },
          { id: 'msg-4', threadId: 'thr-2' },
        ],
        nextPageToken: null,
        pages: [
          {
            messages: [
              { id: 'msg-1', threadId: 'thr-1' },
              { id: 'msg-2', threadId: 'thr-1' },
            ],
            resultSizeEstimate: 4,
            nextPageToken: '2',
          },
          {
            messages: [
              { id: 'msg-3', threadId: 'thr-2' },
              { id: 'msg-4', threadId: 'thr-2' },
            ],
            resultSizeEstimate: 4,
          },
        ],
      },
    });
    expect(gmail.callsOf('messages.list').map((call) => call.args)).toEqual([
      { maxResults: 10 },
      { maxResults: 8, pageToken: '2' },
    ]);
  });

  it('stops at the maxResults cap and hands the next page token back', async () => {
    const { ctx, gmail } = harness();
    gmail.pageSize = 2;

    const listed = await gmailMessagesListHandlers.execute(ctx, { maxResults: 3 }, null);

    expect(listed).toMatchObject({
      ok: true,
      value: {
        messages: [{ id: 'msg-1' }, { id: 'msg-2' }, { id: 'msg-3' }],
        nextPageToken: '3',
      },
    });
    expect(gmail.callsOf('messages.list')).toHaveLength(2);
  });

  it('resumes from a supplied page token', async () => {
    const { ctx, gmail } = harness();
    gmail.pageSize = 2;

    await expect(gmailMessagesListHandlers.execute(ctx, { maxResults: 2, pageToken: '2' }, null)).resolves.toMatchObject({
      ok: true,
      value: { messages: [{ id: 'msg-3' }, { id: 'msg-4' }], nextPageToken: null },
    });
    expect(gmail.callsOf('messages.list').map((call) => call.args)).toEqual([{ maxResults: 2, pageToken: '2' }]);
  });

  it('stops on an empty page and refuses a page body it cannot read', async () => {
    const empty = harness();
    empty.gmail.listMessages = () => Promise.resolve(ok({ messages: [], nextPageToken: 'more' }));
    await expect(gmailMessagesListHandlers.execute(empty.ctx, {}, null)).resolves.toEqual({
      ok: true,
      value: { messages: [], nextPageToken: 'more', pages: [{ messages: [], nextPageToken: 'more' }] },
    });

    const broken = harness();
    broken.gmail.listMessages = () => Promise.resolve(ok(42));
    await expect(gmailMessagesListHandlers.execute(broken.ctx, {}, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Invalid gmail.messages.list response' },
    });

    const messageless = harness();
    messageless.gmail.listMessages = () => Promise.resolve(ok({ resultSizeEstimate: 0 }));
    await expect(gmailMessagesListHandlers.execute(messageless.ctx, {}, null)).resolves.toEqual({
      ok: true,
      value: { messages: [], nextPageToken: null, pages: [{ resultSizeEstimate: 0 }] },
    });
  });

  it('stops paging at the first page the provider refuses', async () => {
    const { ctx, gmail } = harness();
    gmail.pageSize = 2;
    gmail.failWith('messages.list', notFound('Gmail is gone'));

    await expect(gmailMessagesListHandlers.execute(ctx, { maxResults: 10 }, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    expect(gmail.callsOf('messages.list')).toHaveLength(1);
  });
});

describe('gmail message modify handlers against the fake', () => {
  it('captures, executes and undoes a label change', async () => {
    const { ctx, gmail, audited } = harness();
    const input = { id: 'msg-1', addLabelIds: ['X'], removeLabelIds: ['UNREAD'] };
    const captureState = gmailMessagesModifyHandlers.captureState;
    const undo = gmailMessagesModifyHandlers.undo;
    if (captureState === undefined || undo === undefined) throw new Error('expected capture and undo handlers');

    const captured = await captureState(ctx, input);
    expect(captured).toEqual({ ok: true, value: { id: 'msg-1', labelIds: ['INBOX', 'UNREAD'], historyId: '101' } });

    await expect(gmailMessagesModifyHandlers.execute(ctx, input, null)).resolves.toMatchObject({
      ok: true,
      value: { labelIds: ['INBOX', 'X'] },
    });
    expect(gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'X']);

    await expect(undo(ctx, { id: 'msg-1', labelIds: ['INBOX', 'UNREAD'], historyId: '101' }, {})).resolves.toMatchObject({
      ok: true,
    });
    expect(gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'UNREAD']);
    expect(audited.map((event) => event.callKind)).toEqual(['capture', 'execute', 'undo', 'undo']);
  });

  it('reports malformed input, stored state and provider state', async () => {
    const { ctx, gmail } = harness();
    const captureState = gmailMessagesModifyHandlers.captureState;
    const undo = gmailMessagesModifyHandlers.undo;
    if (captureState === undefined || undo === undefined) throw new Error('expected capture and undo handlers');

    await expect(captureState(ctx, {})).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
    await expect(gmailMessagesModifyHandlers.execute(ctx, {}, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(captureState(ctx, { id: 'nope' })).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
    await expect(undo(ctx, { broken: true }, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error', message: 'Stored message pre-state is invalid' },
    });
    await expect(undo(ctx, { id: 'nope', labelIds: [], historyId: '1' }, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    gmail.getMessage = () => Promise.resolve(ok({ unexpected: true }));
    await expect(captureState(ctx, { id: 'msg-1' })).resolves.toMatchObject({
      ok: false,
      error: { message: 'Gmail message state is invalid' },
    });
    await expect(undo(ctx, { id: 'msg-1', labelIds: [], historyId: '1' }, {})).resolves.toMatchObject({
      ok: false,
      error: { message: 'Current message state is invalid' },
    });
  });
});

describe('gmail thread modify handlers against the fake', () => {
  it('captures, executes and undoes a whole thread', async () => {
    const { ctx, gmail } = harness();
    const input = { id: 'thr-2', addLabelIds: ['Y'] };
    const captureState = gmailThreadsModifyHandlers.captureState;
    const undo = gmailThreadsModifyHandlers.undo;
    if (captureState === undefined || undo === undefined) throw new Error('expected capture and undo handlers');

    expect(gmailThreadsModifyHandlers.resourceSelector(input)).toEqual(['thr-2']);
    expect(gmailThreadsModifyHandlers.resourceSelector({})).toEqual([]);

    const captured = await captureState(ctx, input);
    expect(captured).toEqual({
      ok: true,
      value: {
        id: 'thr-2',
        messages: [
          { id: 'msg-3', labelIds: ['INBOX', 'UNREAD'], historyId: '103' },
          { id: 'msg-4', labelIds: ['INBOX'], historyId: '104' },
        ],
      },
    });

    await expect(gmailThreadsModifyHandlers.execute(ctx, input, null)).resolves.toMatchObject({ ok: true });
    expect(gmail.labelsForMessage('msg-3')).toEqual(['INBOX', 'UNREAD', 'Y']);

    await expect(gmailThreadsModifyHandlers.preview(ctx, input)).resolves.toMatchObject({
      ok: true,
      value: {
        block: {
          kind: 'group',
          blocks: [
            { kind: 'resource', id: 'thr-2' },
            { kind: 'count', value: 2 },
            { kind: 'diff', adding: [], removing: [] },
          ],
        },
      },
    });

    if (!captured.ok) throw new Error('expected a captured thread');
    await expect(undo(ctx, captured.value, {})).resolves.toMatchObject({ ok: true });
    expect(gmail.labelsForMessage('msg-3')).toEqual(['INBOX', 'UNREAD']);
    expect(gmail.labelsForMessage('msg-4')).toEqual(['INBOX']);
  });

  it('reports malformed thread input and state', async () => {
    const { ctx, gmail } = harness();
    const captureState = gmailThreadsModifyHandlers.captureState;
    const undo = gmailThreadsModifyHandlers.undo;
    if (captureState === undefined || undo === undefined) throw new Error('expected capture and undo handlers');

    await expect(captureState(ctx, {})).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
    await expect(captureState(ctx, { id: 'nope' })).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
    await expect(gmailThreadsModifyHandlers.execute(ctx, {}, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(gmailThreadsModifyHandlers.preview(ctx, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(undo(ctx, { broken: true }, {})).resolves.toMatchObject({
      ok: false,
      error: { message: 'Stored thread pre-state is invalid' },
    });
    await expect(undo(ctx, { id: 'thr-1', messages: [{ id: 'nope', labelIds: [], historyId: '1' }] }, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found', details: { messages: [{ id: 'nope', status: 'failed', code: 'not_found' }] } },
    });

    gmail.getThread = () => Promise.resolve(ok({ id: 'thr-1', messages: [{ missingLabels: true }] }));
    await expect(captureState(ctx, { id: 'thr-1' })).resolves.toMatchObject({
      ok: false,
      error: { message: 'Gmail thread state is invalid' },
    });

    gmail.getMessage = () => Promise.resolve(ok({ unexpected: true }));
    await expect(undo(ctx, { id: 'thr-1', messages: [{ id: 'msg-1', labelIds: [], historyId: '1' }] }, {})).resolves.toMatchObject({
      ok: false,
      error: {
        code: 'provider_error',
        message: 'Restored 0 of 1 thread messages',
        details: { messages: [{ id: 'msg-1', status: 'failed', code: 'provider_error' }] },
      },
    });
  });
});

describe('gmail trash handlers against the fake', () => {
  it('trashes and untrashes a message and restores the original label set', async () => {
    const { ctx, gmail } = harness();
    const captureState = gmailMessagesTrashHandlers.captureState;
    const undo = gmailMessagesTrashHandlers.undo;
    if (captureState === undefined || undo === undefined) throw new Error('expected capture and undo handlers');

    expect(gmailMessagesTrashHandlers.resourceSelector({ id: 'msg-1' })).toEqual(['msg-1']);
    expect(gmailMessagesTrashHandlers.resourceSelector({})).toEqual([]);
    await expect(gmailMessagesTrashHandlers.preview(ctx, { id: 'msg-1' })).resolves.toMatchObject({
      ok: true,
      value: {
        block: {
          blocks: [{ id: 'msg-1' }, { kind: 'diff', adding: ['TRASH'], removing: ['INBOX'] }],
        },
      },
    });
    await expect(gmailMessagesUntrashHandlers.preview(ctx, { id: 'msg-1' })).resolves.toMatchObject({
      ok: true,
      value: {
        block: {
          blocks: [{ id: 'msg-1' }, { kind: 'diff', adding: [], removing: [] }],
        },
      },
    });

    const captured = await captureState(ctx, { id: 'msg-1' });
    expect(captured).toEqual({
      ok: true,
      value: { id: 'msg-1', labelIds: ['INBOX', 'UNREAD'], historyId: '101', trashed: false },
    });

    await expect(gmailMessagesTrashHandlers.execute(ctx, { id: 'msg-1' }, null)).resolves.toMatchObject({ ok: true });
    expect(gmail.labelsForMessage('msg-1')).toEqual(['TRASH', 'UNREAD']);

    if (!captured.ok) throw new Error('expected a captured message');
    await expect(undo(ctx, captured.value, {})).resolves.toMatchObject({ ok: true });
    expect(gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'UNREAD']);

    await expect(gmailMessagesUntrashHandlers.execute(ctx, { id: 'msg-1' }, null)).resolves.toMatchObject({ ok: true });
  });

  it('restores the archived label set of a trashed message instead of dropping it back into the inbox', async () => {
    const { ctx, gmail } = harness();
    const captureState = gmailMessagesTrashHandlers.captureState;
    const undo = gmailMessagesTrashHandlers.undo;
    if (captureState === undefined || undo === undefined) throw new Error('expected capture and undo handlers');
    gmail.setMessageLabels('msg-2', ['X', 'UNREAD']);

    const captured = await captureState(ctx, { id: 'msg-2' });
    expect(captured).toMatchObject({ ok: true, value: { labelIds: ['UNREAD', 'X'], trashed: false } });
    if (!captured.ok) throw new Error('expected a captured message');

    await expect(gmailMessagesTrashHandlers.execute(ctx, { id: 'msg-2' }, null)).resolves.toMatchObject({ ok: true });
    expect(gmail.labelsForMessage('msg-2')).toEqual(['TRASH', 'UNREAD', 'X']);

    const beforeUndo = gmail.calls.length;
    await expect(undo(ctx, captured.value, {})).resolves.toMatchObject({ ok: true });
    expect(gmail.calls.slice(beforeUndo).map((call) => call.kind)).toEqual(['messages.untrash', 'messages.modify']);
    expect(gmail.labelsForMessage('msg-2')).toEqual(['UNREAD', 'X']);
  });

  it('undoes an untrash by trashing the message back into its captured label set', async () => {
    const { ctx, gmail } = harness();
    const captureState = gmailMessagesUntrashHandlers.captureState;
    const undo = gmailMessagesUntrashHandlers.undo;
    if (captureState === undefined || undo === undefined) throw new Error('expected capture and undo handlers');
    gmail.setMessageLabels('msg-2', ['TRASH', 'X']);

    const captured = await captureState(ctx, { id: 'msg-2' });
    expect(captured).toMatchObject({ ok: true, value: { labelIds: ['TRASH', 'X'], trashed: true } });
    if (!captured.ok) throw new Error('expected a captured message');

    await expect(gmailMessagesUntrashHandlers.execute(ctx, { id: 'msg-2' }, null)).resolves.toMatchObject({ ok: true });
    expect(gmail.labelsForMessage('msg-2')).toEqual(['INBOX', 'X']);

    const beforeUndo = gmail.calls.length;
    await expect(undo(ctx, captured.value, {})).resolves.toMatchObject({ ok: true });
    expect(gmail.calls.slice(beforeUndo).map((call) => call.kind)).toEqual(['messages.trash', 'messages.modify']);
    expect(gmail.labelsForMessage('msg-2')).toEqual(['TRASH', 'X']);
  });

  it('reports malformed trash input and state', async () => {
    const { ctx, gmail } = harness();
    const captureState = gmailMessagesTrashHandlers.captureState;
    const undo = gmailMessagesTrashHandlers.undo;
    if (captureState === undefined || undo === undefined) throw new Error('expected capture and undo handlers');

    await expect(captureState(ctx, {})).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
    await expect(gmailMessagesTrashHandlers.execute(ctx, {}, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(gmailMessagesTrashHandlers.preview(ctx, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(undo(ctx, { broken: true }, {})).resolves.toMatchObject({
      ok: false,
      error: { message: 'Stored message pre-state is invalid' },
    });
    await expect(undo(ctx, { id: 'nope', labelIds: [], historyId: '1', trashed: false }, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(captureState(ctx, { id: 'nope' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    gmail.getMessage = () => Promise.resolve(ok({ unexpected: true }));
    await expect(captureState(ctx, { id: 'msg-1' })).resolves.toMatchObject({
      ok: false,
      error: { message: 'Gmail message state is invalid' },
    });

    gmail.untrashMessage = () => Promise.resolve(ok({ unexpected: true }));
    await expect(undo(ctx, { id: 'msg-1', labelIds: [], historyId: '1', trashed: false }, {})).resolves.toMatchObject({
      ok: false,
      error: { message: 'Current message state is invalid' },
    });
  });
});

describe('the shared google call wrapper', () => {
  it('maps a thrown provider failure without repeating its text and still audits it', async () => {
    const { ctx, gmail, audited } = harness();
    gmail.listLabels = () => {
      throw new Error('socket hang up while calling https://gmail.googleapis.com/?access_token=ya29.secret');
    };

    await expect(gmailLabelsListHandlers.execute(ctx, {}, null)).resolves.toEqual({
      ok: false,
      error: {
        code: 'provider_error',
        message: 'Google call failed before a response arrived',
        details: { status: null },
      },
    });
    expect(audited).toHaveLength(1);
    expect(JSON.stringify(audited)).not.toContain('ya29');
  });

  it('propagates an audit sink failure instead of the provider outcome', async () => {
    const { ctx } = harness({ auditFails: true });

    await expect(gmailLabelsListHandlers.execute(ctx, {}, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'internal', message: 'Audit sink is down' },
    });
  });

  it('refuses a client that is not a Gmail port', async () => {
    const { ctx } = harness({ client: {} });

    await expect(gmailMessagesSendHandlers.execute(ctx, { to: ['a@example.com'], subject: 'Hi', body: 'Body' }, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error', message: 'Gmail client is not connected' },
    });
  });
});
