import { describe, expect, it } from 'vitest';

import { ok, providerError, rateLimited, type JsonObject, type JsonValue } from '#core/domain/index.js';
import { gmailDraftsCreateMeta } from '#core/domain/operations/gmail/index.js';
import type { GoogleCallKind, OperationHandlers, ProviderCtx } from '#core/server/index.js';

import { createFakeGmailProvider, type FakeGmailProvider } from '../../fake/gmail.js';

import { gmailDraftsCreateHandlers } from './drafts-create.js';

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
    tokenSupplier: { withProviderClient: (_provider, useClient) => useClient(gmail) },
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

const reversible = (): Required<Pick<OperationHandlers, 'captureState' | 'execute' | 'undo'>> => {
  const { captureState, execute, undo } = gmailDraftsCreateHandlers;
  if (captureState === undefined || undo === undefined) {
    throw new Error('gmail.drafts.create must declare captureState and undo');
  }
  return { captureState, execute, undo };
};

const renderResult = (): NonNullable<OperationHandlers['previewResult']> => {
  const { previewResult } = gmailDraftsCreateHandlers;
  if (previewResult === undefined) throw new Error('gmail.drafts.create must declare previewResult');
  return previewResult;
};

const { captureState, execute, undo } = reversible();
const previewResult = renderResult();

const input: JsonObject = { to: ['alice@example.com'], cc: ['bob@example.com'], subject: 'Hi', body: 'Body text' };

const createdDraft = async (ctx: ProviderCtx): Promise<JsonValue> => {
  const created = await execute(ctx, input, null);
  if (!created.ok) throw new Error('expected a created draft');
  return created.value;
};

describe('gmail.drafts.create metadata', () => {
  it('is a reversible, non-idempotent write whose compensation is permanent', () => {
    expect(gmailDraftsCreateMeta).toMatchObject({
      readOnly: false,
      reversible: true,
      undoReversible: false,
      idempotent: false,
      riskClass: 'medium',
    });
  });

  it('accepts the structured recipient fields and rejects an agent-supplied raw message', () => {
    expect(gmailDraftsCreateMeta.input.safeParse({ ...input, bcc: ['carol@example.com'], threadId: 'thr-1' }).success).toBe(
      true,
    );
    expect(gmailDraftsCreateMeta.input.safeParse({ ...input, raw: 'RnJvbTogbWFsbG9yeQ' }).success).toBe(false);
    expect(gmailDraftsCreateMeta.constrainable.map((arg) => arg.path)).toEqual([
      'to',
      'cc',
      'bcc',
      'subject',
      'threadId',
    ]);
  });
});

describe('gmail.drafts.create capture', () => {
  it('is a declared no-op that returns an empty pre-state without touching Google', async () => {
    const { ctx, gmail } = harness();

    await expect(captureState(ctx, input)).resolves.toEqual({ ok: true, value: {} });
    expect(gmail.calls).toEqual([]);
  });
});

describe('gmail.drafts.create execution', () => {
  it('records the draft id with the historyId and snippet Google reports back', async () => {
    const { ctx, gmail, callKinds } = harness();

    const created = await execute(ctx, input, null);

    expect(created).toEqual({
      ok: true,
      value: {
        id: 'draft-1',
        message: { id: 'draft-message-1', threadId: 'draft-thread-1', labelIds: ['DRAFT'] },
        historyId: '1',
        snippet: 'Body text',
      },
    });
    expect(gmail.callsOf('drafts.create').map((call) => call.args)).toEqual([input]);
    expect(gmail.callsOf('drafts.get').map((call) => call.args)).toEqual([{ id: 'draft-1' }]);
    expect(callKinds).toEqual(['execute', 'execute']);
  });

  it('keeps the created id when the read-back fails, so the compensation still has a target', async () => {
    const { ctx, gmail } = harness();
    gmail.failWith('drafts.get', rateLimited('Gmail is throttling'));

    await expect(execute(ctx, input, null)).resolves.toMatchObject({ ok: true, value: { id: 'draft-1' } });
    expect(gmail.mailbox.drafts).toHaveLength(1);
  });

  it('refuses a malformed input, a provider failure and an unreadable creation result', async () => {
    const { ctx, gmail } = harness();

    await expect(execute(ctx, {}, null)).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });

    gmail.failWith('drafts.create', providerError('Gmail is unavailable'));
    await expect(execute(ctx, input, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error', message: 'Gmail is unavailable' },
    });
    expect(gmail.mailbox.drafts).toHaveLength(0);

    gmail.createDraft = () => Promise.resolve(ok({ unexpected: true }));
    await expect(execute(ctx, input, null)).resolves.toMatchObject({
      ok: false,
      error: { message: 'Gmail draft result is invalid' },
    });
  });
});

describe('gmail.drafts.create undo', () => {
  it('deletes the draft it created while it is untouched', async () => {
    const { ctx, gmail, callKinds } = harness();
    const created = await createdDraft(ctx);

    const undone = await undo(ctx, {}, created);

    expect(undone).toMatchObject({ ok: true, value: { deleted: true } });
    expect(gmail.mailbox.drafts).toHaveLength(0);
    expect(callKinds).toEqual(['execute', 'execute', 'undo', 'undo']);
  });

  it('fails with undo_failed naming the guard when the draft is gone', async () => {
    const { ctx, gmail } = harness();
    const created = await createdDraft(ctx);
    gmail.mailbox.drafts = [];

    await expect(undo(ctx, {}, created)).resolves.toEqual({
      ok: false,
      error: {
        code: 'undo_failed',
        message: 'Draft draft-1 no longer exists',
        details: { guard: 'exists' },
      },
    });
    expect(gmail.callsOf('drafts.delete')).toHaveLength(0);
  });

  it('fails with undo_failed when the draft changed since creation', async () => {
    const { ctx, gmail } = harness();
    const created = await createdDraft(ctx);
    gmail.editDraft('draft-1', 'Body text edited by the owner');

    await expect(undo(ctx, {}, created)).resolves.toEqual({
      ok: false,
      error: {
        code: 'undo_failed',
        message: 'Draft draft-1 changed since creation',
        details: { guard: 'historyId' },
      },
    });
    expect(gmail.mailbox.drafts).toHaveLength(1);
    expect(gmail.callsOf('drafts.delete')).toHaveLength(0);
  });

  it('fails with undo_failed on a snippet that no longer matches the recorded one', async () => {
    const { ctx, gmail } = harness();
    const created = await createdDraft(ctx);
    const draft = gmail.mailbox.drafts[0];
    if (draft === undefined) throw new Error('expected the created draft');
    draft.message.snippet = 'Something else';

    await expect(undo(ctx, {}, created)).resolves.toMatchObject({
      ok: false,
      error: { code: 'undo_failed', details: { guard: 'snippet' } },
    });
  });

  it('keeps a provider failure of the guard call as itself and reports unreadable stored or live state', async () => {
    const { ctx, gmail } = harness();
    const created = await createdDraft(ctx);

    await expect(undo(ctx, {}, { broken: true })).resolves.toMatchObject({
      ok: false,
      error: { message: 'Stored draft result is invalid' },
    });

    gmail.failWith('drafts.get', providerError('Gmail is unavailable'));
    await expect(undo(ctx, {}, created)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error', message: 'Gmail is unavailable' },
    });

    gmail.getDraft = () => Promise.resolve(ok({ unexpected: true }));
    await expect(undo(ctx, {}, created)).resolves.toMatchObject({
      ok: false,
      error: { message: 'Gmail draft state is invalid' },
    });
  });
});

describe('gmail.drafts.create preview', () => {
  it('renders validated recipients as trusted text and the rest of the input as untrusted text before execution', async () => {
    const { ctx, gmail } = harness();

    await expect(gmailDraftsCreateHandlers.preview(ctx, { ...input, threadId: 'thr-1' })).resolves.toEqual({
      ok: true,
      value: {
        block: {
          kind: 'group',
          blocks: [
            {
              kind: 'resource',
              provider: 'gmail',
              id: connection.id,
              title: 'personal',
              subtitle: 'owner@example.com',
              meta: {},
            },
            { kind: 'count', label: 'Recipients', value: 2 },
            { kind: 'text', label: 'To', value: 'alice@example.com' },
            { kind: 'text', label: 'Cc', value: 'bob@example.com' },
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
            { kind: 'count', label: 'Messages already in the thread', value: 2 },
          ],
        },
        untrusted: [
          { label: 'Subject', value: 'Hi' },
          { label: 'Body', value: 'Body text' },
        ],
      },
    });
    expect(gmail.calls.map((call) => call.kind)).toEqual(['threads.get', 'labels.list']);

    await expect(gmailDraftsCreateHandlers.preview(ctx, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
  });

  it('renders the created draft as a resource without echoing untrusted content', async () => {
    const { ctx, gmail, callKinds } = harness();
    const created = await createdDraft(ctx);
    gmail.calls.length = 0;

    const rendered = await previewResult(ctx, created);

    expect(rendered).toEqual({
      ok: true,
      value: {
        block: {
          kind: 'group',
          blocks: [
            {
              kind: 'resource',
              provider: 'gmail',
              id: 'draft-1',
              title: 'personal',
              subtitle: 'owner@example.com',
              meta: {},
            },
            { kind: 'count', label: 'Recipients', value: 2 },
          ],
        },
        untrusted: [],
      },
    });
    expect(gmail.callsOf('drafts.get').map((call) => call.args)).toEqual([{ id: 'draft-1' }]);
    expect(callKinds).toEqual(['execute', 'execute', 'preview']);
  });

  it('reports an unusable stored result and a provider failure of the render call', async () => {
    const { ctx, gmail } = harness();
    const created = await createdDraft(ctx);

    await expect(previewResult(ctx, { broken: true })).resolves.toMatchObject({
      ok: false,
      error: { message: 'Stored draft result is invalid' },
    });

    gmail.failWith('drafts.get', rateLimited('Gmail is throttling'));
    await expect(previewResult(ctx, created)).resolves.toMatchObject({
      ok: false,
      error: { code: 'rate_limited' },
    });
  });

  it('selects the recipients as the bound resources', () => {
    expect(gmailDraftsCreateHandlers.resourceSelector(input)).toEqual(['alice@example.com']);
    expect(gmailDraftsCreateHandlers.resourceSelector({})).toEqual([]);
  });
});

describe('gmail.drafts.create preview of a reply', () => {
  it('propagates a failed thread re-fetch instead of rendering the agent input', async () => {
    const { ctx, gmail } = harness();
    gmail.failNext = 'threads.get';
    await expect(gmailDraftsCreateHandlers.preview(ctx, { ...input, threadId: 'thr-1' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });

    gmail.failNext = 'labels.list';
    await expect(gmailDraftsCreateHandlers.preview(ctx, { ...input, threadId: 'thr-1' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });
  });
});
