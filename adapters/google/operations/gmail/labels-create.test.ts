import { describe, expect, it } from 'vitest';

import { notFound, ok, rateLimited, type JsonObject, type JsonValue } from '#core/domain/index.js';
import { gmailLabelsCreateMeta } from '#core/domain/operations/gmail/index.js';
import type { GoogleCallKind, OperationHandlers, ProviderCtx } from '#core/server/index.js';

import { createFakeGmailProvider, type FakeGmailProvider } from '../../fake/gmail.js';

import { gmailLabelsCreateHandlers } from './labels-create.js';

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
  const { captureState, execute, undo } = gmailLabelsCreateHandlers;
  if (captureState === undefined || undo === undefined) {
    throw new Error('gmail.labels.create must declare captureState and undo');
  }
  return { captureState, execute, undo };
};

const { captureState, execute, undo } = reversible();

const input: JsonObject = { name: 'Archive' };

const createdLabel = async (ctx: ProviderCtx): Promise<JsonValue> => {
  const created = await execute(ctx, input, null);
  if (!created.ok) throw new Error('expected a created label');
  return created.value;
};

describe('gmail.labels.create metadata', () => {
  it('is a reversible, non-idempotent write whose compensation is permanent', () => {
    expect(gmailLabelsCreateMeta).toMatchObject({
      readOnly: false,
      reversible: true,
      undoReversible: false,
      idempotent: false,
      riskClass: 'low',
    });
  });
});

describe('gmail.labels.create capture', () => {
  it('anchors on the proposed name alone, so unrelated label edits do not move it', async () => {
    const { ctx, gmail, callKinds } = harness();

    const captured = await captureState(ctx, input);

    expect(captured).toEqual({ ok: true, value: { name: 'Archive', existing: [] } });
    expect(gmail.callsOf('labels.list')).toHaveLength(1);
    expect(callKinds).toEqual(['capture']);

    await gmail.createLabel({ name: 'unrelated' });
    await expect(captureState(ctx, input)).resolves.toEqual(captured);
  });

  it('distinguishes a collision from a creation by carrying the labels that already hold the name', async () => {
    const { ctx, gmail } = harness();
    await gmail.createLabel({ name: 'Archive' });

    await expect(captureState(ctx, input)).resolves.toEqual({
      ok: true,
      value: { name: 'Archive', existing: [{ id: 'Label_6', name: 'Archive' }] },
    });
  });

  it('refuses a malformed input and reports an unreadable label list', async () => {
    const { ctx, gmail } = harness();

    await expect(captureState(ctx, {})).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });

    gmail.listLabels = () => Promise.resolve(ok({ unexpected: true }));
    const unreadable = await captureState(ctx, input);
    expect(unreadable).toMatchObject({ ok: false, error: { message: 'Gmail label list is invalid' } });
    if (unreadable.ok) throw new Error('expected malformed provider data to fail');
    expect(unreadable.error.details).toEqual({ status: null });
  });
});

describe('gmail.labels.create execution', () => {
  it('creates the label and records the id and name the compensation needs', async () => {
    const { ctx, gmail } = harness();

    const created = await execute(ctx, input, null);

    expect(created).toEqual({ ok: true, value: { id: 'Label_6', name: 'Archive' } });
    expect(gmail.mailbox.labels.map((label) => label.name)).toContain('Archive');
  });

  it('refuses a malformed input and an unreadable creation result', async () => {
    const { ctx, gmail } = harness();

    await expect(execute(ctx, {}, null)).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });

    gmail.createLabel = () => Promise.resolve(ok({ unexpected: true }));
    await expect(execute(ctx, input, null)).resolves.toMatchObject({
      ok: false,
      error: { message: 'Gmail label result is invalid' },
    });
  });
});

describe('gmail.labels.create undo', () => {
  it('deletes the created label once the three guards hold', async () => {
    const { ctx, gmail, callKinds } = harness();
    const created = await createdLabel(ctx);

    const undone = await undo(ctx, { labels: [] }, created);

    expect(undone).toMatchObject({ ok: true, value: { deleted: true } });
    expect(gmail.mailbox.labels.map((label) => label.name)).not.toContain('Archive');
    expect(gmail.callsOf('labels.get')).toEqual([{ kind: 'labels.get', args: { id: 'Label_6' } }]);
    expect(callKinds).toEqual(['execute', 'undo', 'undo']);
  });

  it('fails with undo_failed naming the guard when the label is gone', async () => {
    const { ctx, gmail } = harness();
    const created = await createdLabel(ctx);
    gmail.mailbox.labels = gmail.mailbox.labels.filter((label) => label.name !== 'Archive');

    await expect(undo(ctx, { labels: [] }, created)).resolves.toEqual({
      ok: false,
      error: {
        code: 'undo_failed',
        message: 'Label Label_6 no longer exists',
        details: { guard: 'exists' },
      },
    });
    expect(gmail.callsOf('labels.delete')).toHaveLength(0);
  });

  it('fails with undo_failed naming the guard when the label was renamed', async () => {
    const { ctx, gmail } = harness();
    const created = await createdLabel(ctx);
    gmail.renameLabel('Label_6', 'Archive 2026');

    await expect(undo(ctx, { labels: [] }, created)).resolves.toEqual({
      ok: false,
      error: {
        code: 'undo_failed',
        message: 'Label Label_6 was renamed since creation',
        details: { guard: 'name' },
      },
    });
    expect(gmail.callsOf('labels.delete')).toHaveLength(0);
    expect(gmail.mailbox.labels.map((label) => label.name)).toContain('Archive 2026');
  });

  it('fails with undo_failed naming the guard when mail has been filed under the label', async () => {
    const { ctx, gmail } = harness();
    const created = await createdLabel(ctx);
    gmail.setMessageLabels('msg-1', ['INBOX', 'Label_6']);

    await expect(undo(ctx, { labels: [] }, created)).resolves.toEqual({
      ok: false,
      error: {
        code: 'undo_failed',
        message: 'Label Label_6 has messages filed under it',
        details: { guard: 'messagesTotal', messagesTotal: 1 },
      },
    });
    expect(gmail.callsOf('labels.delete')).toHaveLength(0);
  });

  it('refuses to delete when Gmail leaves the message count out of the label', async () => {
    const { ctx, gmail } = harness();
    const created = await createdLabel(ctx);
    gmail.getLabel = () => Promise.resolve(ok({ id: 'Label_6', name: 'Archive' }));

    await expect(undo(ctx, { labels: [] }, created)).resolves.toEqual({
      ok: false,
      error: {
        code: 'undo_failed',
        message: 'Gmail did not report how many messages label Label_6 holds',
        details: { guard: 'messagesTotal' },
      },
    });
    expect(gmail.callsOf('labels.delete')).toHaveLength(0);
  });

  it('keeps a provider failure of the guard call as itself and reports unreadable stored or live state', async () => {
    const { ctx, gmail } = harness();
    const created = await createdLabel(ctx);

    await expect(undo(ctx, { labels: [] }, { broken: true })).resolves.toMatchObject({
      ok: false,
      error: { message: 'Stored label result is invalid' },
    });

    gmail.failWith('labels.get', rateLimited('Gmail is throttling'));
    await expect(undo(ctx, { labels: [] }, created)).resolves.toMatchObject({
      ok: false,
      error: { code: 'rate_limited' },
    });

    gmail.getLabel = () => Promise.resolve(ok({ unexpected: true }));
    await expect(undo(ctx, { labels: [] }, created)).resolves.toMatchObject({
      ok: false,
      error: { message: 'Gmail label state is invalid' },
    });

    gmail.getLabel = () => Promise.resolve({ ok: false, error: notFound('Gmail label not found') });
    await expect(undo(ctx, { labels: [] }, created)).resolves.toMatchObject({
      ok: false,
      error: { code: 'undo_failed', details: { guard: 'exists' } },
    });
  });
});

describe('gmail.labels.create preview', () => {
  it('renders the agent name as untrusted next to the collision count Google reports', async () => {
    const { ctx, gmail, callKinds } = harness();

    await expect(gmailLabelsCreateHandlers.preview(ctx, { name: 'X' })).resolves.toEqual({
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
            { kind: 'count', label: 'Existing labels with this name', value: 1 },
            { kind: 'count', label: 'Existing labels', value: 5 },
          ],
        },
        untrusted: [{ label: 'Label name', value: 'X' }],
      },
    });
    expect(callKinds).toEqual(['preview']);

    await expect(gmailLabelsCreateHandlers.preview(ctx, input)).resolves.toMatchObject({
      ok: true,
      value: {
        block: { blocks: [{ kind: 'resource' }, { value: 0 }, { value: 5 }] },
        untrusted: [{ label: 'Label name', value: 'Archive' }],
      },
    });
    await expect(gmailLabelsCreateHandlers.preview(ctx, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });

    gmail.failWith('labels.list', rateLimited('Gmail is throttling'));
    await expect(gmailLabelsCreateHandlers.preview(ctx, input)).resolves.toMatchObject({
      ok: false,
      error: { code: 'rate_limited' },
    });
  });

  it('selects the label name as the bound resource', () => {
    expect(gmailLabelsCreateHandlers.resourceSelector(input)).toEqual(['Archive']);
    expect(gmailLabelsCreateHandlers.resourceSelector({})).toEqual([]);
  });
});
