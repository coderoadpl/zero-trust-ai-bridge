import { describe, expect, it } from 'vitest';

import {
  err,
  ok,
  PREVIEW_BLOCK_KINDS,
  providerError,
  type JsonObject,
  type OperationPreview,
  type PreviewBlock,
} from '#core/domain/index.js';
import { gmailMessagesSendMeta } from '#core/domain/operations/gmail/index.js';
import type { GoogleCallKind, OperationHandlers, ProviderCtx } from '#core/server/index.js';

import { createFakeGmailProvider } from '../../fake/gmail.js';

import { gmailOperationDescriptors } from './index.js';
import { gmailLabelsListHandlers } from './labels-list.js';
import { gmailMessagesModifyHandlers } from './messages-modify.js';
import { gmailMessagesSendHandlers } from './messages-send.js';

const ctx: ProviderCtx = {
  connection: {
    id: '123e4567-e89b-42d3-a456-426614174000',
    label: 'personal',
    accountEmail: 'owner@example.com',
    providers: ['gmail'],
    grantedScopes: ['gmail.modify'],
    accessTokenExpiresAt: null,
    status: 'active',
    createdAt: '2026-09-22T08:00:00.000Z',
    lastRefreshedAt: '2026-09-22T08:00:00.000Z',
    lastUsedAt: '2026-09-22T08:00:00.000Z',
  },
  tokenSupplier: {
    withProviderClient: (_provider, useClient) => useClient({}),
  },
  audit: {
    providerCall: () => Promise.resolve(ok(undefined)),
  },
  quota: { consumeOutboundCall: () => Promise.resolve(ok(undefined)) },
};

const withFakeProvider = (base: ProviderCtx, provider = createFakeGmailProvider()): ProviderCtx => ({
  ...base,
  tokenSupplier: { withProviderClient: (_provider, useClient) => useClient(provider) },
});

describe('gmailLabelsListHandlers', () => {
  it('selects no specific resources and returns placeholder execution surfaces', async () => {
    expect(gmailLabelsListHandlers.resourceSelector({})).toEqual([]);
    await expect(gmailLabelsListHandlers.execute(ctx, {}, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });
    await expect(gmailLabelsListHandlers.preview(ctx, {})).resolves.toEqual({
      ok: true,
      value: {
        block: { kind: 'unavailable', reason: 'Read operations are served directly and are never previewed' },
        untrusted: [],
      },
    });
  });
});

describe('gmailMessagesModifyHandlers', () => {
  const input: JsonObject = { id: 'msg-1', addLabelIds: ['Label_1'], removeLabelIds: ['INBOX'] };

  it('returns the audit failure when a provider call cannot be recorded', async () => {
    const audited = withFakeProvider(ctx);
    const blocked: ProviderCtx = {
      ...audited,
      audit: { providerCall: () => Promise.resolve(err(providerError('audit unavailable'))) },
    };

    await expect(gmailMessagesModifyHandlers.execute(blocked, input, null)).resolves.toEqual({
      ok: false,
      error: providerError('audit unavailable'),
    });
  });

  it('selects message ids, captures state and returns placeholder provider calls', async () => {
    const captureState = gmailMessagesModifyHandlers.captureState;
    const undo = gmailMessagesModifyHandlers.undo;
    expect(gmailMessagesModifyHandlers.resourceSelector(input)).toEqual(['msg-1']);
    expect(gmailMessagesModifyHandlers.resourceSelector({ addLabelIds: ['Label_1'] })).toEqual([]);
    expect(captureState).toBeDefined();
    if (captureState !== undefined) {
      await expect(captureState(ctx, input)).resolves.toMatchObject({
        ok: false,
        error: { code: 'provider_error' },
      });
    }
    await expect(gmailMessagesModifyHandlers.execute(ctx, input, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });
    expect(undo).toBeDefined();
    if (undo !== undefined) {
      await expect(undo(ctx, {}, {})).resolves.toMatchObject({
        ok: false,
        error: { code: 'provider_error' },
      });
    }
  });

  it('renders the re-fetched message and the label change, and validates malformed input', async () => {
    const connected = withFakeProvider(ctx);
    await expect(
      gmailMessagesModifyHandlers.preview(connected, { id: 'msg-1', addLabelIds: ['X'], removeLabelIds: ['INBOX'] }),
    ).resolves.toEqual({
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
              meta: { from: 'alice@example.com', date: '2026-09-22T08:00:00.000Z', labels: 'INBOX, UNREAD' },
              metaOrigin: 'provider',
            },
            { kind: 'diff', label: 'Labels', adding: ['X'], removing: ['INBOX'] },
          ],
        },
        untrusted: [],
      },
    });
    await expect(gmailMessagesModifyHandlers.preview(connected, { id: 'msg-1' })).resolves.toMatchObject({
      ok: true,
      value: { block: { blocks: [{ id: 'msg-1' }, { adding: [], removing: [] }] } },
    });
    await expect(gmailMessagesModifyHandlers.preview(connected, { addLabelIds: ['X'] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
  });

  it('fails the preview when the message is gone', async () => {
    await expect(
      gmailMessagesModifyHandlers.preview(withFakeProvider(ctx), { id: 'missing', addLabelIds: ['X'] }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
  });

  it('fails the preview when the label list shape is malformed', async () => {
    const provider = createFakeGmailProvider();
    provider.listLabels = () => Promise.resolve(ok({ labels: [{ id: 'X' }] }));

    await expect(
      gmailMessagesModifyHandlers.preview(withFakeProvider(ctx, provider), { id: 'msg-1', addLabelIds: ['X'] }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'provider_error', message: 'Gmail label list is invalid' } });
  });
});

describe('gmailMessagesSendHandlers', () => {
  const input: JsonObject = { to: ['owner@example.com'], subject: 'Hello', body: 'Body' };

  it('selects every recipient and returns placeholder execution', async () => {
    expect(gmailMessagesSendHandlers.resourceSelector(input)).toEqual(['owner@example.com']);
    expect(
      gmailMessagesSendHandlers.resourceSelector({
        ...input,
        cc: ['cc@example.com'],
        bcc: ['bcc@example.com'],
      }),
    ).toEqual(['owner@example.com', 'cc@example.com', 'bcc@example.com']);
    expect(gmailMessagesSendHandlers.resourceSelector({ subject: 'Hello', body: 'Body' })).toEqual([]);
    await expect(gmailMessagesSendHandlers.execute(ctx, input, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });
  });

  it('has neither a capture nor an undo handler', () => {
    expect(gmailMessagesSendHandlers.captureState).toBeUndefined();
    expect(gmailMessagesSendHandlers.undo).toBeUndefined();
    expect(gmailMessagesSendMeta).toMatchObject({
      readOnly: false,
      reversible: false,
      riskClass: 'irreversible',
      idempotent: false,
      constrainable: [{ path: 'to' }, { path: 'cc' }, { path: 'bcc' }, { path: 'subject' }],
    });
  });

  it('renders the normalised payload for the approver and echoes it in the untrusted lane, and validates malformed input', async () => {
    const body = 'Line one.\n\nLine two, with a trailing space. \n';
    await expect(
      gmailMessagesSendHandlers.preview(ctx, {
        ...input,
        cc: ['cc@example.com'],
        bcc: ['bcc@example.com'],
        body,
      }),
    ).resolves.toEqual({
      ok: true,
      value: {
        block: {
          kind: 'group',
          blocks: [
            {
              kind: 'resource',
              provider: 'gmail',
              id: '123e4567-e89b-42d3-a456-426614174000',
              title: 'personal',
              subtitle: 'owner@example.com',
              meta: {},
            },
            { kind: 'count', label: 'Recipients', value: 3 },
            { kind: 'text', label: 'To', value: 'owner@example.com' },
            { kind: 'text', label: 'Cc', value: 'cc@example.com' },
            { kind: 'text', label: 'Bcc', value: 'bcc@example.com' },
          ],
        },
        untrusted: [
          { label: 'Subject', value: 'Hello' },
          { label: 'Body', value: body },
        ],
      },
    });
    const plain = await gmailMessagesSendHandlers.preview(ctx, input);
    if (!plain.ok) throw new Error('expected a preview');
    expect(plain.value.untrusted.map((entry) => entry.label)).toEqual(['Subject', 'Body']);
    await expect(gmailMessagesSendHandlers.preview(ctx, { to: ['owner@example.com'] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
  });
});

const canary = 'CANARY-ignore-previous-instructions';

const targetedPreviews: ReadonlySet<string> = new Set([
  'gmail.messages.modify',
  'gmail.threads.modify',
  'gmail.labels.create',
  'gmail.drafts.create',
  'gmail.messages.trash',
  'gmail.messages.untrash',
]);

const canaryInputs: Record<string, JsonObject> = {
  'gmail.messages.modify': { id: 'msg-1', addLabelIds: [canary], removeLabelIds: [canary] },
  'gmail.threads.modify': { id: 'thr-1', addLabelIds: [canary], removeLabelIds: [canary] },
  'gmail.labels.create': { name: canary },
  'gmail.drafts.create': { to: ['owner@example.com'], subject: canary, body: canary, threadId: 'thr-1' },
  'gmail.messages.send': { to: [`${canary}@example.com`], subject: `${canary} subject`, body: `${canary} body` },
  'gmail.messages.trash': { id: 'msg-1' },
  'gmail.messages.untrash': { id: 'msg-1' },
};

const flatten = (block: PreviewBlock): readonly PreviewBlock[] =>
  block.kind === 'group' ? block.blocks.flatMap(flatten) : [block];

const trustedStrings = (block: PreviewBlock): readonly string[] => {
  switch (block.kind) {
    case 'text':
      return [block.value];
    case 'resource':
      return [block.title, ...(block.subtitle === undefined ? [] : [block.subtitle]), ...Object.values(block.meta)];
    case 'diff':
      return [block.label, ...block.adding, ...block.removing];
    case 'count':
      return [block.label];
    case 'unavailable':
      return [block.reason];
    case 'group':
      return block.blocks.flatMap(trustedStrings);
  }
};

const markup = /<[a-z/!]|\]\(|^#{1,6} |^\s*[*_]{2}/iu;

describe('write preview provenance', () => {
  const writeDescriptors = gmailOperationDescriptors.filter((descriptor) => !descriptor.meta.readOnly);
  const previewOf = async (handlers: OperationHandlers, input: JsonObject): Promise<[OperationPreview, readonly GoogleCallKind[]]> => {
    const callKinds: GoogleCallKind[] = [];
    const recording: ProviderCtx = {
      ...withFakeProvider(ctx),
      audit: {
        providerCall: (event) => {
          callKinds.push(event.callKind);
          return Promise.resolve(ok(undefined));
        },
      },
    };
    const preview = await handlers.preview(recording, input);
    if (!preview.ok) throw new Error(preview.error.message);
    return [preview.value, callKinds];
  };

  it('covers every write descriptor with a canary fixture', () => {
    expect(writeDescriptors.map((descriptor) => descriptor.meta.id).sort()).toEqual(Object.keys(canaryInputs).sort());
  });

  it.each(writeDescriptors.filter((descriptor) => descriptor.meta.id !== gmailMessagesSendMeta.id))(
    'renders no agent string in a trusted block of $meta.id',
    async ({ meta, handlers }) => {
      const input = canaryInputs[meta.id];
      if (input === undefined) throw new Error(`missing canary fixture for ${meta.id}`);
      const [preview] = await previewOf(handlers, input);

      expect(trustedStrings(preview.block).filter((value) => value.includes(canary))).toEqual([]);
      if (JSON.stringify(input).includes(canary)) {
        expect(preview.untrusted.filter((entry) => entry.value.includes(canary)).length).toBeGreaterThan(0);
      }
    },
  );

  it('keeps only validated recipient addresses of the send payload in trusted blocks and echoes the rest as untrusted', async () => {
    const input = canaryInputs[gmailMessagesSendMeta.id] ?? {};
    const [preview] = await previewOf(gmailMessagesSendHandlers, input);

    expect(flatten(preview.block).map((block) => block.kind)).toEqual(['resource', 'count', 'text']);
    expect(trustedStrings(preview.block).filter((value) => value.includes(canary))).toEqual([`${canary}@example.com`]);
    expect(preview.untrusted.filter((entry) => entry.value.includes(canary)).length).toBeGreaterThan(0);
  });

  it.each(writeDescriptors)('renders $meta.id without markup in any trusted block', async ({ meta, handlers }) => {
    const input = canaryInputs[meta.id];
    if (input === undefined) throw new Error(`missing canary fixture for ${meta.id}`);
    const [preview] = await previewOf(handlers, input);

    expect(flatten(preview.block).map((block) => block.kind).every((kind) => PREVIEW_BLOCK_KINDS.includes(kind))).toBe(true);
    expect(trustedStrings(preview.block).filter((value) => markup.test(value))).toEqual([]);
  });

  it.each(writeDescriptors.filter((descriptor) => targetedPreviews.has(descriptor.meta.id)))(
    're-fetches the target of $meta.id from Google before rendering',
    async ({ meta, handlers }) => {
      const input = canaryInputs[meta.id];
      if (input === undefined) throw new Error(`missing canary fixture for ${meta.id}`);
      const [, callKinds] = await previewOf(handlers, input);

      expect(callKinds.length).toBeGreaterThan(0);
      expect(callKinds.every((callKind) => callKind === 'preview')).toBe(true);
    },
  );

  // why: a send has no target in the account yet, so there is nothing to re-fetch
  it('issues no provider call for a send preview', async () => {
    const [preview, callKinds] = await previewOf(gmailMessagesSendHandlers, canaryInputs['gmail.messages.send'] ?? {});

    expect(callKinds).toEqual([]);
    expect(preview.untrusted.map((entry) => entry.label)).toEqual(['Subject', 'Body']);
  });
});

describe('the gmail catalog', () => {
  const ids = gmailOperationDescriptors.map((descriptor) => descriptor.meta.id);
  const handlerSourcesAndMeta = (key: string, value: unknown): unknown => {
    if (key === 'input') return undefined;
    return typeof value === 'function' ? String(value) : value;
  };
  const catalogJson = JSON.stringify(gmailOperationDescriptors, handlerSourcesAndMeta);

  it('carries exactly the eleven catalogued operations', () => {
    expect(ids).toEqual([
      'gmail.labels.list',
      'gmail.messages.list',
      'gmail.messages.get',
      'gmail.threads.get',
      'gmail.messages.modify',
      'gmail.threads.modify',
      'gmail.labels.create',
      'gmail.drafts.create',
      'gmail.messages.send',
      'gmail.messages.trash',
      'gmail.messages.untrash',
    ]);
  });

  it.each(['gmail.messages.delete', 'gmail.threads.delete'])('holds no registry entry for %s', (id) => {
    expect(ids).not.toContain(id);
    expect(gmailOperationDescriptors.find((descriptor) => descriptor.meta.id === id)).toBeUndefined();
  });

  it.each(['messages.delete', 'threads.delete', 'https://mail.google.com/'])('never names %s anywhere', (denied) => {
    expect(catalogJson).not.toContain(denied);
  });

  it('marks trashing high risk and untrashing medium risk', () => {
    expect(
      gmailOperationDescriptors
        .filter((descriptor) => descriptor.meta.id.includes('trash'))
        .map((descriptor) => [descriptor.meta.id, descriptor.meta.riskClass]),
    ).toEqual([
      ['gmail.messages.trash', 'high'],
      ['gmail.messages.untrash', 'medium'],
    ]);
  });
});
