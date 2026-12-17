import { describe, expect, it } from 'vitest';

import { err, ok, rateLimited, type JsonValue } from '#core/domain/index.js';
import type { GoogleCallKind, ProviderCtx } from '#core/server/index.js';

import { createGmailClient } from '../../client.js';
import { mapGoogleFailure } from '../../errors.js';
import { createFakeGmailProvider, type FakeGmailProvider } from '../../fake/gmail.js';
import { GmailStub } from '../../fake/stub-server.js';

import { gmailMessagesModifyHandlers } from './messages-modify.js';
import { gmailMessagesSendHandlers } from './messages-send.js';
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

interface Harness {
  ctx: ProviderCtx;
  gmail: FakeGmailProvider;
  audited: { callKind: GoogleCallKind; response: JsonValue }[];
  waits: number[];
  quota: { spent: number };
}

const harness = (attempts = 3, googleCallsAllowed = Number.POSITIVE_INFINITY): Harness => {
  const waits: number[] = [];
  const gmail = createFakeGmailProvider({
    attempts,
    waitBeforeRetry: (attempt) => {
      waits.push(attempt);
      return Promise.resolve();
    },
  });
  const audited: { callKind: GoogleCallKind; response: JsonValue }[] = [];
  const quota = { spent: 0 };
  const ctx: ProviderCtx = {
    connection,
    tokenSupplier: { withProviderClient: (_provider, useClient) => useClient(gmail) },
    audit: {
      providerCall: (event) => {
        audited.push({ callKind: event.callKind, response: event.response });
        return Promise.resolve(ok(undefined));
      },
    },
    quota: {
      consumeOutboundCall: () => {
        if (quota.spent >= googleCallsAllowed) return Promise.resolve(err(rateLimited('Rate limit exceeded')));
        quota.spent += 1;
        return Promise.resolve(ok(undefined));
      },
    },
  };
  return { ctx, gmail, audited, waits, quota };
};

const modifyInput = { id: 'msg-1', addLabelIds: ['X'] };
const sendInput = { to: ['friend@example.com'], subject: 'Hi', body: 'Body' };

const failure = (status: number | null): ReturnType<typeof mapGoogleFailure> =>
  status === null ? mapGoogleFailure(new Error('socket hang up')) : mapGoogleFailure({ status });

describe('retries for idempotent calls', () => {
  it('retries a 429 with backoff until the call succeeds', async () => {
    const { ctx, gmail, audited, waits, quota } = harness();
    gmail.failWith('messages.modify', failure(429), failure(429));

    await expect(gmailMessagesModifyHandlers.execute(ctx, modifyInput, null)).resolves.toMatchObject({ ok: true });
    expect(gmail.callsOf('messages.modify')).toHaveLength(3);
    expect(audited).toHaveLength(3);
    expect(waits).toEqual([1, 2]);
    expect(quota.spent).toBe(3);
  });

  it('stops retrying when the outbound budget refuses the next attempt', async () => {
    const { ctx, gmail, audited, quota } = harness(3, 2);
    gmail.failWith('messages.modify', failure(429), failure(429));

    await expect(gmailMessagesModifyHandlers.execute(ctx, modifyInput, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'rate_limited' },
    });
    expect(gmail.callsOf('messages.modify')).toHaveLength(2);
    expect(audited).toHaveLength(2);
    expect(quota.spent).toBe(2);
  });

  it('never calls Google when the outbound budget is already spent', async () => {
    const { ctx, gmail, audited } = harness(3, 0);

    await expect(gmailMessagesModifyHandlers.execute(ctx, modifyInput, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'rate_limited' },
    });
    expect(gmail.calls).toEqual([]);
    expect(audited).toEqual([]);
  });

  it('retries a 503 and gives up after ZTAB_GOOGLE_RETRY_ATTEMPTS attempts', async () => {
    const { ctx, gmail, audited, waits } = harness(2);
    gmail.failWith('messages.modify', failure(503), failure(503), failure(503));

    await expect(gmailMessagesModifyHandlers.execute(ctx, modifyInput, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error', details: { status: 503 } },
    });
    expect(gmail.callsOf('messages.modify')).toHaveLength(2);
    expect(audited).toHaveLength(2);
    expect(waits).toEqual([1]);
  });

  it('does not retry a status outside 429 and 503', async () => {
    const { ctx, gmail, waits } = harness();
    gmail.failWith('messages.modify', failure(500));

    await expect(gmailMessagesModifyHandlers.execute(ctx, modifyInput, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });
    expect(gmail.callsOf('messages.modify')).toHaveLength(1);
    expect(waits).toEqual([]);
  });

  it('never rewrites an idempotent failure into uncertain_outcome', async () => {
    const { ctx, gmail } = harness(1);
    gmail.failWith('messages.modify', failure(null));

    await expect(gmailMessagesModifyHandlers.execute(ctx, modifyInput, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error', details: { status: null } },
    });
  });
});

describe('non-idempotent calls', () => {
  it('fails a timed-out send with uncertain_outcome after exactly one call', async () => {
    const { ctx, gmail, audited, waits } = harness();
    gmail.failWith('messages.send', failure(null));

    await expect(gmailMessagesSendHandlers.execute(ctx, sendInput, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'uncertain_outcome', details: { status: null } },
    });
    expect(gmail.callsOf('messages.send')).toHaveLength(1);
    expect(gmail.mailbox.sent).toHaveLength(0);
    expect(waits).toEqual([]);
    expect(audited).toEqual([
      {
        callKind: 'execute',
        response: {
          error: {
            code: 'uncertain_outcome',
            message: 'messages.send may already have taken effect; inspect the account before retrying',
          },
        },
      },
    ]);
  });

  it('refuses to retry a 503 send even though 503 is retryable', async () => {
    const { ctx, gmail } = harness();
    gmail.failWith('messages.send', failure(503));

    await expect(gmailMessagesSendHandlers.execute(ctx, sendInput, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'uncertain_outcome', details: { status: 503 } },
    });
    expect(gmail.callsOf('messages.send')).toHaveLength(1);
  });

  it('turns a thrown transport failure into uncertain_outcome without leaking its text', async () => {
    const { ctx, gmail, audited } = harness();
    gmail.throwOn('messages.send', new Error('socket hang up https://gmail.googleapis.com/?access_token=ya29.secret'));

    await expect(gmailMessagesSendHandlers.execute(ctx, sendInput, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'uncertain_outcome', details: { status: null } },
    });
    expect(gmail.callsOf('messages.send')).toHaveLength(1);
    expect(gmail.mailbox.sent).toHaveLength(0);
    expect(JSON.stringify(audited)).not.toContain('ya29');
  });

  it('passes a determinate refusal through untouched', async () => {
    const { ctx, gmail } = harness();
    gmail.failWith('messages.send', failure(403));

    await expect(gmailMessagesSendHandlers.execute(ctx, sendInput, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'scope_missing' },
    });
    expect(gmail.callsOf('messages.send')).toHaveLength(1);
  });
});

describe('compensation calls', () => {
  it('retries a 503 while undoing a label creation but never retries the creation itself', async () => {
    const { ctx, gmail } = harness();
    const undo = gmailLabelsCreateHandlers.undo;
    if (undo === undefined) throw new Error('expected an undo handler');
    const created = await gmailLabelsCreateHandlers.execute(ctx, { name: 'newsletter' }, null);
    if (!created.ok) throw new Error('expected the label to be created');
    gmail.failWith('labels.delete', failure(503), failure(503));

    await expect(undo(ctx, {}, created.value)).resolves.toMatchObject({ ok: true });
    expect(gmail.callsOf('labels.delete')).toHaveLength(3);

    gmail.failWith('labels.create', failure(503));
    await expect(gmailLabelsCreateHandlers.execute(ctx, { name: 'other' }, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'uncertain_outcome' },
    });
    expect(gmail.callsOf('labels.create')).toHaveLength(2);
  });
});

describe('a response the schema cannot read', () => {
  it('fails a send with uncertain_outcome', async () => {
    const stub = new GmailStub();
    await stub.start();
    try {
      const client = await createGmailClient({
        accessToken: 'ya29.stub-access-token',
        retry: { attempts: 3, waitBeforeRetry: () => Promise.resolve() },
        rootUrl: stub.rootUrl,
      });
      const ctx: ProviderCtx = {
        ...harness().ctx,
        tokenSupplier: { withProviderClient: (_provider, useClient) => useClient(client) },
      };
      stub.queued.push({ status: 200, body: { nothing: true } });

      await expect(gmailMessagesSendHandlers.execute(ctx, sendInput, null)).resolves.toMatchObject({
        ok: false,
        error: { code: 'uncertain_outcome', details: { status: null } },
      });
      expect(stub.requests).toHaveLength(1);
    } finally {
      await stub.stop();
    }
  });
});
