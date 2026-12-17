import { describe, expect, it } from 'vitest';

import { err, ok, providerError, rateLimited, scopeMissing, type AppError, type JsonValue } from '#core/domain/index.js';
import type { GoogleCallKind, ProviderCtx } from '#core/server/index.js';

import { mapGoogleFailure } from './errors.js';
import { createFakeDriveProvider, FakeDriveProvider } from './fake/drive.js';
import { createFakeGmailProvider, type FakeGmailProvider } from './fake/gmail.js';
import { DRIVE_PROBE_CALLS } from './operations/drive/probe.js';
import { gmailOperationDescriptors } from './operations/gmail/index.js';
import { GMAIL_PROBE_CALLS, gmailProbePort, googleProbePort } from './probe.js';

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

const harness = (attempts = 1): Harness => {
  const gmail = createFakeGmailProvider({ attempts, waitBeforeRetry: () => Promise.resolve() });
  const audited: { callKind: GoogleCallKind; request: JsonValue }[] = [];
  const ctx: ProviderCtx = {
    connection,
    tokenSupplier: { withProviderClient: (_provider, useClient) => useClient(gmail) },
    audit: {
      providerCall: (event) => {
        audited.push({ callKind: event.callKind, request: event.request });
        return Promise.resolve(ok(undefined));
      },
    },
    quota: { consumeOutboundCall: () => Promise.resolve(ok(undefined)) },
  };
  return { ctx, gmail, audited };
};

class FailingDriveProvider extends FakeDriveProvider {
  private readonly failedWith: AppError;

  constructor(failedWith: AppError) {
    super();
    this.failedWith = failedWith;
  }

  override getFile() {
    return Promise.resolve(err(this.failedWith));
  }
}

describe('gmailProbePort', () => {
  it('defines a minimal call for every catalog operation', () => {
    const missing = gmailOperationDescriptors
      .map((descriptor) => descriptor.meta.id)
      .filter((id) => !Object.hasOwn(GMAIL_PROBE_CALLS, id));
    expect(missing).toEqual([]);
  });

  it('refuses an operation it cannot probe', async () => {
    const { ctx } = harness();

    await expect(gmailProbePort.probe(ctx, 'gmail.messages.delete')).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('reports granted and audits exactly one probe call carrying no operation record', async () => {
    const { ctx, gmail, audited } = harness();

    await expect(gmailProbePort.probe(ctx, 'gmail.labels.list')).resolves.toEqual({
      ok: true,
      value: { outcome: 'granted', status: 200, errorCode: null },
    });
    expect(gmail.calls.map((call) => call.kind)).toEqual(['labels.list']);
    expect(audited).toEqual([{ callKind: 'probe', request: { method: 'labels.list', probe: {} } }]);
  });

  it('treats a refusal on an absent target as proof that the scope is granted', async () => {
    const { ctx, gmail } = harness();

    await expect(gmailProbePort.probe(ctx, 'gmail.messages.get')).resolves.toMatchObject({
      ok: true,
      value: { outcome: 'granted', errorCode: 'not_found' },
    });
    await expect(gmailProbePort.probe(ctx, 'gmail.threads.get')).resolves.toMatchObject({
      ok: true,
      value: { outcome: 'granted', errorCode: 'not_found' },
    });
    await expect(gmailProbePort.probe(ctx, 'gmail.messages.modify')).resolves.toMatchObject({
      ok: true,
      value: { outcome: 'granted', errorCode: 'not_found' },
    });
    await expect(gmailProbePort.probe(ctx, 'gmail.messages.trash')).resolves.toMatchObject({
      ok: true,
      value: { outcome: 'granted', errorCode: 'not_found' },
    });
    await expect(gmailProbePort.probe(ctx, 'gmail.messages.untrash')).resolves.toMatchObject({
      ok: true,
      value: { outcome: 'granted', errorCode: 'not_found' },
    });
    await expect(gmailProbePort.probe(ctx, 'gmail.threads.modify')).resolves.toMatchObject({
      ok: true,
      value: { outcome: 'granted', errorCode: 'not_found' },
    });
    expect(gmail.mailbox.messages.map((message) => message.labelIds)).toEqual([
      ['INBOX', 'UNREAD'],
      ['INBOX'],
      ['INBOX', 'UNREAD'],
      ['INBOX'],
    ]);
  });

  it('reads a 4xx rejection as an authorised call', async () => {
    const { ctx, gmail } = harness();
    gmail.failWith('labels.create', mapGoogleFailure({ status: 409 }));

    await expect(gmailProbePort.probe(ctx, 'gmail.labels.create')).resolves.toEqual({
      ok: true,
      value: { outcome: 'granted', status: 409, errorCode: 'provider_error' },
    });
  });

  it('reads a 400 rejection of an empty send as an authorised call', async () => {
    const { ctx, gmail } = harness();
    gmail.failWith('messages.send', mapGoogleFailure({ status: 400 }));

    await expect(gmailProbePort.probe(ctx, 'gmail.messages.send')).resolves.toEqual({
      ok: true,
      value: { outcome: 'granted', status: 400, errorCode: 'provider_error' },
    });
    expect(gmail.mailbox.sent).toHaveLength(0);
  });

  it('reports scope_missing when Google refuses for lack of scope', async () => {
    const { ctx, gmail } = harness();
    gmail.failWith('drafts.create', mapGoogleFailure({ status: 403 }));

    await expect(gmailProbePort.probe(ctx, 'gmail.drafts.create')).resolves.toEqual({
      ok: true,
      value: { outcome: 'scope_missing', status: 403, errorCode: 'scope_missing' },
    });
  });

  it('retries a probe only when the probed operation is idempotent', async () => {
    const { ctx, gmail } = harness(3);
    const unavailable = mapGoogleFailure({ status: 503 });
    gmail.failWith('messages.list', unavailable, unavailable, unavailable);

    await expect(gmailProbePort.probe(ctx, 'gmail.messages.list')).resolves.toMatchObject({
      ok: true,
      value: { outcome: 'inconclusive', status: 503, errorCode: 'provider_error' },
    });
    expect(gmail.callsOf('messages.list')).toHaveLength(3);

    gmail.failWith('messages.send', unavailable, unavailable, unavailable);

    await expect(gmailProbePort.probe(ctx, 'gmail.messages.send')).resolves.toMatchObject({
      ok: true,
      value: { outcome: 'inconclusive', status: 503, errorCode: 'uncertain_outcome' },
    });
    expect(gmail.callsOf('messages.send')).toHaveLength(1);
    expect(gmail.mailbox.sent).toHaveLength(0);
  });

  it('reports inconclusive when the answer proves nothing about the scope', async () => {
    const { ctx, gmail } = harness();
    gmail.failWith('messages.list', mapGoogleFailure({ status: 429 }));
    await expect(gmailProbePort.probe(ctx, 'gmail.messages.list')).resolves.toMatchObject({
      ok: true,
      value: { outcome: 'inconclusive', status: 429 },
    });

    gmail.failWith('messages.list', mapGoogleFailure({ status: 500 }));
    await expect(gmailProbePort.probe(ctx, 'gmail.messages.list')).resolves.toMatchObject({
      ok: true,
      value: { outcome: 'inconclusive', status: 500 },
    });

    gmail.failNext = 'messages.list';
    await expect(gmailProbePort.probe(ctx, 'gmail.messages.list')).resolves.toMatchObject({
      ok: true,
      value: { outcome: 'inconclusive', status: null },
    });
  });
});

describe('googleProbePort Drive calls', () => {
  it('defines the harmless Drive probes from the Phase 6 catalog', () => {
    expect(Object.keys(DRIVE_PROBE_CALLS).sort()).toEqual([
      'drive.files.copy',
      'drive.files.create',
      'drive.files.get',
      'drive.files.list',
      'drive.files.move',
      'drive.files.readContent',
      'drive.files.rename',
      'drive.files.replaceDocContent',
      'drive.files.trash',
      'drive.files.untrash',
      'drive.files.updateContent',
    ]);
  });

  it('routes Drive probes through the Drive client and audits the probe call', async () => {
    const drive = createFakeDriveProvider();
    const audited: { callKind: GoogleCallKind; request: JsonValue }[] = [];
    const ctx: ProviderCtx = {
      connection,
      tokenSupplier: { withProviderClient: (_provider, useClient) => useClient(drive) },
      audit: {
        providerCall: (event) => {
          audited.push({ callKind: event.callKind, request: event.request });
          return Promise.resolve(ok(undefined));
        },
      },
      quota: { consumeOutboundCall: () => Promise.resolve(ok(undefined)) },
    };

    await expect(googleProbePort.probe(ctx, 'drive.files.get')).resolves.toMatchObject({
      ok: true,
      value: { outcome: 'granted', errorCode: 'not_found' },
    });
    expect(drive.calls.map((call) => call.kind)).toEqual(['getFile']);
    expect(audited).toEqual([
      { callKind: 'probe', request: { method: 'files.get', probe: { fileId: 'ztab-absent-drive-file' } } },
    ]);
  });

  it('can execute every Drive probe definition through the fake', async () => {
    const drive = createFakeDriveProvider();
    const audited: { callKind: GoogleCallKind; request: JsonValue }[] = [];
    const ctx: ProviderCtx = {
      connection,
      tokenSupplier: { withProviderClient: (_provider, useClient) => useClient(drive) },
      audit: {
        providerCall: (event) => {
          audited.push({ callKind: event.callKind, request: event.request });
          return Promise.resolve(ok(undefined));
        },
      },
      quota: { consumeOutboundCall: () => Promise.resolve(ok(undefined)) },
    };

    for (const operationId of Object.keys(DRIVE_PROBE_CALLS)) {
      await expect(googleProbePort.probe(ctx, operationId)).resolves.toMatchObject({ ok: true });
    }

    expect(audited).toHaveLength(Object.keys(DRIVE_PROBE_CALLS).length);
    expect(audited.every((entry) => entry.callKind === 'probe')).toBe(true);
  });

  it('classifies Drive probe failures with the same outcome rules as Gmail', async () => {
    const outcomes = [
      { error: scopeMissing('missing'), outcome: 'scope_missing' },
      { error: providerError('bad request', { status: 400 }), outcome: 'granted' },
      { error: providerError('server failed', { status: 500 }), outcome: 'inconclusive' },
    ] as const;

    for (const item of outcomes) {
      const drive = new FailingDriveProvider(item.error);
      const ctx: ProviderCtx = {
        connection,
        tokenSupplier: { withProviderClient: (_provider, useClient) => useClient(drive) },
        audit: { providerCall: () => Promise.resolve(ok(undefined)) },
        quota: { consumeOutboundCall: () => Promise.resolve(ok(undefined)) },
      };

      await expect(googleProbePort.probe(ctx, 'drive.files.get')).resolves.toMatchObject({
        ok: true,
        value: { outcome: item.outcome },
      });
    }
  });

  it('fails closed before and after the Drive probe call when dependencies refuse', async () => {
    const wrongClientCtx: ProviderCtx = {
      connection,
      tokenSupplier: { withProviderClient: (_provider, useClient) => useClient({}) },
      audit: { providerCall: () => Promise.resolve(ok(undefined)) },
      quota: { consumeOutboundCall: () => Promise.resolve(ok(undefined)) },
    };
    await expect(googleProbePort.probe(wrongClientCtx, 'drive.files.get')).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });

    const quotaCtx: ProviderCtx = {
      connection,
      tokenSupplier: { withProviderClient: (_provider, useClient) => useClient(createFakeDriveProvider()) },
      audit: { providerCall: () => Promise.resolve(ok(undefined)) },
      quota: { consumeOutboundCall: () => Promise.resolve(err(rateLimited('spent'))) },
    };
    await expect(googleProbePort.probe(quotaCtx, 'drive.files.get')).resolves.toMatchObject({
      ok: false,
      error: { code: 'rate_limited' },
    });

    const auditCtx: ProviderCtx = {
      connection,
      tokenSupplier: { withProviderClient: (_provider, useClient) => useClient(createFakeDriveProvider()) },
      audit: { providerCall: () => Promise.resolve(err(providerError('audit failed'))) },
      quota: { consumeOutboundCall: () => Promise.resolve(ok(undefined)) },
    };
    await expect(googleProbePort.probe(auditCtx, 'drive.files.get')).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });

    await expect(googleProbePort.probe(auditCtx, 'drive.files.delete')).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });
});
