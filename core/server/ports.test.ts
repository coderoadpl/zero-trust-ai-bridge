import { describe, expect, it } from 'vitest';

import { ok } from '#core/domain/index.js';

import type { AuditSink, GoogleCallKind, ProviderClientSupplier, ProviderCtx } from './ports.js';

describe('provider operation ports', () => {
  it('keeps provider context typed without exposing token material', async () => {
    const callKind: GoogleCallKind = 'execute';
    let seenCallKind: GoogleCallKind | null = null;
    const audit: AuditSink = {
      providerCall: (event) => {
        seenCallKind = event.callKind;
        return Promise.resolve(ok(undefined));
      },
    };
    const tokenSupplier: ProviderClientSupplier = {
      withProviderClient: (_provider, useClient) => useClient({}),
    };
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
      tokenSupplier,
      audit,
      quota: { consumeOutboundCall: () => Promise.resolve(ok(undefined)) },
    };

    await expect(
      ctx.audit.providerCall({
        callKind,
        request: { path: '/gmail/v1/users/me/messages' },
        response: { ok: true },
      }),
    ).resolves.toEqual({ ok: true, value: undefined });
    expect(seenCallKind).toBe(callKind);
    await expect(ctx.tokenSupplier.withProviderClient('gmail', () => Promise.resolve(ok('client')))).resolves.toEqual({
      ok: true,
      value: 'client',
    });
  });
});
