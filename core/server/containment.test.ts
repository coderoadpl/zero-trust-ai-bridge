import { describe, expect, it } from 'vitest';

import { err, notFound, ok, rateLimited, type ContainmentObligation, type Result } from '#core/domain/index.js';

import {
  checkContainment,
  createContainmentMemo,
  grantContainmentObligations,
  ownerProviderCtx,
} from './containment.js';
import type {
  AuditAppendInput,
  ContainmentChain,
  ContainmentResolverPort,
  GoogleConnectionPlaintext,
  ProviderCtx,
} from './ports.js';

const now = '2026-09-22T08:00:00.000Z';

const connection: GoogleConnectionPlaintext = {
  id: '00000000-0000-4000-8000-000000000001',
  label: 'personal',
  accountEmail: 'owner@example.com',
  providers: ['fixture'],
  grantedScopes: ['fixture.write'],
  refreshToken: 'refresh',
  accessToken: null,
  accessTokenExpiresAt: null,
  status: 'active',
  createdAt: now,
  lastRefreshedAt: now,
  lastUsedAt: now,
};

const obligation = (overrides: Partial<ContainmentObligation> = {}): ContainmentObligation => ({
  path: 'id',
  relation: 'fixture.parents',
  value: 'leaf',
  roots: ['root'],
  self: 'allowed',
  allowShared: false,
  ...overrides,
});

const providerCtx = (consume = () => Promise.resolve(ok(undefined))): ProviderCtx => ({
  connection,
  tokenSupplier: {
    withProviderClient: (_provider, useClient) => useClient({}),
  },
  audit: {
    providerCall: () => Promise.resolve(ok(undefined)),
  },
  quota: {
    consumeOutboundCall: consume,
  },
});

const deps = (resolver: ContainmentResolverPort, clock = () => now) => ({
  clock: { nowIso: clock },
  containmentMemoSeconds: 30,
  resolver,
});

const staticResolver = (chain: Result<ContainmentChain, ReturnType<typeof notFound>>): ContainmentResolverPort => ({
  chain: () => Promise.resolve(chain),
});

describe('checkContainment', () => {
  it('expires containment memo entries after the configured ttl', () => {
    const memo = createContainmentMemo(30);
    const input = { connectionId: connection.id, relation: 'fixture.parents', id: 'leaf' };
    const chain = { kind: 'resolved', ids: ['leaf', 'root'], sharedHop: null } as const;

    memo.set({ ...input, nowIso: now, chain });

    expect(memo.get({ ...input, nowIso: '2026-09-22T08:00:30.000Z' })).toEqual(chain);
    expect(memo.get({ ...input, nowIso: '2026-09-22T08:00:31.000Z' })).toBeNull();
  });

  it('accepts a chain containing an allowed root and rejects self when denied', async () => {
    const resolver = staticResolver(ok({ kind: 'resolved', ids: ['leaf', 'root'], sharedHop: null }));

    await expect(
      checkContainment(deps(resolver), { providerCtx: providerCtx(), executionMode: 'approval', readOnly: false }, [obligation()], 'proposal'),
    ).resolves.toMatchObject({
      ok: true,
      value: [{ chain: { kind: 'resolved', ids: ['leaf', 'root'], sharedHop: null }, obligation: { value: 'leaf' } }],
    });
    await expect(
      checkContainment(
        deps(staticResolver(ok({ kind: 'resolved', ids: ['root'], sharedHop: null }))),
        { providerCtx: providerCtx(), executionMode: 'approval', readOnly: false },
        [obligation({ self: 'denied', value: 'root' })],
        'proposal',
      ),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'constraint_violation', details: { reason: 'outside_containment', path: 'id', kind: 'within' } },
    });
  });

  it('maps missing roots, unresolved ids and refused chains to fail-closed reasons', async () => {
    await expect(
      checkContainment(
        deps(staticResolver(ok({ kind: 'resolved', ids: ['leaf', 'other'], sharedHop: null }))),
        { providerCtx: providerCtx(), executionMode: 'approval', readOnly: true },
        [obligation()],
        'read',
      ),
    ).resolves.toMatchObject({ ok: false, error: { code: 'constraint_violation', details: { reason: 'outside_containment' } } });
    await expect(
      checkContainment(
        deps(staticResolver(err(notFound()))),
        { providerCtx: providerCtx(), executionMode: 'approval', readOnly: true },
        [obligation()],
        'read',
      ),
    ).resolves.toMatchObject({ ok: false, error: { code: 'constraint_violation', details: { reason: 'containment_unresolved' } } });
    await expect(
      checkContainment(
        deps(staticResolver(ok({ kind: 'refused', reason: 'ambiguous' }))),
        { providerCtx: providerCtx(), executionMode: 'approval', readOnly: true },
        [obligation()],
        'read',
      ),
    ).resolves.toMatchObject({ ok: false, error: { code: 'constraint_violation', details: { reason: 'containment_refused' } } });
  });

  it('passes provider and rate-limit errors through and maps execution containment failures to stale target', async () => {
    await expect(
      checkContainment(
        deps(staticResolver(err(rateLimited()))),
        { providerCtx: providerCtx(), executionMode: 'approval', readOnly: false },
        [obligation()],
        'proposal',
      ),
    ).resolves.toMatchObject({ ok: false, error: { code: 'rate_limited' } });
    await expect(
      checkContainment(
        deps(staticResolver(ok({ kind: 'resolved', ids: ['leaf', 'other'], sharedHop: null }))),
        { providerCtx: providerCtx(), executionMode: 'approval', readOnly: false },
        [obligation()],
        'execution',
      ),
    ).resolves.toMatchObject({ ok: false, error: { code: 'stale_target', details: { reason: 'containment_changed' } } });
  });

  it('refuses shared auto-write destinations unless the constraint opts in', async () => {
    const resolver = staticResolver(ok({ kind: 'resolved', ids: ['leaf', 'root'], sharedHop: 'root' }));
    const context = { providerCtx: providerCtx(), executionMode: 'auto' as const, readOnly: false };

    await expect(checkContainment(deps(resolver), context, [obligation()], 'proposal')).resolves.toMatchObject({
      ok: false,
      error: { code: 'constraint_violation', details: { reason: 'shared_destination' } },
    });
    await expect(checkContainment(deps(resolver), context, [obligation({ allowShared: true })], 'proposal')).resolves.toMatchObject({
      ok: true,
      value: [{ chain: { kind: 'resolved', ids: ['leaf', 'root'], sharedHop: 'root' }, obligation: { value: 'leaf' } }],
    });
  });

  it('applies only the shared rule to waived obligations', async () => {
    const waived = obligation({ roots: 'anywhere' });
    const context = { providerCtx: providerCtx(), executionMode: 'auto' as const, readOnly: false };

    await expect(
      checkContainment(deps(staticResolver(ok({ kind: 'resolved', ids: ['leaf', 'elsewhere'], sharedHop: null }))), context, [waived], 'proposal'),
    ).resolves.toMatchObject({ ok: true });
    const shared = staticResolver(ok({ kind: 'resolved', ids: ['leaf', 'elsewhere'], sharedHop: 'elsewhere' }));
    await expect(checkContainment(deps(shared), context, [waived], 'proposal')).resolves.toMatchObject({
      ok: false,
      error: { code: 'constraint_violation', details: { reason: 'shared_destination', path: 'id', kind: 'waived' } },
    });
    await expect(checkContainment(deps(shared), context, [waived], 'execution')).resolves.toMatchObject({
      ok: false,
      error: { code: 'stale_target', details: { reason: 'containment_changed' } },
    });
    await expect(checkContainment(deps(shared), context, [{ ...waived, allowShared: true }], 'proposal')).resolves.toMatchObject({
      ok: true,
    });
  });

  it('adds waived obligations only where the shared rule can refuse: auto writes', () => {
    const meta = {
      constrainable: [{ path: 'id', containment: { relation: 'fixture.parents', self: 'allowed' as const, required: true } }],
    };
    const grant = { operationId: 'fixture.write', constraints: {}, containmentWaived: true };

    expect(grantContainmentObligations(grant, { ...meta, readOnly: false }, { id: 'leaf' }, 'auto')).toEqual([
      obligation({ roots: 'anywhere' }),
    ]);
    expect(grantContainmentObligations(grant, { ...meta, readOnly: false }, { id: 'leaf' }, 'approval')).toEqual([]);
    expect(grantContainmentObligations(grant, { ...meta, readOnly: true }, { id: 'leaf' }, 'auto')).toEqual([]);
  });

  it('passes a matching pre-state seed to the resolver without caching whole chains', async () => {
    const calls: unknown[] = [];
    let currentNow = now;
    const resolver: ContainmentResolverPort = {
      seedFromPre: (_relation, pre, item) =>
        pre === 'seeded' && item.value === 'leaf' ? { id: 'leaf', parents: ['root'], shared: false } : null,
      chain: (_ctx, _relation, _id, _memo, _nowIso, seeded) => {
        calls.push(seeded ?? null);
        return Promise.resolve(ok({ kind: 'resolved', ids: ['leaf', 'root'], sharedHop: null }));
      },
    };
    const memo = createContainmentMemo(30);
    const context = { providerCtx: providerCtx(), executionMode: 'approval' as const, readOnly: false };

    await checkContainment(deps(resolver, () => currentNow), { ...context, preState: 'seeded' }, [obligation()], 'execution', memo);
    await checkContainment(deps(resolver, () => currentNow), context, [obligation()], 'proposal', memo);
    await checkContainment(deps(resolver, () => currentNow), context, [obligation()], 'proposal', memo);
    currentNow = '2026-09-22T08:00:31.000Z';
    await checkContainment(deps(resolver, () => currentNow), context, [obligation()], 'proposal', memo);

    expect(calls).toEqual([{ id: 'leaf', parents: ['root'], shared: false }, null, null, null]);
  });
});

describe('ownerProviderCtx', () => {
  it('uses an unmetered quota and keeps resolve calls audited', async () => {
    const audit: AuditAppendInput[] = [];
    const ctx = ownerProviderCtx({
      auditEvents: {
        append: (event) => {
          audit.push(event);
          return Promise.resolve(event);
        },
      },
      clock: { nowIso: () => now },
      connection,
      ids: { nextId: () => '00000000-0000-4000-8000-000000000099' },
      operationRecordId: null,
      tokenSupplier: {
        withProviderClient: (_provider, _connectionId, useClient) => useClient({}),
      },
    });

    await expect(ctx.quota.consumeOutboundCall()).resolves.toEqual({ ok: true, value: undefined });
    await expect(ctx.audit.providerCall({ callKind: 'resolve', request: { id: 'leaf' }, response: { ok: true } })).resolves.toEqual({
      ok: true,
      value: undefined,
    });
    expect(audit).toMatchObject([{ action: 'google.call', callKind: 'resolve' }]);
  });
});
