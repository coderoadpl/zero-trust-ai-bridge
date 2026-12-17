import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { err, notFound, ok, type ConnectionOperationMeta } from '#core/domain/index.js';

import { createOperationRegistry } from '../registry.js';
import type {
  AuditAppendInput,
  GoogleConnectionPlaintext,
  ConnectionOperationDescriptor,
  ProbeOutcome,
  ProviderProbePort,
  SecretsOperationDescriptor,
} from '../ports.js';

import { probeOperation } from './probe.js';

const meta: ConnectionOperationMeta = {
  id: 'fixture.read',
  provider: 'fixture',
  version: '1.0.0',
  title: 'Fixture read',
  scopes: ['https://example.test/auth/read'],
  input: z.object({}),
  constrainable: [],
  idempotent: true,
  custody: 'google',
  readOnly: true,
  riskClass: 'low',
};

const descriptor: ConnectionOperationDescriptor = {
  meta,
  handlers: {
    resourceSelector: () => [],
    execute: () => Promise.resolve(ok(null)),
    preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
  },
};

const connection = (overrides: Partial<GoogleConnectionPlaintext> = {}): GoogleConnectionPlaintext => ({
  id: '123e4567-e89b-42d3-a456-426614174000',
  label: 'personal',
  accountEmail: 'owner@example.com',
  providers: ['gmail'],
  grantedScopes: ['https://example.test/auth/read'],
  refreshToken: 'refresh-token',
  accessToken: 'access-token',
  accessTokenExpiresAt: null,
  status: 'active',
  createdAt: '2026-09-22T08:00:00.000Z',
  lastRefreshedAt: '2026-09-22T08:00:00.000Z',
  lastUsedAt: '2026-09-22T08:00:00.000Z',
  ...overrides,
});

const probePort = (outcome: ProbeOutcome = 'granted'): ProviderProbePort => ({
  probe: () => Promise.resolve(ok({ outcome, status: 403, errorCode: 'scope_missing' })),
});

const deps = (options: {
  connections?: readonly GoogleConnectionPlaintext[];
  providerProbe?: ProviderProbePort;
  killSwitch?: 'off' | 'agent-writes' | 'all' | 'true';
}) => {
  const audited: AuditAppendInput[] = [];
  const stored = options.connections ?? [connection()];
  return {
    audited,
    deps: {
      auditEvents: {
        append: (event: AuditAppendInput) => {
          audited.push(event);
          return Promise.resolve({ ...event, seq: audited.length, payloadHash: '', prevHash: '', hash: '' });
        },
      },
      clock: { nowIso: () => '2026-09-22T08:00:00.000Z' },
      connections: {
        create: (input: GoogleConnectionPlaintext) => Promise.resolve(input),
        findById: (id: string) => Promise.resolve(stored.find((item) => item.id === id) ?? null),
        list: () => Promise.resolve(stored),
        findByLabel: () => Promise.resolve(null),
        replaceGrant: () => Promise.resolve(null),
        storeAccessToken: () => Promise.resolve(null),
        markNeedsReconnect: () => Promise.resolve(null),
        revoke: () => Promise.resolve(null),
      },
      ids: { nextId: () => 'a1b2c3d4-e89b-42d3-a456-426614174999' },
      killSwitch: options.killSwitch ?? 'off',
      providerProbe: options.providerProbe ?? probePort(),
      registry: createOperationRegistry([descriptor]),
      tokenSupplier: { withProviderClient: () => Promise.resolve(err(notFound('unused'))) },
    },
  };
};

const owner = { actor: { kind: 'owner', authId: null } } as const;

describe('probeOperation', () => {
  it('is owner-only', async () => {
    const { deps: state } = deps({});

    await expect(
      probeOperation(
        state,
        {
          actor: {
            kind: 'agent',
            credential: {
              id: '123e4567-e89b-42d3-a456-426614174111',
              name: 'agent',
              connectionId: '123e4567-e89b-42d3-a456-426614174000',
              secretHash: 'hash',
              executionMode: 'auto',
              grants: [],
              rateLimit: { requestsPerMinute: 1, googleCallsPerMinute: 1, googleCallsPerDay: 1 },
              allowHighRiskAuto: false,
              createdAt: '2026-09-22T08:00:00.000Z',
              expiresAt: null,
              revokedAt: null,
              lastUsedAt: '2026-09-22T08:00:00.000Z',
            },
          },
        },
        { operationId: 'fixture.read' },
      ),
    ).resolves.toMatchObject({ ok: false, error: { code: 'forbidden' } });
  });

  it('refuses an operation the registry does not know', async () => {
    const { deps: state } = deps({});

    await expect(probeOperation(state, owner, { operationId: 'fixture.missing' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('refuses to probe a secrets-custody operation over a connection', async () => {
    const { deps: state } = deps({});
    const secretsDescriptor: SecretsOperationDescriptor = {
      meta: { ...meta, id: 'outbound.read', provider: 'outbound', scopes: [], custody: 'secrets' },
      handlers: { resourceSelector: () => [], execute: () => Promise.resolve(ok(null)), preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })) },
    };

    await expect(
      probeOperation({ ...state, registry: createOperationRegistry([secretsDescriptor]) }, owner, { operationId: 'outbound.read' }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'forbidden', details: { reason: 'custody_mismatch' } } });
  });

  it('reports the outcome with the scopes the descriptor declares', async () => {
    const { deps: state } = deps({});

    await expect(probeOperation(state, owner, { operationId: 'fixture.read' })).resolves.toEqual({
      ok: true,
      value: {
        connectionId: '123e4567-e89b-42d3-a456-426614174000',
        accountEmail: 'owner@example.com',
        operationId: 'fixture.read',
        scopes: ['https://example.test/auth/read'],
        outcome: 'granted',
        status: 403,
        errorCode: 'scope_missing',
      },
    });
  });

  it('uses the named connection and refuses an unknown one', async () => {
    const { deps: state } = deps({});

    await expect(
      probeOperation(state, owner, {
        operationId: 'fixture.read',
        connectionId: '123e4567-e89b-42d3-a456-426614174000',
      }),
    ).resolves.toMatchObject({ ok: true });
    await expect(
      probeOperation(state, owner, {
        operationId: 'fixture.read',
        connectionId: '123e4567-e89b-42d3-a456-426614174222',
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
  });

  it('refuses when no connection is active and when several are', async () => {
    const { deps: none } = deps({ connections: [] });
    await expect(probeOperation(none, owner, { operationId: 'fixture.read' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const { deps: several } = deps({
      connections: [connection(), connection({ id: '123e4567-e89b-42d3-a456-426614174333', label: 'work' })],
    });
    await expect(probeOperation(several, owner, { operationId: 'fixture.read' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict' },
    });
  });

  it('refuses a connection that needs reconnecting', async () => {
    const { deps: state } = deps({ connections: [connection({ status: 'needs_reconnect' })] });

    await expect(
      probeOperation(state, owner, {
        operationId: 'fixture.read',
        connectionId: '123e4567-e89b-42d3-a456-426614174000',
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'reauth_required' } });
  });

  it('probes under agent-writes but never under the full kill switch', async () => {
    const probes: string[] = [];
    const probePortRecording: ProviderProbePort = {
      probe: (_ctx, operationId) => {
        probes.push(operationId);
        return Promise.resolve(ok({ outcome: 'granted', status: 200, errorCode: null }));
      },
    };
    const { deps: writesStopped } = deps({ killSwitch: 'agent-writes', providerProbe: probePortRecording });
    await expect(probeOperation(writesStopped, owner, { operationId: 'fixture.read' })).resolves.toMatchObject({
      ok: true,
    });
    expect(probes).toEqual(['fixture.read']);

    const { deps: stopped } = deps({ killSwitch: 'all', providerProbe: probePortRecording });
    await expect(probeOperation(stopped, owner, { operationId: 'fixture.read' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
    expect(probes).toEqual(['fixture.read']);
  });

  it('propagates a provider that cannot probe the operation', async () => {
    const { deps: state } = deps({
      providerProbe: { probe: () => Promise.resolve(err(notFound('No probe is defined for this operation'))) },
    });

    await expect(probeOperation(state, owner, { operationId: 'fixture.read' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });
});
