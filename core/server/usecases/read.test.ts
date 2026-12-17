import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import {
  err,
  ok,
  providerError,
  rateLimited,
  type AppError,
  type ConstraintPatternEngine,
  type Credential,
  type JsonValue,
  type ConnectionOperationMeta,
  type SecretsOperationMeta,
  type Project,
  type Result,
} from '#core/domain/index.js';

import type {
  AuditAppendInput,
  ContainmentResolverPort,
  GoogleConnectionPlaintext,
  LedgerRepositories,
  ConnectionOperationDescriptor,
  OperationDescriptor,
  OperationRecordPlaintext,
  SecretsOperationDescriptor,
} from '../ports.js';

import { executeRead } from './read.js';

const connectionId = '00000000-0000-4000-8000-000000000001';
const credentialId = '00000000-0000-4000-8000-000000000002';
const projectId = '00000000-0000-4000-8000-000000000003';
const recordId = '00000000-0000-4000-8000-000000000009';
const now = '2026-09-22T08:00:00.000Z';

const patternEngine: ConstraintPatternEngine = {
  compile: ({ regex, flags }) => {
    const compiled = new RegExp(regex, flags);
    return ok({ test: (input) => compiled.test(input) });
  },
};

const readMeta: ConnectionOperationMeta = {
  id: 'fixture.read',
  provider: 'fixture',
  version: '1',
  title: 'Read fixture',
  scopes: ['fixture.read'],
  input: z.strictObject({ id: z.string(), limit: z.number().optional() }),
  constrainable: [{ path: 'id' }, { path: 'limit' }],
  idempotent: true,
  custody: 'google',
  readOnly: true,
  riskClass: 'low',
};

const writeMeta: ConnectionOperationMeta = {
  id: 'fixture.write',
  provider: 'fixture',
  version: '1',
  title: 'Write fixture',
  scopes: ['fixture.read'],
  input: z.strictObject({ id: z.string() }),
  constrainable: [{ path: 'id' }],
  idempotent: true,
  custody: 'google',
  readOnly: false,
  reversible: true,
  undoReversible: true,
  riskClass: 'medium',
};

const descriptorFor = (meta: ConnectionOperationMeta, executeResult?: Result<JsonValue, AppError>): ConnectionOperationDescriptor => ({
  meta,
  handlers: {
    resourceSelector: () => [],
    execute: async (ctx) => {
      const quota = await ctx.quota.consumeOutboundCall();
      return quota.ok ? (executeResult ?? ok({ items: ['a'] })) : quota;
    },
    preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Items', value: 1 }, untrusted: [] })),
  },
});

const connection: GoogleConnectionPlaintext = {
  id: connectionId,
  label: 'personal',
  accountEmail: 'owner@example.com',
  providers: ['fixture'],
  grantedScopes: ['fixture.read'],
  refreshToken: 'refresh',
  accessToken: null,
  accessTokenExpiresAt: null,
  status: 'active',
  createdAt: now,
  lastRefreshedAt: now,
  lastUsedAt: now,
};

const credential = (overrides: Partial<Credential> = {}): Credential => ({
  id: credentialId,
  name: 'reader',
  connectionId,
  secretHash: 'hash',
  executionMode: 'approval',
  grants: [{ operationId: 'fixture.read', constraints: { id: { kind: 'pattern', regex: 'msg-.*' } } }],
  expiresAt: null,
  rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1200, googleCallsPerDay: 20_000 },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: now,
  lastUsedAt: now,
  ...overrides,
});

const project = (overrides: Partial<Project> = {}): Project => ({
  id: projectId,
  name: 'run',
  credentialId,
  connectionId,
  status: 'draft',
  note: null,
  createdAt: now,
  submittedAt: null,
  decidedAt: null,
  startedAt: null,
  finishedAt: null,
  expiresAt: null,
  projectHash: null,
  previewedAt: null,
  boundExecutionMode: null,
  boundAllowHighRiskAuto: null,
  ...overrides,
});

interface DepsOptions {
  descriptor?: OperationDescriptor | null;
  connection?: GoogleConnectionPlaintext | null;
  project?: Project | null;
  outboundError?: AppError;
  containmentResolver?: ContainmentResolverPort | undefined;
}

const deps = (options: DepsOptions = {}) => {
  const audit: AuditAppendInput[] = [];
  const descriptor = options.descriptor === undefined ? descriptorFor(readMeta) : options.descriptor;
  const storedConnection = options.connection === undefined ? connection : options.connection;
  const auditEvents: LedgerRepositories['auditEvents'] = {
    append: (event: AuditAppendInput) => {
      audit.push(event);
      return Promise.resolve({ ...event, seq: audit.length, payloadHash: 'payload', prevHash: 'prev', hash: 'head' });
    },
    findById: () => Promise.resolve(null),
    findBySeq: () => Promise.resolve(null),
    list: () => Promise.resolve([]),
    verifyChain: () => Promise.resolve(ok({ seq: audit.length, hash: 'head' })),
  };
  const records: OperationRecordPlaintext[] = [];
  const operationRecords: Pick<LedgerRepositories['operationRecords'], 'create' | 'finishExecution'> = {
    create: (record) => {
      records.push(record);
      return Promise.resolve(record);
    },
    finishExecution: async (finish) => {
      const index = records.findIndex((item) => item.id === finish.recordId && item.status === finish.fromStatus);
      if (index === -1) return null;
      const current = records[index];
      if (current === undefined) return null;
      const next: OperationRecordPlaintext = finish.outcome.ok
        ? { ...current, status: finish.successStatus, result: finish.outcome.result, finishedAt: finish.finishedAt }
        : { ...current, status: finish.failureStatus, error: finish.outcome.error, finishedAt: finish.finishedAt };
      records[index] = next;
      await auditEvents.append(finish.audit);
      return next;
    },
  };
  return {
    audit,
    records,
    deps: {
      auditEvents,
      clock: { nowIso: () => now },
      connections: {
        create: () => Promise.reject(new Error('unused')),
        findById: () => Promise.resolve(storedConnection),
      },
      hasher: { sha256Hex: (input: string) => `hash:${input}` },
      ids: { nextId: () => '00000000-0000-4000-8000-000000000009' },
      operationRecords,
      patternEngine,
      projects: {
        findById: () => Promise.resolve(options.project ?? null),
      },
      rateLimits: {
        consumeInboundRequest: () => Promise.resolve(ok(undefined)),
        peekInboundBucket: () => Promise.resolve(ok(undefined)),
        checkOutboundCall: () =>
          Promise.resolve(options.outboundError === undefined ? ok(undefined) : err(options.outboundError)),
      },
      registry: {
        get: () => descriptor,
        list: () => (descriptor === null ? [] : [descriptor]),
        listMeta: () => (descriptor === null ? [] : [descriptor.meta]),
        listOperations: () => [],
      },
      scopeCoverage: {},
      containmentResolver: options.containmentResolver,
      containmentMemoSeconds: 30,
      tokenSupplier: {
        withProviderClient: <Output>(
          _provider: string,
          _connectionId: string,
          useClient: (client: unknown) => Promise<Result<Output, AppError>>,
        ) => useClient({}),
      },
    },
  };
};

const agent = (overrides: Partial<Credential> = {}) => ({ actor: { kind: 'agent', credential: credential(overrides) } } as const);

describe('executeRead', () => {
  it('serves a granted read, records an executed ledger row and audits read.served', async () => {
    const state = deps();

    await expect(executeRead(state.deps, agent(), { operationId: 'fixture.read', input: { id: 'msg-1' } })).resolves.toEqual({
      ok: true,
      value: { operationId: 'fixture.read', operationRecordId: recordId, result: { items: ['a'] } },
    });
    expect(state.records).toMatchObject([
      {
        id: recordId,
        projectId: null,
        sequence: null,
        kind: 'read',
        operationId: 'fixture.read',
        status: 'executed',
        input: { id: 'msg-1' },
        inputHash: 'hash:{"id":"msg-1"}',
        result: { items: ['a'] },
        error: null,
        clientRef: null,
        preState: null,
        finishedAt: now,
      },
    ]);
    expect(state.audit.map((event) => event.action)).toEqual(['read.served']);
    expect(state.audit[0]?.payload).toEqual({
      operationId: 'fixture.read',
      inputHash: 'hash:{"id":"msg-1"}',
      resultHash: 'hash:{"items":["a"]}',
    });
    expect(state.audit[0]?.subject).toMatchObject({ operationRecordId: recordId });
  });

  it('associates the read with a project the credential owns without sequencing it', async () => {
    const state = deps({ project: project() });

    await expect(
      executeRead(state.deps, agent(), { operationId: 'fixture.read', input: { id: 'msg-1' }, projectId }),
    ).resolves.toMatchObject({ ok: true });
    expect(state.audit[0]?.subject).toMatchObject({ projectId });
    expect(state.records[0]).toMatchObject({ projectId, sequence: null, kind: 'read' });
  });

  it('serves an approval-mode credential immediately instead of queueing the read for approval', async () => {
    const state = deps();

    await expect(
      executeRead(state.deps, agent({ executionMode: 'approval' }), { operationId: 'fixture.read', input: { id: 'msg-1' } }),
    ).resolves.toMatchObject({ ok: true });
    expect(state.records.map((record) => record.status)).toEqual(['executed']);
  });

  it('refuses owners, revoked credentials and expired credentials', async () => {
    const state = deps();

    await expect(
      executeRead(state.deps, { actor: { kind: 'owner', authId: null } }, { operationId: 'fixture.read', input: { id: 'msg-1' } }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'forbidden' } });
    await expect(
      executeRead(state.deps, agent({ revokedAt: now }), { operationId: 'fixture.read', input: { id: 'msg-1' } }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'credential_expired' } });
    await expect(
      executeRead(state.deps, agent({ expiresAt: '2026-09-21T08:00:00.000Z' }), {
        operationId: 'fixture.read',
        input: { id: 'msg-1' },
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'credential_expired' } });
    expect(state.audit).toHaveLength(0);
  });

  it('refuses unknown operations, write operations and ungranted operations', async () => {
    await expect(
      executeRead(deps({ descriptor: null }).deps, agent(), { operationId: 'fixture.read', input: { id: 'msg-1' } }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
    await expect(
      executeRead(deps({ descriptor: descriptorFor(writeMeta) }).deps, agent({ grants: [{ operationId: 'fixture.write', constraints: {} }] }), {
        operationId: 'fixture.write',
        input: { id: 'msg-1' },
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
    await expect(
      executeRead(deps().deps, agent({ grants: [{ operationId: 'other.read', constraints: {} }] }), {
        operationId: 'fixture.read',
        input: { id: 'msg-1' },
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'forbidden' } });
  });

  it('refuses reads across custody: a connection-less credential and a secrets-custody descriptor', async () => {
    const secretsRead = { ...readMeta, id: 'outbound.read', provider: 'outbound', scopes: [], custody: 'secrets' } satisfies SecretsOperationMeta;
    const connectionLess = agent({ connectionId: null, grants: [{ operationId: 'outbound.read', constraints: {} }] });
    const secretsDescriptor: SecretsOperationDescriptor = {
      meta: secretsRead,
      handlers: { resourceSelector: () => [], execute: () => Promise.resolve(ok({})), preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Items', value: 1 }, untrusted: [] })) },
    };

    await expect(
      executeRead(deps().deps, agent({ connectionId: null }), { operationId: 'fixture.read', input: { id: 'msg-1' } }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'forbidden', details: { reason: 'custody_mismatch' } } });
    await expect(
      executeRead(deps({ descriptor: secretsDescriptor }).deps, connectionLess, { operationId: 'outbound.read', input: { id: 'msg-1' } }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'forbidden', details: { reason: 'custody_mismatch' } } });
  });

  it('refuses malformed input, uncompilable grants and constraint violations', async () => {
    const dateMeta = {
      ...readMeta,
      id: 'fixture.date',
      input: z.strictObject({ when: z.coerce.date() }),
      constrainable: [],
    } satisfies ConnectionOperationMeta;
    await expect(
      executeRead(deps().deps, agent(), { operationId: 'fixture.read', input: { unknown: true } }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
    await expect(
      executeRead(
        deps({ descriptor: descriptorFor(dateMeta) }).deps,
        agent({ grants: [{ operationId: 'fixture.date', constraints: {} }] }),
        { operationId: 'fixture.date', input: { when: '2026-09-22T08:00:00.000Z' } },
      ),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation', message: 'Read input must be JSON-compatible' } });
    await expect(
      executeRead(deps().deps, agent({ grants: [{ operationId: 'fixture.read', constraints: { nope: { kind: 'exact', value: 1 } } }] }), {
        operationId: 'fixture.read',
        input: { id: 'msg-1' },
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
    await expect(
      executeRead(deps().deps, agent(), { operationId: 'fixture.read', input: { id: 'other-1' } }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'constraint_violation' } });
  });

  it('checks containment before serving a read and charges the agent outbound bucket', async () => {
    const containedMeta = {
      ...readMeta,
      constrainable: [
        {
          path: 'id',
          containment: { relation: 'fixture.parents', self: 'allowed', required: true },
        },
      ],
    } satisfies ConnectionOperationMeta;
    let executed = false;
    const descriptor = descriptorFor(containedMeta, ok({ inside: true }));
    const state = deps({ descriptor: { ...descriptor, handlers: { ...descriptor.handlers, execute: () => {
      executed = true;
      return Promise.resolve(ok({ inside: true }));
    } } } });
    const resolver = (ids: readonly string[]): ContainmentResolverPort => ({
      chain: async (ctx) => {
        const quota = await ctx.quota.consumeOutboundCall();
        if (!quota.ok) return quota;
        return ok({ kind: 'resolved', ids, sharedHop: null });
      },
    });
    const containedAgent = agent({
      grants: [
        {
          operationId: 'fixture.read',
          constraints: { id: { kind: 'within', roots: ['root'], allowShared: false, required: true } },
        },
      ],
    });

    await expect(executeRead(state.deps, containedAgent, { operationId: 'fixture.read', input: { id: 'leaf' } })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Containment resolver is not configured' },
    });

    state.deps.containmentResolver = resolver(['leaf', 'outside']);
    await expect(executeRead(state.deps, containedAgent, { operationId: 'fixture.read', input: { id: 'leaf' } })).resolves.toMatchObject({
      ok: false,
      error: { code: 'constraint_violation', details: { reason: 'outside_containment' } },
    });
    expect(executed).toBe(false);

    state.deps.containmentResolver = resolver(['leaf', 'root']);
    Object.assign(state.deps, { containmentMemoSeconds: undefined });
    await expect(executeRead(state.deps, containedAgent, { operationId: 'fixture.read', input: { id: 'leaf' } })).resolves.toMatchObject({
      ok: true,
      value: { result: { inside: true } },
    });

    const limited = deps({ descriptor: descriptorFor(containedMeta), outboundError: rateLimited() });
    limited.deps.containmentResolver = resolver(['leaf', 'root']);
    await expect(executeRead(limited.deps, containedAgent, { operationId: 'fixture.read', input: { id: 'leaf' } })).resolves.toMatchObject({
      ok: false,
      error: { code: 'rate_limited' },
    });
  });

  it('refuses a missing connection, an inactive connection and missing scopes', async () => {
    await expect(
      executeRead(deps({ connection: null }).deps, agent(), { operationId: 'fixture.read', input: { id: 'msg-1' } }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
    await expect(
      executeRead(deps({ connection: { ...connection, status: 'needs_reconnect' } }).deps, agent(), {
        operationId: 'fixture.read',
        input: { id: 'msg-1' },
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'reauth_required' } });
    await expect(
      executeRead(deps({ connection: { ...connection, grantedScopes: [] } }).deps, agent(), {
        operationId: 'fixture.read',
        input: { id: 'msg-1' },
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'scope_missing' } });
  });

  it('hides a project owned by another credential and reports rate limits and provider failures', async () => {
    await expect(
      executeRead(deps({ project: project({ credentialId: '00000000-0000-4000-8000-000000000099' }) }).deps, agent(), {
        operationId: 'fixture.read',
        input: { id: 'msg-1' },
        projectId,
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
    await expect(
      executeRead(deps().deps, agent(), { operationId: 'fixture.read', input: { id: 'msg-1' }, projectId }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
    await expect(
      executeRead(deps({ outboundError: rateLimited() }).deps, agent(), { operationId: 'fixture.read', input: { id: 'msg-1' } }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'rate_limited' } });

    const failing = deps({ descriptor: descriptorFor(readMeta, err(providerError('Gmail is down', { status: 503 }))) });
    await expect(
      executeRead(failing.deps, agent(), { operationId: 'fixture.read', input: { id: 'msg-1' } }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'provider_error' } });
    expect(failing.records).toMatchObject([
      {
        kind: 'read',
        status: 'failed',
        result: null,
        error: { code: 'provider_error', message: 'Gmail is down', details: { status: 503 } },
      },
    ]);
    expect(failing.audit.map((event) => event.action)).toEqual(['operation.failed']);
  });

  it('reports internal when the read record cannot be finished', async () => {
    const state = deps();
    const stalled = {
      ...state.deps,
      operationRecords: { ...state.deps.operationRecords, finishExecution: () => Promise.resolve(null) },
    };

    await expect(
      executeRead(stalled, agent(), { operationId: 'fixture.read', input: { id: 'msg-1' } }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'internal' } });
  });
});

describe('multi-scope read descriptors', () => {
  const twoScopeMeta: ConnectionOperationMeta = { ...readMeta, scopes: ['fixture.read', 'fixture.extra'] };

  const runWithScopes = (grantedScopes: readonly string[]) =>
    executeRead(
      deps({
        descriptor: descriptorFor(twoScopeMeta),
        connection: { ...connection, grantedScopes: [...grantedScopes] },
      }).deps,
      agent(),
      { operationId: 'fixture.read', input: { id: 'msg-1' } },
    );

  it('refuses a read when only one of the two required scopes is granted', async () => {
    await expect(runWithScopes(['fixture.read'])).resolves.toMatchObject({
      ok: false,
      error: { code: 'scope_missing' },
    });
    await expect(runWithScopes(['fixture.extra'])).resolves.toMatchObject({
      ok: false,
      error: { code: 'scope_missing' },
    });
  });

  it('serves the read once both required scopes are granted', async () => {
    await expect(runWithScopes(['fixture.read', 'fixture.extra'])).resolves.toMatchObject({ ok: true });
  });
});
