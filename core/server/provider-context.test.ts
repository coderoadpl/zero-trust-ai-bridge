import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import {
  err,
  ok,
  rateLimited,
  type ConnectionOperationMeta,
  type JsonObject,
  type OperationMetaWithoutCustody,
  type SecretsOperationMeta,
} from '#core/domain/index.js';

import {
  auditedEgress,
  connectionContext,
  createProviderContext,
  credentialQuota,
  custodyConnection,
  custodyMatches,
  providerContextFor,
  secretCallQuota,
  secretsCustodyHandlers,
  unmeteredQuota,
  usageMarkedEgress,
} from './provider-context.js';
import type {
  AuditAppendInput,
  ConnectionOperationDescriptor,
  EgressCall,
  EgressPort,
  PreparedRequest,
  GoogleConnectionPlaintext,
  OperationCtx,
  OperationDescriptor,
  OperationHandlers,
  ProviderCtx,
  SecretMetadataPort,
  SecretsOperationDescriptor,
  SecretsProviderCtx,
} from './ports.js';

const connection: GoogleConnectionPlaintext = {
  id: '00000000-0000-4000-8000-000000000001',
  label: 'personal',
  accountEmail: 'owner@example.com',
  providers: ['fixture'],
  grantedScopes: ['scope'],
  refreshToken: 'refresh-token',
  accessToken: 'access-token',
  accessTokenExpiresAt: null,
  status: 'active',
  createdAt: '2026-09-22T08:00:00.000Z',
  lastRefreshedAt: '2026-09-22T08:00:00.000Z',
  lastUsedAt: '2026-09-22T08:00:00.000Z',
};

describe('createProviderContext', () => {
  it('passes metadata only and appends operation-scoped call audit events', async () => {
    const events: AuditAppendInput[] = [];
    const suppliedConnectionIds: string[] = [];
    const ctx = createProviderContext({
      auditEvents: {
        append: (event) => {
          events.push(event);
          return Promise.resolve(event);
        },
      },
      clock: { nowIso: () => '2026-09-22T08:00:00.000Z' },
      connection,
      ids: { nextId: () => '00000000-0000-4000-8000-000000000002' },
      operationRecordId: '00000000-0000-4000-8000-000000000003',
      quota: unmeteredQuota,
      tokenSupplier: {
        withProviderClient: (_provider, connectionId, useClient) => {
          suppliedConnectionIds.push(connectionId);
          return useClient({});
        },
      },
    });

    expect(ctx.connection).toEqual({
      id: connection.id,
      label: connection.label,
      accountEmail: connection.accountEmail,
      providers: connection.providers,
      grantedScopes: connection.grantedScopes,
      accessTokenExpiresAt: null,
      status: connection.status,
      createdAt: connection.createdAt,
      lastRefreshedAt: connection.lastRefreshedAt,
      lastUsedAt: connection.lastUsedAt,
    });
    await expect(
      ctx.audit.providerCall({
        callKind: 'preview',
        request: { id: 'request' },
        response: { id: 'response' },
      }),
    ).resolves.toEqual(ok(undefined));
    expect(suppliedConnectionIds).toEqual([]);
    await expect(ctx.tokenSupplier.withProviderClient('provider', () => Promise.resolve(ok('client')))).resolves.toEqual(
      ok('client'),
    );
    expect(events).toEqual([
      {
        id: '00000000-0000-4000-8000-000000000002',
        at: '2026-09-22T08:00:00.000Z',
        actor: { kind: 'system' },
        action: 'google.call',
        subject: {
          connectionId: connection.id,
          operationRecordId: '00000000-0000-4000-8000-000000000003',
        },
        callKind: 'preview',
        payload: { request: { id: 'request' }, response: { id: 'response' } },
      },
    ]);
  });

  it('omits operation id for connection-scoped calls', async () => {
    const events: AuditAppendInput[] = [];
    const ctx = createProviderContext({
      auditEvents: {
        append: (event) => {
          events.push(event);
          return Promise.resolve(event);
        },
      },
      clock: { nowIso: () => '2026-09-22T08:00:00.000Z' },
      connection: { ...connection, refreshToken: 'rotated', accessToken: null },
      ids: { nextId: () => '00000000-0000-4000-8000-000000000004' },
      operationRecordId: null,
      quota: unmeteredQuota,
      tokenSupplier: {
        withProviderClient: (_provider, _connectionId, useClient) => useClient({}),
      },
    });

    await ctx.audit.providerCall({
      callKind: 'probe',
      request: {},
      response: {},
    });
    expect(events[0]?.subject).toEqual({ connectionId: connection.id });
  });
});

describe('outbound quota', () => {
  it('spends one token of the credential budget per call and passes the refusal through', async () => {
    const asked: { credentialId: string; nowIso: string }[] = [];
    const quota = credentialQuota({
      clock: { nowIso: () => '2026-09-22T08:00:00.000Z' },
      credential: {
        id: '00000000-0000-4000-8000-00000000000a',
        rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1, googleCallsPerDay: 20_000 },
      },
      rateLimits: {
        checkOutboundCall: (credentialId, _limit, nowIso) => {
          asked.push({ credentialId, nowIso });
          return Promise.resolve(asked.length > 1 ? err(rateLimited('Rate limit exceeded')) : ok(undefined));
        },
      },
    });

    await expect(quota.consumeOutboundCall()).resolves.toEqual({ ok: true, value: undefined });
    await expect(quota.consumeOutboundCall()).resolves.toMatchObject({ ok: false, error: { code: 'rate_limited' } });
    expect(asked).toEqual([
      { credentialId: '00000000-0000-4000-8000-00000000000a', nowIso: '2026-09-22T08:00:00.000Z' },
      { credentialId: '00000000-0000-4000-8000-00000000000a', nowIso: '2026-09-22T08:00:00.000Z' },
    ]);
  });

  it('never refuses an owner-initiated call', async () => {
    await expect(unmeteredQuota.consumeOutboundCall()).resolves.toEqual({ ok: true, value: undefined });
  });
});

const operationRecordId = '00000000-0000-4000-8000-000000000003';
const custodyMismatch = { ok: false, error: { code: 'forbidden', details: { reason: 'custody_mismatch' } } };

const baseMeta = {
  id: 'fixture.write',
  provider: 'fixture',
  version: '1',
  title: 'Fixture write',
  scopes: ['scope'],
  input: z.strictObject({ id: z.string() }),
  constrainable: [{ path: 'id' }],
  idempotent: false,
  readOnly: false,
  reversible: false,
  riskClass: 'irreversible',
} satisfies OperationMetaWithoutCustody;

const googleMeta = { ...baseMeta, custody: 'google' } satisfies ConnectionOperationMeta;

const secretsMeta = { ...baseMeta, id: 'outbound.call', provider: 'outbound', scopes: [], custody: 'secrets' } satisfies SecretsOperationMeta;

const secretRepository = {
  findPoolByName: (name: string) =>
    Promise.resolve(name === 'apis' ? { id: 'pool-id', name, description: '', createdAt: '', updatedAt: '' } : null),
  findByName: () => Promise.resolve(null),
  findById: () => Promise.resolve(null),
  revoke: () => Promise.resolve(null),
};

const secretMetadata: SecretMetadataPort = secretRepository;

const seenContexts: unknown[] = [];

const recordingHandlers = <Ctx>(): OperationHandlers<Ctx> => ({
  resourceSelector: () => [],
  execute: (ctx, input) => {
    seenContexts.push(ctx);
    return Promise.resolve(ok({ executed: input }));
  },
  captureState: (ctx) => {
    seenContexts.push(ctx);
    return Promise.resolve(ok({ anchor: true }));
  },
  preview: (ctx) => {
    seenContexts.push(ctx);
    return Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] }));
  },
  previewResult: (ctx) => {
    seenContexts.push(ctx);
    return Promise.resolve(ok({ block: { kind: 'count', label: 'Result', value: 1 }, untrusted: [] }));
  },
  autoAllowed: (ctx) => {
    seenContexts.push(ctx);
    return Promise.resolve(ok(true));
  },
});

const minimalHandlers = <Ctx>(): OperationHandlers<Ctx> => ({
  resourceSelector: () => [],
  execute: () => Promise.resolve(ok({})),
  preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
});

const contextInput = (
  events: AuditAppendInput[],
  overrides: { connection?: GoogleConnectionPlaintext | null; operationRecordId?: string | null; egress?: EgressPort | null } = {},
) => ({
  auditEvents: {
    append: (event: AuditAppendInput) => {
      events.push(event);
      return Promise.resolve(event);
    },
  },
  clock: { nowIso: () => '2026-09-22T08:00:00.000Z' },
  connection: overrides.connection === undefined ? connection : overrides.connection,
  credentialId: null,
  egress: overrides.egress ?? null,
  executionMode: null,
  ids: { nextId: () => '00000000-0000-4000-8000-000000000009' },
  operationRecordId: overrides.operationRecordId === undefined ? operationRecordId : overrides.operationRecordId,
  quota: unmeteredQuota,
  secrets: secretMetadata,
  tokenSupplier: { withProviderClient: <Output>(_provider: string, _connectionId: string, useClient: (client: unknown) => Promise<Output>) => useClient({}) },
});

const input: JsonObject = { id: 'x' };

const exerciseAll = async (descriptor: OperationDescriptor, events: AuditAppendInput[] = [], connectionValue: GoogleConnectionPlaintext | null = connection) => {
  const binding = providerContextFor(descriptor, contextInput(events, { connection: connectionValue }));
  if (!binding.ok) throw new Error('binding refused');
  await binding.value.handlers.execute(input, null);
  await binding.value.handlers.captureState?.(input);
  await binding.value.handlers.preview(input);
  await binding.value.handlers.previewResult?.({});
  await binding.value.handlers.autoAllowed?.(input);
  return binding.value;
};

describe('providerContextFor', () => {
  it('binds connection-custody handlers to a connection context and exposes it for containment', async () => {
    seenContexts.length = 0;
    const binding = await exerciseAll({ meta: googleMeta, handlers: recordingHandlers<ProviderCtx>() });

    expect(seenContexts).toHaveLength(5);
    expect(seenContexts.every((ctx) => z.object({ connection: z.object({ id: z.literal(connection.id) }) }).safeParse(ctx).success)).toBe(true);
    expect(binding.connectionCtx?.connection.id).toBe(connection.id);
    expect(connectionContext(ok(binding))).toMatchObject({ ok: true, value: { connection: { id: connection.id } } });
  });

  it('refuses a connection-custody descriptor without a connection', () => {
    expect(providerContextFor({ meta: googleMeta, handlers: minimalHandlers<ProviderCtx>() }, contextInput([]))).toMatchObject({ ok: true });
    expect(providerContextFor({ meta: googleMeta, handlers: minimalHandlers<ProviderCtx>() }, contextInput([], { connection: null }))).toMatchObject(custodyMismatch);
  });

  it('leaves optional handlers unbound when the descriptor has none', () => {
    const binding = providerContextFor({ meta: googleMeta, handlers: minimalHandlers<ProviderCtx>() }, contextInput([]));

    expect(binding).toMatchObject({ ok: true, value: { handlers: { captureState: undefined, previewResult: undefined, autoAllowed: undefined } } });
  });

  it('binds secrets-custody handlers to a context holding the secret metadata port, the audited egress, the audit sink and the quota only', async () => {
    seenContexts.length = 0;
    const events: AuditAppendInput[] = [];
    const descriptor: SecretsOperationDescriptor = { meta: secretsMeta, handlers: secretsCustodyHandlers(recordingHandlers<SecretsProviderCtx>()) };
    const binding = await exerciseAll(descriptor, events, null);

    expect(binding.connectionCtx).toBeNull();
    expect(connectionContext(ok(binding))).toMatchObject(custodyMismatch);
    expect(seenContexts).toHaveLength(5);
    const [ctx] = seenContexts;
    expect(Object.keys(z.object({}).loose().parse(ctx)).sort()).toEqual(['audit', 'egress', 'executionMode', 'quota', 'secrets']);
    const secretsCtx = z.custom<SecretsProviderCtx>((value) => typeof value === 'object' && value !== null && 'secrets' in value).parse(ctx);
    expect(Object.keys(secretsCtx.secrets).sort()).toEqual(['findById', 'findByName', 'findPoolByName']);
    expect(secretsCtx.secrets).not.toBe(secretMetadata);
    await expect(secretsCtx.secrets.findPoolByName('apis')).resolves.toMatchObject({ id: 'pool-id' });
    await expect(secretsCtx.secrets.findByName({ poolId: 'pool-id', name: 'token' })).resolves.toBeNull();
    await expect(secretsCtx.secrets.findById('secret-id')).resolves.toBeNull();
    await expect(secretsCtx.audit.providerCall({ callKind: 'execute', request: { r: 1 }, response: { s: 2 } })).resolves.toEqual(ok(undefined));
    await expect(secretsCtx.audit.providerCall({ callKind: 'capture', request: {}, response: {} })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    expect(events).toEqual([
      {
        id: '00000000-0000-4000-8000-000000000009',
        at: '2026-09-22T08:00:00.000Z',
        actor: { kind: 'system' },
        action: 'http.call',
        subject: { operationRecordId },
        callKind: 'execute',
        payload: { request: { r: 1 }, response: { s: 2 } },
      },
    ]);
  });

  it('audits secrets calls outside an operation record without a subject id', async () => {
    const events: AuditAppendInput[] = [];
    const binding = providerContextFor(
      { meta: secretsMeta, handlers: secretsCustodyHandlers({ ...minimalHandlers<SecretsProviderCtx>(), execute: async (ctx) => {
        await ctx.audit.providerCall({ callKind: 'probe', request: {}, response: {} });
        return ok({});
      } }) },
      contextInput(events, { connection: null, operationRecordId: null }),
    );
    if (!binding.ok) throw new Error('binding refused');
    await binding.value.handlers.execute(input, null);

    expect(events.map((event) => [event.action, event.callKind, event.subject])).toEqual([['http.call', 'probe', {}]]);
  });

  it('refuses custody mismatches between the descriptor and the connection', () => {
    const guarded: SecretsOperationDescriptor = { meta: secretsMeta, handlers: secretsCustodyHandlers(minimalHandlers()) };
    const unguarded: SecretsOperationDescriptor = { meta: secretsMeta, handlers: minimalHandlers() };

    expect(providerContextFor(guarded, contextInput([]))).toMatchObject(custodyMismatch);
    expect(providerContextFor(unguarded, contextInput([], { connection: null }))).toMatchObject(custodyMismatch);
    expect(connectionContext(err({ code: 'not_found', message: 'gone' }))).toMatchObject({ ok: false, error: { code: 'not_found' } });
  });
});

describe('descriptor custody at the type level', () => {
  it('refuses handlers written for the other custody and a descriptor without custody', () => {
    const connectionHandlers = minimalHandlers<ProviderCtx>();
    const secretsHandlers = minimalHandlers<SecretsProviderCtx>();
    // @ts-expect-error a secrets descriptor cannot carry handlers written for a connection context
    const crossedSecrets: SecretsOperationDescriptor = { meta: secretsMeta, handlers: connectionHandlers };
    // @ts-expect-error a connection descriptor cannot carry handlers written for the secrets context
    const crossedConnection: ConnectionOperationDescriptor = { meta: googleMeta, handlers: secretsHandlers };
    // @ts-expect-error every descriptor declares its custody
    const uncustodied: OperationDescriptor = { meta: baseMeta, handlers: connectionHandlers };

    expect([crossedSecrets, crossedConnection, uncustodied].map((descriptor) => descriptor.meta.custody)).toEqual(['secrets', 'google', undefined]);
  });
});

describe('secretsCustodyHandlers', () => {
  it('refuses a connection context in every handler and keeps absent handlers absent', async () => {
    seenContexts.length = 0;
    const guarded = secretsCustodyHandlers(recordingHandlers<SecretsProviderCtx>());
    const connectionCtx: OperationCtx = createProviderContext({ ...contextInput([]), connection });

    await expect(guarded.execute(connectionCtx, input, null)).resolves.toMatchObject(custodyMismatch);
    await expect(guarded.preview(connectionCtx, input)).resolves.toMatchObject(custodyMismatch);
    await expect(guarded.captureState?.(connectionCtx, input)).resolves.toMatchObject(custodyMismatch);
    await expect(guarded.previewResult?.(connectionCtx, {})).resolves.toMatchObject(custodyMismatch);
    await expect(guarded.autoAllowed?.(connectionCtx, input)).resolves.toMatchObject(custodyMismatch);
    expect(seenContexts).toEqual([]);
    expect(guarded.resourceSelector(input)).toEqual([]);
    expect(Object.keys(secretsCustodyHandlers(minimalHandlers())).sort()).toEqual(['execute', 'preview', 'resourceSelector']);
  });
});

describe('custody checks', () => {
  const connectionId = '00000000-0000-4000-8000-000000000001';

  it.each([
    [connectionId, 'google', true],
    [connectionId, 'secrets', false],
    [null, 'google', false],
    [null, 'secrets', true],
  ] as const)('a credential with connection %s matches custody %s: %s', (credentialConnectionId, custody, expected) => {
    expect(custodyMatches({ connectionId: credentialConnectionId }, { meta: { ...baseMeta, custody } })).toBe(expected);
  });

  it('skips the connection lookup for secrets custody and checks status and scopes otherwise', async () => {
    const lookups: string[] = [];
    const deps = (found: GoogleConnectionPlaintext | null) => ({
      connections: {
        findById: (id: string) => {
          lookups.push(id);
          return Promise.resolve(found);
        },
      },
      scopeCoverage: {},
    });
    const google = { meta: googleMeta };

    await expect(custodyConnection(deps(connection), connectionId, { meta: secretsMeta })).resolves.toEqual(ok(null));
    expect(lookups).toEqual([]);
    await expect(custodyConnection(deps(connection), connectionId, google)).resolves.toEqual(ok(connection));
    await expect(custodyConnection(deps(null), null, google)).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
    await expect(custodyConnection(deps({ ...connection, status: 'needs_reconnect' }), connectionId, google)).resolves.toMatchObject({
      ok: false,
      error: { code: 'reauth_required' },
    });
    await expect(custodyConnection(deps({ ...connection, grantedScopes: [] }), connectionId, google)).resolves.toMatchObject({
      ok: false,
      error: { code: 'scope_missing' },
    });
    expect(lookups).toEqual([connectionId, connectionId, connectionId]);
  });
});

describe('auditedEgress', () => {
  const secretId = '00000000-0000-4000-8000-0000000000e1';
  const prepared: PreparedRequest = {
    configVersion: 2,
    method: 'GET',
    scheme: 'https',
    host: 'api.example.com',
    port: 443,
    path: '/v1/items',
    query: [],
    headers: [],
    body: null,
  };
  const secretUse = { id: secretId, version: 3, configVersion: 2, approvalPolicy: 'batch' as const };
  const request = { method: 'GET' as const, url: 'https://api.example.com/v1/items', headers: { authorization: '[ztab-secret:apis/example]' } };
  const egressConnection = { address: '192.0.43.10', port: 443, tls: 'TLSv1.3', durationMs: 12 };
  const refused = (code: 'egress_refused' | 'provider_error', reason: string, withConnection: boolean): EgressCall => ({
    outcome: err({ code, message: 'refused', details: { reason, requestSent: false } }),
    record: { secretId, secret: secretUse, request, response: null, egress: withConnection ? egressConnection : null, requestSent: false },
  });
  const outcomes: readonly (readonly [string, EgressCall])[] = [
    [
      'success',
      {
        outcome: ok({
          secret: secretUse,
          request,
          response: { status: 200, headers: { 'content-type': 'application/json' }, body: { encoding: 'json', value: { items: [] } }, bodyOmitted: null, scrubbed: 1 },
          egress: egressConnection,
        }),
        record: {
          secretId,
          secret: secretUse,
          request,
          response: { status: 200, headers: { 'content-type': 'application/json' }, body: { encoding: 'json', value: { items: [] } }, bodyOmitted: null, scrubbed: 1 },
          egress: egressConnection,
          requestSent: true,
        },
      },
    ],
    ['blocked_address', refused('egress_refused', 'blocked_address', false)],
    ['dns_failed', refused('provider_error', 'dns_failed', false)],
    ['tls_failed', refused('provider_error', 'tls_failed', true)],
  ];

  const recording = (events: AuditAppendInput[]) => ({
    auditEvents: {
      append: (event: AuditAppendInput) => {
        events.push(event);
        return Promise.resolve(event);
      },
    },
    clock: { nowIso: () => '2026-09-22T08:00:00.000Z' },
    credentialId: null,
    ids: { nextId: () => '00000000-0000-4000-8000-0000000000e2' },
  });

  it.each(outcomes)('appends exactly one http.call for a %s send and passes the call through unchanged', async (_name, call) => {
    const events: AuditAppendInput[] = [];
    const sends: string[] = [];
    const egress = auditedEgress(
      {
        send: (_prepared, target) => {
          sends.push(target.secretId);
          return Promise.resolve(call);
        },
      },
      { ...recording(events), operationRecordId, callKind: 'execute', executionMode: 'approval' },
    );

    await expect(egress.send(prepared, { secretId })).resolves.toBe(call);
    expect(sends).toEqual([secretId]);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      action: 'http.call',
      actor: { kind: 'system' },
      callKind: 'execute',
      subject: { secretId, operationRecordId },
      payload: {
        secretId,
        secretVersion: 3,
        configVersion: 2,
        approvalPolicy: 'batch',
        executionMode: 'approval',
        request,
        requestSent: call.record.requestSent,
        egress: call.record.egress,
      },
    });
    expect(events[0]?.payload).toMatchObject(call.outcome.ok ? { response: { status: 200, scrubbed: 1 } } : { response: null, error: { code: call.outcome.error.code, details: call.outcome.error.details } });
    expect(Object.keys(z.object({}).loose().parse(events[0]?.payload)).includes('error')).toBe(!call.outcome.ok);
  });

  it('records a probe outside an operation record with the secret id as the only subject', async () => {
    const events: AuditAppendInput[] = [];
    const egress = auditedEgress(
      { send: () => Promise.resolve(refused('provider_error', 'dns_failed', false)) },
      { ...recording(events), operationRecordId: null, callKind: 'probe', executionMode: null },
    );

    await egress.send(prepared, { secretId });

    expect(events.map((event) => [event.callKind, event.subject])).toEqual([['probe', { secretId }]]);
  });

  it('records an error without serialisable details by its code only', async () => {
    const events: AuditAppendInput[] = [];
    const egress = auditedEgress(
      {
        send: () =>
          Promise.resolve({
            outcome: err({ code: 'internal', message: 'unreadable' }),
            record: { secretId, secret: null, request: null, response: null, egress: null, requestSent: false },
          }),
      },
      { ...recording(events), operationRecordId: null, callKind: 'execute', executionMode: null },
    );

    await egress.send(prepared, { secretId });

    expect(events[0]?.payload).toEqual({
      secretId,
      secretVersion: null,
      configVersion: null,
      approvalPolicy: null,
      executionMode: null,
      request: null,
      response: null,
      egress: null,
      requestSent: false,
      error: { code: 'internal' },
    });
  });

  it('marks the secret used after a send that went out or was rejected, never after a refusal before send', async () => {
    const used: unknown[] = [];
    const marked = (send: EgressPort['send']) =>
      usageMarkedEgress(
        { send },
        {
          markUsed: (input) => {
            used.push(input);
            return Promise.resolve();
          },
        },
        { nowIso: () => '2026-09-22T08:05:00.000Z' },
      );

    await marked(() => Promise.resolve(refused('egress_refused', 'blocked_address', false))).send(prepared, { secretId });
    expect(used).toEqual([]);
    const timedOut = refused('provider_error', 'timeout', true);
    await marked(() => Promise.resolve({ ...timedOut, record: { ...timedOut.record, requestSent: true } })).send(prepared, { secretId });
    await expect(marked(() => Promise.reject(new Error('socket exploded'))).send(prepared, { secretId })).rejects.toThrow('socket exploded');
    expect(used).toEqual([
      { secretId, usedAt: '2026-09-22T08:05:00.000Z' },
      { secretId, usedAt: '2026-09-22T08:05:00.000Z' },
    ]);
  });

  const failingUse = { markUsed: () => Promise.reject(new Error('lock timeout on secrets')) };
  const usageClock = { nowIso: () => '2026-09-22T08:05:00.000Z' };

  it('returns the sent call and audits its real request and response when marking the secret used fails', async () => {
    const events: AuditAppendInput[] = [];
    const [, sent] = outcomes[0] ?? [];
    if (sent === undefined) throw new Error('missing success outcome');
    const marked = usageMarkedEgress({ send: () => Promise.resolve(sent) }, failingUse, usageClock);
    const egress = auditedEgress(marked, { ...recording(events), operationRecordId, callKind: 'execute', executionMode: 'approval' });

    await expect(marked.send(prepared, { secretId })).resolves.toBe(sent);
    await expect(egress.send(prepared, { secretId })).resolves.toBe(sent);
    expect(events).toHaveLength(1);
    expect(events[0]?.payload).toMatchObject({ request, response: { status: 200, scrubbed: 1 }, requestSent: true, secretVersion: 3 });
    expect(Object.keys(z.object({}).loose().parse(events[0]?.payload))).not.toContain('error');
  });

  it('rethrows the original cause of a rejected send when marking the secret used fails too', async () => {
    const marked = usageMarkedEgress({ send: () => Promise.reject(new Error('socket exploded')) }, failingUse, usageClock);

    await expect(marked.send(prepared, { secretId })).rejects.toThrow('socket exploded');
  });

  it('still appends one http.call, counted as sent, when the adapter rejects', async () => {
    const events: AuditAppendInput[] = [];
    const egress = auditedEgress(
      { send: () => Promise.reject(new Error('socket exploded')) },
      { ...recording(events), operationRecordId, callKind: 'execute', executionMode: 'auto' },
    );

    await expect(egress.send(prepared, { secretId })).rejects.toThrow('socket exploded');
    expect(events).toHaveLength(1);
    expect(events[0]?.payload).toMatchObject({ secretId, requestSent: true, executionMode: 'auto', error: { code: 'internal' } });
    expect(JSON.stringify(events[0]?.payload)).not.toContain('socket exploded');
  });

  it('wraps the egress handed to providerContextFor and refuses every call when none is wired', async () => {
    const events: AuditAppendInput[] = [];
    const calls: string[] = [];
    const run = async (egress: EgressPort | null): Promise<EgressCall> => {
      const observed: EgressCall[] = [];
      const binding = providerContextFor(
        {
          meta: secretsMeta,
          handlers: secretsCustodyHandlers({
            ...minimalHandlers<SecretsProviderCtx>(),
            execute: async (ctx) => {
              observed.push(await ctx.egress.send(prepared, { secretId }));
              return ok({});
            },
          }),
        },
        { ...contextInput(events, { connection: null, egress }), executionMode: 'approval' },
      );
      if (!binding.ok) throw new Error('binding refused');
      await binding.value.handlers.execute(input, null);
      const [call] = observed;
      if (call === undefined) throw new Error('no call observed');
      return call;
    };

    const wired = await run({
      send: (_prepared, target) => {
        calls.push(target.secretId);
        return Promise.resolve(refused('egress_refused', 'blocked_address', false));
      },
    });
    const unwired = await run(null);

    expect(calls).toEqual([secretId]);
    expect(wired.outcome).toMatchObject({ ok: false, error: { code: 'egress_refused' } });
    expect(unwired).toEqual({
      outcome: { ok: false, error: { code: 'internal', message: 'Outbound calls are not available in this context' } },
      record: { secretId, secret: null, request: null, response: null, egress: null, requestSent: false },
    });
    expect(events.map((event) => [event.action, event.callKind, event.subject, z.object({ executionMode: z.string() }).parse(event.payload).executionMode])).toEqual([
      ['http.call', 'execute', { secretId, operationRecordId }, 'approval'],
      ['http.call', 'execute', { secretId, operationRecordId }, 'approval'],
    ]);
  });

  it('pins the egress target to the approval time, consumes the secret buckets and refuses them where none are wired', async () => {
    const targets: unknown[] = [];
    const consumed: unknown[] = [];
    const quotas: unknown[] = [];
    const egress: EgressPort = {
      send: (_prepared, target) => {
        targets.push(target);
        return Promise.resolve(refused('egress_refused', 'blocked_address', false));
      },
    };
    const bucket = { id: secretId, rateLimit: { callsPerMinute: 1, callsPerDay: 2 } };
    const bind = (extra: Record<string, unknown>) => {
      const binding = providerContextFor(
        {
          meta: secretsMeta,
          handlers: secretsCustodyHandlers({
            ...minimalHandlers<SecretsProviderCtx>(),
            execute: async (ctx) => {
              quotas.push(await ctx.quota.consumeSecretCall(bucket));
              await ctx.egress.send(prepared, { secretId });
              return ok({});
            },
          }),
        },
        { ...contextInput([], { connection: null, egress }), executionMode: 'approval', ...extra },
      );
      if (!binding.ok) throw new Error('binding refused');
      return binding.value.handlers.execute(input, null);
    };
    const credentialLimit = { requestsPerMinute: 60, googleCallsPerMinute: 30, googleCallsPerDay: 300 };
    const metered = secretCallQuota({
      clock: { nowIso: () => '2026-09-22T08:00:30.000Z' },
      credential: { id: 'credential-1', rateLimit: credentialLimit },
      rateLimits: {
        consumeSecretCall: (charge) => {
          consumed.push(charge);
          return Promise.resolve(err(rateLimited('Rate limit exceeded', { bucket: 'secret_calls_per_minute' })));
        },
      },
    });

    await bind({ versionAsOf: '2026-09-22T07:00:00.000Z', secretQuota: metered });
    await bind({ versionAsOf: null });

    expect(targets).toEqual([{ secretId, versionAsOf: { approvedAt: '2026-09-22T07:00:00.000Z', nowIso: '2026-09-22T08:00:00.000Z' } }, { secretId }]);
    expect(consumed).toEqual([
      { credentialId: 'credential-1', credentialLimit, secretId, secretLimit: bucket.rateLimit, nowIso: '2026-09-22T08:00:30.000Z' },
    ]);
    expect(quotas).toMatchObject([
      { ok: false, error: { code: 'rate_limited' } },
      { ok: false, error: { code: 'internal', message: 'Secret rate limits are not available in this context' } },
    ]);
    await expect(
      secretCallQuota({ clock: { nowIso: () => '2026-09-22T08:00:00.000Z' }, credential: { id: 'credential-1', rateLimit: credentialLimit }, rateLimits: {} })(bucket),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'internal', message: 'Secret rate limits are not available' },
    });
  });
});
