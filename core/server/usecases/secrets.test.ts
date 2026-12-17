import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import {
  conflict,
  err,
  notFound,
  ok,
  type AppError,
  type ConstraintPatternEngine,
  type Credential,
  type Grant,
  type Secret,
  type SecretsOperationMeta,
} from '#core/domain/index.js';

import type {
  AuditAppendInput,
  AuditEventPlaintext,
  LedgerRepositories,
  OperationRecordPlaintext,
  SecretProbePort,
  SecretsOperationDescriptor,
  SecretState,
} from '../ports.js';
import {
  availableSecrets,
  createSecret,
  createSecretPool,
  deleteSecretPool,
  destroyExpiredSecretVersions,
  getSecret,
  listSecretPools,
  listSecrets,
  probeSecret,
  revokeSecret,
  rollbackSecret,
  rotateSecret,
  secretHealthFacts,
  secretUsage,
  updateSecret,
} from './secrets.js';

const now = '2026-11-13T08:00:00.000Z';
const poolId = '00000000-0000-4000-8000-000000000031';
const otherPoolId = '00000000-0000-4000-8000-000000000032';
const secretId = '00000000-0000-4000-8000-000000000041';
const owner = { actor: { kind: 'owner', authId: null } } as const;
const pool = { id: poolId, name: 'personal-apis', description: '', createdAt: now, updatedAt: now };
const otherPool = { ...pool, id: otherPoolId, name: 'dev' };

const secret: Secret = {
  id: secretId,
  poolId,
  name: 'todoist',
  description: '',
  placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
  hosts: [{ host: 'api.todoist.com', scheme: 'https' }],
  extraRequestHeaders: [],
  approvalPolicy: 'batch',
  rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
  graceSeconds: 0,
  configVersion: 1,
  currentVersion: 1,
  createdAt: now,
  updatedAt: now,
  lastUsedAt: null,
  revokedAt: null,
};

const state: SecretState = {
  secret,
  versions: [{ secretId, version: 1, valueLength: 32, createdAt: now, supersededAt: null, usableUntil: null, destroyedAt: null }],
};

const regexEngine: ConstraintPatternEngine = {
  compile: ({ regex }) => {
    try {
      const compiled = new RegExp(regex, 'u');
      return ok({ test: (input: string) => compiled.test(input) });
    } catch {
      return err(notFound('bad pattern'));
    }
  },
};

const callMeta = {
  id: 'outbound.call',
  provider: 'outbound',
  version: '1',
  title: 'Outbound call',
  scopes: [],
  input: z.strictObject({ pool: z.string(), secret: z.string(), host: z.string(), port: z.number().optional(), path: z.string() }),
  constrainable: [
    { path: 'pool', mustConstrain: true },
    { path: 'secret', mustConstrain: true },
    { path: 'host' },
    { path: 'port' },
    { path: 'path' },
  ],
  idempotent: false,
  readOnly: false,
  reversible: false,
  riskClass: 'irreversible',
  custody: 'secrets',
} satisfies SecretsOperationMeta;

const descriptor: SecretsOperationDescriptor = {
  meta: callMeta,
  handlers: {
    resourceSelector: () => [],
    execute: () => Promise.resolve(ok({})),
    preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
  },
};

const credential = (id: string, grants: Grant[], overrides: Partial<Credential> = {}): Credential => ({
  id,
  name: `agent-${id.slice(-2)}`,
  connectionId: null,
  secretHash: 'hash',
  executionMode: 'approval',
  grants,
  expiresAt: null,
  rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1200, googleCallsPerDay: 20000 },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: now,
  lastUsedAt: now,
  ...overrides,
});

const scopedGrant = (pools: string, extra: Grant['constraints'] = {}): Grant => ({
  operationId: 'outbound.call',
  constraints: {
    pool: { kind: 'pattern', regex: pools, required: true },
    secret: { kind: 'pattern', regex: '.+', required: true },
    host: { kind: 'pattern', regex: '.+' },
    path: { kind: 'pattern', regex: '.+' },
    ...extra,
  },
});

const credentials: Credential[] = [
  credential('00000000-0000-4000-8000-000000000050', [
    { operationId: 'outbound.call', constraints: { pool: { kind: 'exact', value: 'personal-apis', required: true }, secret: { kind: 'exact', value: 'todoist', required: true } } },
  ]),
  credential('00000000-0000-4000-8000-000000000051', [scopedGrant('personal-apis')]),
  credential('00000000-0000-4000-8000-000000000052', [scopedGrant('dev')]),
  credential('00000000-0000-4000-8000-000000000053', [scopedGrant('personal-apis', { host: { kind: 'exact', value: 'other.example.com' } })]),
  credential('00000000-0000-4000-8000-000000000054', [scopedGrant('personal-apis')], { revokedAt: now }),
  credential('00000000-0000-4000-8000-000000000055', [scopedGrant('personal-apis')], { expiresAt: '2026-11-13T07:00:00.000Z' }),
  credential('00000000-0000-4000-8000-000000000056', [scopedGrant('personal-apis')], { expiresAt: '2026-11-14T07:00:00.000Z' }),
  credential('00000000-0000-4000-8000-000000000057', [{ operationId: 'mail.list', constraints: {} }]),
  credential('00000000-0000-4000-8000-000000000058', [scopedGrant('(')]),
  credential('00000000-0000-4000-8000-000000000059', [scopedGrant('.+', { port: { kind: 'range', min: 8443, max: 8443 } })]),
];

const unexpected = (): never => {
  throw new Error('not expected in this test');
};

const repository = (overrides: Partial<LedgerRepositories['secrets']> = {}): LedgerRepositories['secrets'] => ({
  createPool: ({ pool: created }) => Promise.resolve(ok(created)),
  deletePool: () => Promise.resolve(ok(pool)),
  listPools: () => Promise.resolve([pool, otherPool]),
  findPoolById: (id) => Promise.resolve(id === poolId ? pool : id === otherPoolId ? otherPool : null),
  findPoolByName: () => Promise.resolve(null),
  list: () =>
    Promise.resolve([
      state,
      { ...state, secret: { ...secret, id: '00000000-0000-4000-8000-000000000042', poolId: '00000000-0000-4000-8000-0000000000ff' } },
    ]),
  findById: (id) => Promise.resolve(id === secretId ? state : null),
  findByName: () => Promise.resolve(null),
  create: unexpected,
  updateConfig: unexpected,
  rotate: unexpected,
  rollback: unexpected,
  revoke: unexpected,
  destroyExpiredVersions: () => Promise.resolve([]),
  markUsed: unexpected,
  ...overrides,
});

const pendingRecord = (id: string, input: OperationRecordPlaintext['input']): OperationRecordPlaintext => ({
  id,
  projectId: '00000000-0000-4000-8000-000000000400',
  sequence: 1,
  operationId: 'http.request',
  kind: 'write',
  clientRef: null,
  input,
  inputHash: 'a'.repeat(64),
  status: 'approved',
  preState: null,
  preStateHash: null,
  preStatePurgedAt: null,
  preview: null,
  previewedAt: null,
  resultPreview: null,
  result: null,
  error: null,
  attempts: 0,
  undoesOperationId: null,
  undoneByOperationId: null,
  boundRegistryVersion: null,
  proposedAt: now,
  decidedAt: now,
  startedAt: null,
  finishedAt: null,
});

const deps = (
  secrets: LedgerRepositories['secrets'] = repository(),
  events: readonly AuditEventPlaintext[] = [],
  pending: readonly OperationRecordPlaintext[] = [],
) => {
  let counter = 0;
  return {
    secrets,
    operationRecords: {
      listPending: () => Promise.resolve(pending),
      findById: (id: string) =>
        Promise.resolve(
          id === '00000000-0000-4000-8000-000000000300'
            ? { ...pendingRecord(id, { pool: 'personal-apis', secret: 'todoist', method: 'GET', host: 'api.todoist.com', path: '/x' }), status: 'executed' as const, result: { response: { status: 401 } } }
            : null,
        ),
    },
    credentials: { list: () => Promise.resolve(credentials) },
    auditEvents: { list: () => Promise.resolve(events) },
    registry: { list: () => [descriptor] },
    patternEngine: regexEngine,
    rateLimits: {},
    ids: { nextId: () => `00000000-0000-4000-8000-0000000001${String(++counter).padStart(2, '0')}` },
    clock: { nowIso: () => now },
    secretMaxGraceSeconds: 3600,
    secretDefaultRateLimit: { callsPerMinute: 7, callsPerDay: 70 },
  };
};

const agent = { actor: { kind: 'agent', credential: credential('00000000-0000-4000-8000-000000000060', []) } } as const;

const outcome = (result: { ok: true } | { ok: false; error: AppError }): string =>
  result.ok ? 'ok' : `${result.error.code}:${z.looseObject({ reason: z.string() }).safeParse(result.error.details).data?.reason ?? ''}`;

const callEvent = (seq: number, subjectSecretId: string, callKind: AuditEventPlaintext['callKind']): AuditEventPlaintext => ({
  id: `00000000-0000-4000-8000-0000000002${String(seq).padStart(2, '0')}`,
  seq,
  at: now,
  actor: { kind: 'system' },
  action: callKind === null ? 'secret.rotated' : 'http.call',
  subject: { secretId: subjectSecretId, operationRecordId: '00000000-0000-4000-8000-000000000300' },
  callKind,
  payload: null,
  payloadHash: 'p',
  prevHash: 'q',
  hash: 'h',
});

describe('owner secret use cases', () => {
  it('refuses every owner secret use case to an agent', async () => {
    const results = [
      await listSecretPools(deps(), agent),
      await createSecretPool(deps(), agent, { name: 'x' }),
      await deleteSecretPool(deps(), agent, poolId),
      await listSecrets(deps(), agent),
      await getSecret(deps(), agent, secretId),
      await createSecret(deps(), agent, { poolId, name: 'x', value: 'v', placement: secret.placement, hosts: secret.hosts }),
      await updateSecret(deps(), agent, secretId, { description: 'x' }),
      await rotateSecret(deps(), agent, secretId, { value: 'v' }),
      await rollbackSecret(deps(), agent, secretId),
      await revokeSecret(deps(), agent, secretId),
      await secretUsage(deps(), agent, secretId, { limit: 10 }),
    ];
    expect(results.map(outcome)).toEqual(Array.from({ length: 11 }, () => 'forbidden:'));
  });

  it('counts secrets per pool and falls back to the pool id when a pool row is missing', async () => {
    await expect(listSecretPools(deps(), owner)).resolves.toMatchObject({
      ok: true,
      value: [
        { name: 'personal-apis', secretCount: 1 },
        { name: 'dev', secretCount: 0 },
      ],
    });
    const listed = await listSecrets(deps(), owner);
    expect(listed.ok && listed.value.map((entry) => entry.pool)).toEqual(['personal-apis', '00000000-0000-4000-8000-0000000000ff']);
    await expect(getSecret(deps(), owner, '00000000-0000-4000-8000-0000000000aa')).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(getSecret(deps(repository({ findPoolById: () => Promise.resolve(null) })), owner, secretId)).resolves.toMatchObject({
      ok: true,
      value: { pool: poolId },
    });
  });

  it('audits pool creation and deletion and refuses a missing pool', async () => {
    const events: AuditAppendInput[] = [];
    const recorded = deps(
      repository({
        createPool: (input) => {
          events.push(input.auditEvent);
          return Promise.resolve(ok(input.pool));
        },
        deletePool: (input) => {
          events.push(input.auditEvent);
          return Promise.resolve(err(notFound('gone')));
        },
      }),
    );
    await expect(createSecretPool(recorded, owner, { name: 'dev', description: 'Developer APIs' })).resolves.toMatchObject({
      ok: true,
      value: { name: 'dev', description: 'Developer APIs' },
    });
    await expect(deleteSecretPool(recorded, owner, poolId)).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
    await expect(deleteSecretPool(recorded, owner, '00000000-0000-4000-8000-0000000000aa')).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(deleteSecretPool(deps(), owner, poolId)).resolves.toMatchObject({ ok: true, value: { pool: { name: 'personal-apis' } } });
    expect(events.map((event) => [event.action, event.subject, event.payload])).toEqual([
      ['secret.pool_created', {}, { poolId: '00000000-0000-4000-8000-000000000101', name: 'dev' }],
      ['secret.pool_deleted', {}, { poolId, name: 'personal-apis' }],
    ]);
  });

  it('creates a secret with defaults, records the credentials that can use it and never audits the value', async () => {
    const events: AuditAppendInput[] = [];
    const created = await createSecret(
      deps(
        repository({
          create: (input) => {
            events.push(input.auditEvent);
            return Promise.resolve(
              ok({
                secret: { ...input.secret, configVersion: 1, currentVersion: 1, updatedAt: now, lastUsedAt: null, revokedAt: null },
                versions: [],
              }),
            );
          },
        }),
      ),
      owner,
      {
        poolId,
        name: 'todoist',
        value: { username: 'me', password: 'planted-password-0123456789' },
        placement: { kind: 'basic' },
        hosts: secret.hosts,
      },
    );

    expect(created).toMatchObject({
      ok: true,
      value: {
        secret: { approvalPolicy: 'batch', rateLimit: { callsPerMinute: 7, callsPerDay: 70 }, graceSeconds: 0 },
        warnings: [
          {
            reason: 'credential_gains_secret',
            message:
              'credential_gains_secret: these credentials can use personal-apis/todoist now: agent-51 (00000000-0000-4000-8000-000000000051), agent-56 (00000000-0000-4000-8000-000000000056), agent-59 (00000000-0000-4000-8000-000000000059)',
          },
        ],
      },
    });
    expect(events[0]?.payload).toMatchObject({
      valueLength: 27,
      credentials: ['00000000-0000-4000-8000-000000000051', '00000000-0000-4000-8000-000000000056', '00000000-0000-4000-8000-000000000059'],
    });
    expect(JSON.stringify(events)).not.toContain('planted-password');

    const refused = await createSecret(deps(repository({ create: () => Promise.resolve(err(notFound('x'))) })), owner, {
      poolId,
      name: 'todoist',
      value: 'abcdefghijklmnopqrstuvwxyz',
      placement: secret.placement,
      hosts: secret.hosts,
      approvalPolicy: 'auto',
      rateLimit: { callsPerMinute: 1, callsPerDay: 2 },
      graceSeconds: 60,
      extraRequestHeaders: ['X-Api-Version'],
      description: 'Todoist',
    });
    expect(outcome(refused)).toBe('not_found:');
  });

  it('refuses invalid creates before touching the repository', async () => {
    const base = { poolId, name: 'todoist', value: 'abcdefghijklmnopqrstuvwxyz', placement: secret.placement, hosts: secret.hosts };
    const outcomes = [
      await createSecret(deps(), owner, { ...base, poolId: '00000000-0000-4000-8000-0000000000aa' }),
      await createSecret(deps(), owner, { ...base, graceSeconds: 3601 }),
      await createSecret(deps(), owner, { ...base, extraRequestHeaders: ['Authorization'] }),
      await createSecret(deps(), owner, { ...base, value: 'short' }),
    ];
    expect(outcomes.map(outcome)).toEqual(['not_found:', 'validation:grace_too_long', 'validation:forbidden_header', 'validation:secret_too_short']);
  });

  it('reports the credentials gained and lost by a pool move and passes repository errors through', async () => {
    const events: AuditAppendInput[] = [];
    const moved = await updateSecret(
      deps(
        repository({
          updateConfig: (input) => {
            events.push(input.auditEvent({ secretId, configVersion: 2, changes: { poolId: { before: poolId, after: otherPoolId } } }));
            return Promise.resolve(ok({ ...state, secret: { ...secret, poolId: otherPoolId, configVersion: 2 } }));
          },
        }),
      ),
      owner,
      secretId,
      {
        poolId: otherPoolId,
        description: 'moved',
        placement: secret.placement,
        hosts: secret.hosts,
        extraRequestHeaders: [],
        approvalPolicy: 'batch',
        rateLimit: secret.rateLimit,
        graceSeconds: 0,
      },
    );
    expect(moved).toMatchObject({
      ok: true,
      value: {
        secret: { pool: 'dev', configVersion: 2 },
        warnings: [
          { reason: 'credential_gains_secret', message: 'credential_gains_secret: these credentials can use dev/todoist now: agent-52 (00000000-0000-4000-8000-000000000052)' },
          {
            reason: 'credential_loses_secret',
            message:
              'credential_loses_secret: these credentials can no longer use dev/todoist: agent-51 (00000000-0000-4000-8000-000000000051), agent-56 (00000000-0000-4000-8000-000000000056)',
          },
        ],
      },
    });
    expect(events[0]?.payload).toEqual({
      secretId,
      configVersion: 2,
      changes: { poolId: { before: poolId, after: otherPoolId } },
      credentialsGained: ['00000000-0000-4000-8000-000000000052'],
      credentialsLost: ['00000000-0000-4000-8000-000000000051', '00000000-0000-4000-8000-000000000056'],
    });

    const refused = await updateSecret(
      deps(repository({ updateConfig: () => Promise.resolve(err(notFound('Secret pool not found'))) })),
      owner,
      secretId,
      { approvalPolicy: 'auto' },
    );
    expect(outcome(refused)).toBe('not_found:');
  });

  it('answers a dry run with the warnings the change would raise, without writing or auditing it', async () => {
    const asked: unknown[] = [];
    const checking = repository({
      updateConfig: (input) => {
        asked.push(input.dryRun);
        return Promise.resolve(input.patch.poolId === otherPoolId ? err(conflict('taken')) : ok(state));
      },
    });
    const result = await updateSecret(deps(checking), owner, secretId, {
      hosts: [...secret.hosts, { host: 'other.example.com', scheme: 'http' }],
      approvalPolicy: 'auto',
      dryRun: true,
    });
    expect(outcome(await updateSecret(deps(checking), owner, secretId, { poolId: otherPoolId, dryRun: true }))).toBe('conflict:');
    expect(asked).toEqual([true, true]);

    expect(result).toMatchObject({ ok: true, value: { secret: { id: secretId, configVersion: secret.configVersion, hosts: secret.hosts, approvalPolicy: 'batch' } } });
    expect(result.ok ? result.value.warnings.map((warning) => warning.reason) : []).toEqual([
      'insecure_transport',
      'auto_policy',
      'credential_gains_secret',
      'credential_gains_host',
    ]);
    expect(outcome(await updateSecret(deps(repository()), owner, secretId, { extraRequestHeaders: ['authorization'], dryRun: true }))).toBe(
      'validation:forbidden_header',
    );
  });

  it('lists the credentials that gain an added host, and nothing for a change that widens no grant', async () => {
    const events: AuditAppendInput[] = [];
    const repo = repository({
      updateConfig: (input) => {
        events.push(input.auditEvent({ secretId, configVersion: 2, changes: {} }));
        return Promise.resolve(ok({ ...state, secret: { ...secret, ...input.patch, configVersion: 2 } }));
      },
    });
    const added = await updateSecret(deps(repo), owner, secretId, {
      hosts: [...secret.hosts, { host: 'other.example.com', scheme: 'https' }, { host: 'api.todoist.com', port: 8443, scheme: 'https' }],
    });
    const described = await updateSecret(deps(repo), owner, secretId, { description: 'unchanged access' });

    expect(added).toMatchObject({
      ok: true,
      value: {
        warnings: [
          {
            reason: 'credential_gains_secret',
            message: 'credential_gains_secret: these credentials can use personal-apis/todoist now: agent-53 (00000000-0000-4000-8000-000000000053)',
          },
          {
            reason: 'credential_gains_host',
            message:
              'credential_gains_host: these credentials can call https://other.example.com:443, https://api.todoist.com:8443 with personal-apis/todoist now: agent-51 (00000000-0000-4000-8000-000000000051), agent-53 (00000000-0000-4000-8000-000000000053), agent-56 (00000000-0000-4000-8000-000000000056), agent-59 (00000000-0000-4000-8000-000000000059)',
          },
        ],
      },
    });
    expect(events[0]?.payload).toMatchObject({
      credentialsGained: ['00000000-0000-4000-8000-000000000053'],
      credentialsLost: [],
      credentialsGainingHost: [
        '00000000-0000-4000-8000-000000000051',
        '00000000-0000-4000-8000-000000000053',
        '00000000-0000-4000-8000-000000000056',
        '00000000-0000-4000-8000-000000000059',
      ],
    });
    expect(described).toMatchObject({ ok: true, value: { warnings: [] } });
    expect(events[1]?.payload).not.toHaveProperty('credentialsGainingHost');
  });

  it('refuses updates of missing or revoked secrets, oversized grace and forbidden bindings', async () => {
    const revoked = repository({ findById: () => Promise.resolve({ ...state, secret: { ...secret, revokedAt: now } }) });
    const outcomes = [
      await updateSecret(deps(), owner, '00000000-0000-4000-8000-0000000000aa', { description: 'x' }),
      await updateSecret(deps(revoked), owner, secretId, { description: 'x' }),
      await updateSecret(deps(), owner, secretId, { graceSeconds: 3601 }),
      await updateSecret(deps(), owner, secretId, { extraRequestHeaders: ['x-forwarded-for'] }),
      await updateSecret(deps(), owner, secretId, { poolId: '00000000-0000-4000-8000-0000000000aa' }),
    ];
    expect(outcomes.map(outcome)).toEqual([
      'not_found:',
      'conflict:secret_revoked',
      'validation:grace_too_long',
      'validation:forbidden_header',
      'not_found:',
    ]);
  });

  it('names in secret.revoked the pending secrets-custody items addressed to this pool and secret only', async () => {
    const events: AuditAppendInput[] = [];
    const lookups: (readonly string[])[] = [];
    const revoking = repository({
      revoke: (input) => {
        events.push(input.auditEvent({ secretId, destroyedVersions: [1] }));
        return Promise.resolve(ok(state));
      },
    });
    const pending = [
      pendingRecord('00000000-0000-4000-8000-000000000403', { pool: 'personal-apis', secret: secret.name, method: 'GET' }),
      pendingRecord('00000000-0000-4000-8000-000000000401', { pool: 'personal-apis', secret: secret.name, method: 'POST' }),
      pendingRecord('00000000-0000-4000-8000-000000000402', { pool: 'personal-apis', secret: 'other' }),
      pendingRecord('00000000-0000-4000-8000-000000000404', { pool: 'other-pool', secret: secret.name }),
      pendingRecord('00000000-0000-4000-8000-000000000405', ['not', 'an', 'object']),
    ];
    const recorded = {
      ...deps(revoking, [], pending),
      operationRecords: {
        listPending: (operationIds: readonly string[]) => {
          lookups.push(operationIds);
          return Promise.resolve(pending);
        },
      },
    };

    await expect(revokeSecret(recorded, owner, secretId)).resolves.toMatchObject({ ok: true });
    await expect(revokeSecret({ ...recorded, registry: { list: () => [] } }, owner, secretId)).resolves.toMatchObject({ ok: true });
    await expect(revokeSecret(deps(repository({ findById: () => Promise.resolve(null), revoke: unexpected })), owner, secretId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    expect(lookups).toEqual([['outbound.call']]);
    expect(events.map((event) => event.payload)).toEqual([
      { secretId, destroyedVersions: [1], itemsThatWillFail: ['00000000-0000-4000-8000-000000000401', '00000000-0000-4000-8000-000000000403'] },
      { secretId, destroyedVersions: [1], itemsThatWillFail: [] },
    ]);
  });

  it('audits rotation, rollback and revocation facts and passes their errors through', async () => {
    const events: AuditAppendInput[] = [];
    const facts = { secretId, version: 2, supersededVersion: 1, usableUntil: now, destroyedVersions: [1] };
    const recorded = deps(
      repository({
        rotate: (input) => {
          events.push(input.auditEvent(facts));
          return Promise.resolve(input.graceSeconds === 60 ? ok(state) : err(notFound('Secret not found')));
        },
        rollback: (input) => {
          events.push(input.auditEvent({ ...facts, restoredVersion: 1 }));
          return Promise.resolve(ok(state));
        },
        revoke: (input) => {
          events.push(input.auditEvent({ secretId, destroyedVersions: [1, 2] }));
          return Promise.resolve(ok(state));
        },
      }),
    );
    await expect(rotateSecret(recorded, owner, secretId, { value: 'planted-value-0123456789', graceSeconds: 60 })).resolves.toMatchObject({
      ok: true,
    });
    await expect(rotateSecret(recorded, owner, secretId, { value: 'planted-value-0123456789' })).resolves.toMatchObject({ ok: false });
    await expect(rotateSecret(recorded, owner, secretId, { value: 'planted-value-0123456789', graceSeconds: 3601 })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(rollbackSecret(recorded, owner, secretId)).resolves.toMatchObject({ ok: true, value: { secret: { pool: 'personal-apis' } } });
    await expect(revokeSecret(recorded, owner, secretId)).resolves.toMatchObject({ ok: true });
    await expect(rollbackSecret(deps(repository({ rollback: () => Promise.resolve(err(notFound('x'))) })), owner, secretId)).resolves.toMatchObject({
      ok: false,
    });
    await expect(revokeSecret(deps(repository({ revoke: () => Promise.resolve(err(notFound('x'))) })), owner, secretId)).resolves.toMatchObject({
      ok: false,
    });
    expect(events.map((event) => [event.action, event.subject])).toEqual([
      ['secret.rotated', { secretId }],
      ['secret.rotated', { secretId }],
      ['secret.rolled_back', { secretId }],
      ['secret.revoked', { secretId }],
    ]);
    expect(JSON.stringify(events)).not.toContain('planted-value');
  });

  it('pages outbound-call records, lists usable credentials and reads bucket usage', async () => {
    const events = [
      callEvent(1, secretId, 'probe'),
      callEvent(2, secretId, null),
      callEvent(3, secretId, 'execute'),
      callEvent(4, '00000000-0000-4000-8000-0000000000bb', 'execute'),
      callEvent(5, secretId, 'execute'),
    ];
    const withBuckets = {
      ...deps(repository(), events),
      rateLimits: { secretBucketUsage: () => Promise.resolve({ callsPerMinute: 3, callsPerDay: 9 }) },
    };

    await expect(secretUsage(withBuckets, owner, secretId, { limit: 2 })).resolves.toMatchObject({
      ok: true,
      value: {
        records: [
          { seq: 1, callKind: 'probe' },
          {
            seq: 3,
            callKind: 'execute',
            operationRecordId: '00000000-0000-4000-8000-000000000300',
            credentialId: null,
            projectId: '00000000-0000-4000-8000-000000000400',
            host: 'api.todoist.com',
            outcome: 'refused',
            upstreamStatus: 401,
          },
        ],
        nextCursor: 3,
        credentials: [
          { id: '00000000-0000-4000-8000-000000000051', name: 'agent-51', executionMode: 'approval' },
          { id: '00000000-0000-4000-8000-000000000056', name: 'agent-56', executionMode: 'approval' },
          { id: '00000000-0000-4000-8000-000000000059', name: 'agent-59', executionMode: 'approval' },
        ],
        buckets: { callsPerMinute: { limit: 60, used: 3 }, callsPerDay: { limit: 2000, used: 9 } },
      },
    });
    await expect(secretUsage(withBuckets, owner, secretId, { cursor: 3, limit: 2 })).resolves.toMatchObject({
      ok: true,
      value: { records: [{ seq: 5 }], nextCursor: null },
    });
    await expect(
      secretUsage(deps(repository({ findById: () => Promise.resolve({ ...state, secret: { ...secret, revokedAt: now } }) })), owner, secretId, {
        limit: 5,
      }),
    ).resolves.toMatchObject({ ok: true, value: { credentials: [], buckets: { callsPerMinute: { used: 0 }, callsPerDay: { used: 0 } } } });
    await expect(secretUsage(deps(), owner, '00000000-0000-4000-8000-0000000000aa', { limit: 5 })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('admits only grants whose host and port constraints admit an explicit host rule port', async () => {
    const withPort = repository({
      findById: () => Promise.resolve({ ...state, secret: { ...secret, hosts: [{ host: 'api.todoist.com', port: 8443, scheme: 'https' }] } }),
    });
    const usage = await secretUsage(deps(withPort), owner, secretId, { limit: 5 });
    expect(usage.ok && usage.value.credentials.map((entry) => entry.id)).toEqual(['00000000-0000-4000-8000-000000000059']);
  });

  it('destroys expired versions as the system actor with one event per version', async () => {
    const events: AuditAppendInput[] = [];
    const destroyed = await destroyExpiredSecretVersions(
      {
        ids: { nextId: () => '00000000-0000-4000-8000-000000000400' },
        secrets: {
          destroyExpiredVersions: (input) => {
            events.push(input.auditEvent({ secretId, version: 2 }));
            return Promise.resolve([{ secretId, version: 2 }]);
          },
        },
      },
      now,
    );
    expect(destroyed).toEqual([{ secretId, version: 2 }]);
    expect(events).toEqual([
      {
        id: '00000000-0000-4000-8000-000000000400',
        at: now,
        actor: { kind: 'system' },
        action: 'secret.version_destroyed',
        subject: { secretId },
        callKind: null,
        payload: { secretId, version: 2 },
      },
    ]);
  });
});

describe('agent secret discovery', () => {
  const stateOf = (overrides: Partial<Secret>): SecretState => ({ ...state, secret: { ...secret, ...overrides } });
  const discoveryRepository = repository({
    list: () =>
      Promise.resolve([
        stateOf({ id: '00000000-0000-4000-8000-000000000071', name: 'todoist', description: 'Todoist token, read and write' }),
        stateOf({ id: '00000000-0000-4000-8000-000000000072', name: 'example-api', placement: { kind: 'header', name: 'X-Api-Key', scheme: 'raw' }, approvalPolicy: 'auto' }),
        stateOf({ id: '00000000-0000-4000-8000-000000000073', name: 'retired', revokedAt: now }),
        stateOf({ id: '00000000-0000-4000-8000-000000000074', name: 'elsewhere', hosts: [{ host: 'api.elsewhere.example', scheme: 'https' }] }),
        stateOf({ id: '00000000-0000-4000-8000-000000000075', name: 'alt-port', hosts: [{ host: 'api.todoist.com', port: 8443, scheme: 'https' }] }),
        stateOf({ id: '00000000-0000-4000-8000-000000000076', poolId: otherPoolId, name: 'github-agent' }),
      ]),
  });
  const agentWith = (grants: Grant[]) => ({ actor: { kind: 'agent', credential: credential('00000000-0000-4000-8000-000000000061', grants) } }) as const;
  const listed = async (grants: Grant[]): Promise<readonly string[]> => {
    const result = await availableSecrets(deps(discoveryRepository), agentWith(grants));
    if (!result.ok) throw new Error(result.error.code);
    return result.value.map((item) => `${item.pool}/${item.name}`);
  };

  it('lists the unrevoked secrets a secrets-custody grant admits, with placement, hosts, policy and effective approval only', async () => {
    const result = await availableSecrets(deps(discoveryRepository), agentWith([scopedGrant('personal-apis', { host: { kind: 'exact', value: 'api.todoist.com' } })]));

    expect(result).toEqual({
      ok: true,
      value: [
        {
          pool: 'personal-apis',
          name: 'example-api',
          placement: { kind: 'header', name: 'X-Api-Key', scheme: 'raw' },
          hosts: secret.hosts,
          approvalPolicy: 'auto',
          effectiveApproval: 'owner',
        },
        { pool: 'personal-apis', name: 'todoist', placement: secret.placement, hosts: secret.hosts, approvalPolicy: 'batch', effectiveApproval: 'owner' },
      ],
    });
    expect(JSON.stringify(result)).not.toContain('Todoist token');
  });

  it('says per secret whether the calling credential runs by itself, waits for the owner or is refused', async () => {
    const grants = [scopedGrant('personal-apis', { host: { kind: 'exact', value: 'api.todoist.com' } })];
    const decided = async (overrides: Partial<Credential>) => {
      const result = await availableSecrets(deps(discoveryRepository), {
        actor: { kind: 'agent', credential: credential('00000000-0000-4000-8000-000000000062', grants, overrides) },
      });
      if (!result.ok) throw new Error(result.error.code);
      return result.value.map((item) => [item.name, item.approvalPolicy, item.effectiveApproval]);
    };

    expect(await decided({ executionMode: 'auto', allowHighRiskAuto: true })).toEqual([
      ['example-api', 'auto', 'auto'],
      ['todoist', 'batch', 'refused'],
    ]);
    expect(await decided({ executionMode: 'auto', allowHighRiskAuto: false })).toEqual([
      ['example-api', 'auto', 'refused'],
      ['todoist', 'batch', 'refused'],
    ]);
    expect(await decided({ executionMode: 'approval', allowHighRiskAuto: true })).toEqual([
      ['example-api', 'auto', 'owner'],
      ['todoist', 'batch', 'owner'],
    ]);
  });

  it('returns nothing to a credential without a secrets-custody grant and refuses the owner', async () => {
    await expect(availableSecrets(deps(discoveryRepository), agentWith([{ operationId: 'mail.list', constraints: {} }]))).resolves.toEqual({ ok: true, value: [] });
    await expect(availableSecrets(deps(discoveryRepository), agentWith([]))).resolves.toEqual({ ok: true, value: [] });
    expect(outcome(await availableSecrets(deps(discoveryRepository), owner))).toBe('forbidden:');
  });

  it('leaves out a secret none of whose host rules satisfies the grant host and port constraints', async () => {
    expect(await listed([scopedGrant('personal-apis', { host: { kind: 'exact', value: 'api.elsewhere.example' } })])).toEqual(['personal-apis/elsewhere']);
    expect(await listed([scopedGrant('personal-apis', { port: { kind: 'range', min: 8443, max: 8443, required: true } })])).toEqual(['personal-apis/alt-port']);
    expect(await listed([scopedGrant('personal-apis', { port: { kind: 'range', min: 9000, max: 9001 } })])).toEqual([
      'personal-apis/elsewhere',
      'personal-apis/example-api',
      'personal-apis/todoist',
    ]);
    expect(await listed([scopedGrant('personal-apis')])).not.toContain('personal-apis/alt-port');
    expect(await listed([scopedGrant('dev')])).toEqual(['dev/github-agent']);
  });

  it('lists a rule that names its scheme default port exactly where a proposal through it is admitted', async () => {
    const explicitDefaults = repository({
      list: () =>
        Promise.resolve([
          stateOf({ id: '00000000-0000-4000-8000-000000000077', name: 'named-443', hosts: [{ host: 'api.todoist.com', port: 443, scheme: 'https' }] }),
          stateOf({ id: '00000000-0000-4000-8000-000000000078', name: 'named-80', hosts: [{ host: 'api.todoist.com', port: 80, scheme: 'http' }] }),
          stateOf({ id: '00000000-0000-4000-8000-000000000079', name: 'implicit', hosts: [{ host: 'api.todoist.com', scheme: 'https' }] }),
          stateOf({ id: '00000000-0000-4000-8000-00000000007a', name: 'https-on-80', hosts: [{ host: 'api.todoist.com', port: 80, scheme: 'https' }] }),
        ]),
    });
    const names = async (grant: Grant): Promise<readonly string[]> => {
      const result = await availableSecrets(deps(explicitDefaults), agentWith([grant]));
      if (!result.ok) throw new Error(result.error.code);
      return result.value.map((item) => item.name);
    };

    expect(await names(scopedGrant('personal-apis'))).toEqual(['implicit', 'named-443', 'named-80']);
    expect(await names(scopedGrant('personal-apis', { port: { kind: 'range', min: 443, max: 443, required: true } }))).toEqual(['implicit', 'named-443']);
    expect(await names(scopedGrant('personal-apis', { port: { kind: 'range', min: 80, max: 80, required: true } }))).toEqual(['https-on-80', 'named-80']);
  });

  it('ignores method and path constraints and unions several grants', async () => {
    const narrow = scopedGrant('personal-apis', {
      secret: { kind: 'exact', value: 'todoist', required: true },
      method: { kind: 'exact', value: 'GET' },
      path: { kind: 'pattern', regex: '/never/.*' },
    });

    expect(await listed([narrow, scopedGrant('dev')])).toEqual(['dev/github-agent', 'personal-apis/todoist']);
    expect(await listed([scopedGrant('(')])).toEqual([]);
  });
});

describe('secret health facts for doctor', () => {
  const later = '2026-11-13T09:00:00.000Z';
  const stateOf = (overrides: Partial<Secret>, versions: SecretState['versions'] = state.versions): SecretState => ({
    secret: { ...secret, ...overrides },
    versions,
  });
  const superseded = (version: number, usableUntil: string | null, destroyedAt: string | null = null): SecretState['versions'][number] => ({
    secretId,
    version,
    valueLength: 32,
    createdAt: now,
    supersededAt: now,
    usableUntil,
    destroyedAt,
  });
  const healthRepository = repository({
    list: () =>
      Promise.resolve([
        stateOf({ id: '00000000-0000-4000-8000-000000000081', name: 'todoist', approvalPolicy: 'auto' }),
        stateOf({ id: '00000000-0000-4000-8000-000000000082', poolId: otherPoolId, name: 'github-agent', approvalPolicy: 'auto' }),
        stateOf({ id: '00000000-0000-4000-8000-000000000083', name: 'batch-api', approvalPolicy: 'batch' }),
        stateOf({ id: '00000000-0000-4000-8000-000000000084', name: 'retired', approvalPolicy: 'auto', revokedAt: now, hosts: [{ host: 'legacy.example.com', scheme: 'http' }] }),
        stateOf(
          {
            id: '00000000-0000-4000-8000-000000000085',
            name: 'legacy',
            placement: { kind: 'query', name: 'key' },
            hosts: [
              { host: 'legacy.example.com', scheme: 'http' },
              { host: 'legacy.example.com', port: 8080, scheme: 'http' },
              { host: 'api.example.com', scheme: 'https' },
            ],
          },
          [superseded(1, now), superseded(2, now, now), superseded(3, '2026-11-13T10:00:00.000Z'), { ...superseded(4, null), supersededAt: null }],
        ),
      ]),
  });
  const factsWith = (list: readonly Credential[], nowIso = later) =>
    secretHealthFacts({ ...deps(healthRepository), credentials: { list: () => Promise.resolve(list) }, clock: { nowIso: () => nowIso } });

  it('counts plain-text host rules and query placements of unrevoked secrets and superseded versions past their window', async () => {
    await expect(factsWith([])).resolves.toEqual({ insecureTransportRules: 2, queryPlacements: 1, overdueGraceVersions: 1, autoPolicyUsable: [] });
    await expect(factsWith([], '2026-11-13T07:59:59.999Z')).resolves.toMatchObject({ overdueGraceVersions: 0 });
  });

  it('lists by name only the unrevoked auto secrets an unrevoked, unexpired auto credential can use', async () => {
    const auto = (id: string, grants: Grant[], overrides: Partial<Credential> = {}) =>
      credential(id, grants, { executionMode: 'auto', allowHighRiskAuto: true, ...overrides });
    const result = await factsWith([
      auto('00000000-0000-4000-8000-000000000090', [scopedGrant('.+')]),
      credential('00000000-0000-4000-8000-000000000091', [scopedGrant('.+')]),
    ]);
    expect(result.autoPolicyUsable).toEqual(['dev/github-agent', 'personal-apis/todoist']);
    expect(JSON.stringify(result)).not.toMatch(/agent-9|00000000-0000-4000-8000-00000000009/u);

    await expect(factsWith([auto('00000000-0000-4000-8000-000000000092', [scopedGrant('dev')])])).resolves.toMatchObject({ autoPolicyUsable: ['dev/github-agent'] });
    await expect(factsWith([credential('00000000-0000-4000-8000-000000000093', [scopedGrant('.+')])])).resolves.toMatchObject({ autoPolicyUsable: [] });
    await expect(factsWith([auto('00000000-0000-4000-8000-000000000094', [scopedGrant('.+')], { revokedAt: now })])).resolves.toMatchObject({ autoPolicyUsable: [] });
    await expect(factsWith([auto('00000000-0000-4000-8000-000000000095', [scopedGrant('.+')], { expiresAt: now })])).resolves.toMatchObject({ autoPolicyUsable: [] });
    await expect(
      factsWith([auto('00000000-0000-4000-8000-000000000096', [scopedGrant('.+', { host: { kind: 'exact', value: 'other.example.com' } })])]),
    ).resolves.toMatchObject({ autoPolicyUsable: [] });
  });

  it('falls back to the pool id for a secret whose pool row is missing', async () => {
    const orphan = repository({ list: () => Promise.resolve([stateOf({ poolId: '00000000-0000-4000-8000-0000000000ff', approvalPolicy: 'auto' })]) });
    const result = await secretHealthFacts({
      ...deps(orphan),
      credentials: { list: () => Promise.resolve([credential('00000000-0000-4000-8000-000000000097', [scopedGrant('.+')], { executionMode: 'auto' })]) },
    });
    expect(result.autoPolicyUsable).toEqual(['00000000-0000-4000-8000-0000000000ff/todoist']);
  });
});

describe('owner secret probe use case', () => {
  const probeResult = {
    secret: { id: secretId, version: 1, configVersion: 1, approvalPolicy: 'batch' as const },
    request: { method: 'GET' as const, url: 'https://api.todoist.com/api/v1/projects', headers: { authorization: '[ztab-secret:personal-apis/todoist]' } },
    response: {
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: { encoding: 'json' as const, value: { echoed: '[ztab-secret:personal-apis/todoist]' } },
      bodyOmitted: null,
      scrubbed: 1,
    },
    egress: { address: '192.0.43.10', port: 443, tls: 'TLSv1.3', durationMs: 4 },
  };

  const probing = (killSwitch: 'off' | 'agent-writes' | 'all' | 'true' = 'off', secrets = repository()) => {
    const calls: Parameters<SecretProbePort['probe']>[0][] = [];
    const secretProbe: SecretProbePort = {
      probe: (input) => {
        calls.push(input);
        return Promise.resolve(ok(probeResult));
      },
    };
    return { calls, deps: { secrets, secretProbe, killSwitch } };
  };

  it('probes with the stored binding and pool name and returns the scrubbed result', async () => {
    const { calls, deps: probeDeps } = probing();

    await expect(probeSecret(probeDeps, owner, secretId, { method: 'GET', path: '/api/v1/projects' })).resolves.toEqual({ ok: true, value: probeResult });
    expect(calls).toEqual([{ pool: 'personal-apis', secret, request: { method: 'GET', path: '/api/v1/projects' } }]);
  });

  it('runs under the agent-writes kill switch and is refused under all', async () => {
    for (const killSwitch of ['agent-writes', 'true'] as const) {
      expect(outcome(await probeSecret(probing(killSwitch).deps, owner, secretId, { method: 'HEAD', path: '/' }))).toBe('ok');
    }
    const stopped = probing('all');
    expect(outcome(await probeSecret(stopped.deps, owner, secretId, { method: 'GET', path: '/' }))).toBe('forbidden:');
    expect(stopped.calls).toEqual([]);
  });

  it('is owner-only and refuses a missing or revoked secret before any call', async () => {
    const revoked = probing('off', repository({ findById: () => Promise.resolve({ ...state, secret: { ...secret, revokedAt: now } }) }));
    const plain = probing();

    expect(outcome(await probeSecret(plain.deps, agent, secretId, { method: 'GET', path: '/' }))).toBe('forbidden:');
    expect(outcome(await probeSecret(plain.deps, owner, '00000000-0000-4000-8000-0000000000ee', { method: 'GET', path: '/' }))).toBe('not_found:');
    expect(outcome(await probeSecret(revoked.deps, owner, secretId, { method: 'GET', path: '/' }))).toBe('forbidden:secret_revoked');
    expect([...plain.calls, ...revoked.calls]).toEqual([]);
  });

  it('returns an omitted body as omitted', async () => {
    const omitted = { ...probeResult, response: { ...probeResult.response, body: null, bodyOmitted: { reason: 'too_large' as const, bytesRead: 9 } } };
    const secretProbe: SecretProbePort = { probe: () => Promise.resolve(ok(omitted)) };

    await expect(probeSecret({ secrets: repository(), secretProbe, killSwitch: 'off' }, owner, secretId, { method: 'GET', path: '/' })).resolves.toEqual({
      ok: true,
      value: omitted,
    });
  });

  it('passes a probe failure through', async () => {
    const failing: SecretProbePort = { probe: () => Promise.resolve(err(notFound('gone'))) };

    expect(outcome(await probeSecret({ secrets: repository(), secretProbe: failing, killSwitch: 'off' }, owner, secretId, { method: 'GET', path: '/' }))).toBe(
      'not_found:',
    );
  });
});
