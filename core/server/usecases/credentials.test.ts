import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { err, notFound, ok, type ConstraintPatternEngine, type Credential, type Grant, type ConnectionOperationMeta, type SecretsOperationMeta } from '#core/domain/index.js';

import { secretsCustodyHandlers } from '../provider-context.js';
import { createOperationRegistry } from '../registry.js';
import type {
  AuditAppendInput,
  ContainmentResolverPort,
  GoogleConnectionPlaintext,
  OperationDescriptor,
  OperationHandlers,
  ProviderCtx,
  SecretsOperationDescriptor,
  TokenSupplierPort,
} from '../ports.js';
import { credentialGrantBindingHash, issueCredential, listCredentials, revokeCredential } from './credentials.js';

const now = '2026-09-22T08:00:00.000Z';
const connectionId = '00000000-0000-4000-8000-000000000001';
const credentialId = '00000000-0000-4000-8000-000000000002';

const connection: GoogleConnectionPlaintext = {
  id: connectionId,
  label: 'personal',
  accountEmail: 'owner@example.com',
  providers: ['fixture'],
  grantedScopes: ['fixture.read', 'fixture.write'],
  refreshToken: 'refresh',
  accessToken: null,
  accessTokenExpiresAt: null,
  status: 'active',
  createdAt: now,
  lastRefreshedAt: now,
  lastUsedAt: now,
};

const baseHandlers: OperationHandlers = {
  resourceSelector: () => [],
  execute: () => Promise.resolve(ok({})),
  preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
};

const reversibleHandlers: OperationHandlers = {
  ...baseHandlers,
  captureState: () => Promise.resolve(ok({})),
  undo: () => Promise.resolve(ok({})),
};

const readMeta = {
  id: 'fixture.read',
  provider: 'fixture',
  version: '1',
  title: 'Read',
  scopes: ['fixture.read'],
  input: z.strictObject({ q: z.string().optional() }),
  constrainable: [
    {
      path: 'q',
      absenceWidens: true,
      absenceWidening: 'an input omitting q widens scope',
    },
  ],
  idempotent: true,
  custody: 'google',
  readOnly: true,
  riskClass: 'low',
} satisfies ConnectionOperationMeta;

const advisoryReadMeta = {
  ...readMeta,
  id: 'fixture.advisory',
  constrainable: [{ path: 'q', advisory: 'search terms do not bound mailbox access' }],
} satisfies ConnectionOperationMeta;

const reversibleMeta = {
  id: 'fixture.write',
  provider: 'fixture',
  version: '1',
  title: 'Write',
  scopes: ['fixture.write'],
  input: z.strictObject({ id: z.string() }),
  constrainable: [{ path: 'id' }],
  idempotent: true,
  custody: 'google',
  readOnly: false,
  reversible: true,
  undoReversible: true,
  riskClass: 'medium',
} satisfies ConnectionOperationMeta;

const highRiskMeta = {
  ...reversibleMeta,
  id: 'fixture.high',
  riskClass: 'high',
} satisfies ConnectionOperationMeta;

const irreversibleMeta = {
  id: 'fixture.send',
  provider: 'fixture',
  version: '1',
  title: 'Send',
  scopes: ['fixture.send'],
  input: z.strictObject({ id: z.string() }),
  constrainable: [{ path: 'id' }],
  idempotent: false,
  custody: 'google',
  readOnly: false,
  reversible: false,
  riskClass: 'irreversible',
} satisfies ConnectionOperationMeta;

const typedMeta = {
  id: 'fixture.typed',
  provider: 'fixture',
  version: '1',
  title: 'Typed',
  scopes: ['fixture.write'],
  input: z.strictObject({
    stringArg: z.string(),
    numberArg: z.number(),
    flagArg: z.boolean(),
    nullArg: z.null(),
    listArg: z.string().array().optional(),
  }),
  constrainable: [{ path: 'stringArg' }, { path: 'numberArg' }, { path: 'flagArg' }, { path: 'nullArg' }, { path: 'listArg' }],
  idempotent: true,
  custody: 'google',
  readOnly: false,
  reversible: true,
  undoReversible: true,
  riskClass: 'medium',
} satisfies ConnectionOperationMeta;

const containmentMeta = {
  id: 'fixture.contained',
  provider: 'fixture',
  version: '1',
  title: 'Contained',
  scopes: ['fixture.write'],
  input: z.strictObject({ parentId: z.string().optional(), name: z.string().optional() }),
  constrainable: [
    {
      path: 'parentId',
      absenceWidens: true,
      containment: { relation: 'fixture.parents', self: 'allowed', required: true },
    },
    { path: 'name' },
  ],
  idempotent: true,
  custody: 'google',
  readOnly: false,
  reversible: true,
  undoReversible: true,
  riskClass: 'medium',
} satisfies ConnectionOperationMeta;

const secretCallMeta = {
  id: 'outbound.call',
  provider: 'outbound',
  version: '1',
  title: 'Outbound call',
  scopes: [],
  input: z.strictObject({ pool: z.string(), secret: z.string(), method: z.string() }),
  constrainable: [{ path: 'pool', mustConstrain: true }, { path: 'secret', mustConstrain: true }, { path: 'method' }],
  idempotent: false,
  readOnly: false,
  reversible: false,
  riskClass: 'irreversible',
  custody: 'secrets',
} satisfies SecretsOperationMeta;

const secretCallDescriptor: SecretsOperationDescriptor = {
  meta: secretCallMeta,
  handlers: secretsCustodyHandlers({
    resourceSelector: () => [],
    execute: () => Promise.resolve(ok({})),
    preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Call', value: 1 }, untrusted: [] })),
  }),
};

const secretScope = {
  pool: { kind: 'exact', value: 'personal-apis', required: true },
  secret: { kind: 'exact', value: 'todoist', required: true },
  method: { kind: 'one_of', values: ['GET'] },
} satisfies Grant['constraints'];

const descriptors = [
  secretCallDescriptor,
  { meta: readMeta, handlers: baseHandlers },
  { meta: advisoryReadMeta, handlers: baseHandlers },
  { meta: reversibleMeta, handlers: reversibleHandlers },
  { meta: highRiskMeta, handlers: reversibleHandlers },
  { meta: irreversibleMeta, handlers: baseHandlers },
  { meta: typedMeta, handlers: reversibleHandlers },
  { meta: containmentMeta, handlers: reversibleHandlers },
] satisfies readonly OperationDescriptor[];

const patternEngine: ConstraintPatternEngine = {
  compile: ({ regex, flags }) => {
    const compiled = new RegExp(regex, flags);
    return ok({ test: (input) => compiled.test(input) });
  },
};

const deps = (overrides: { containmentResolver?: ContainmentResolverPort | undefined; tokenSupplier?: TokenSupplierPort | undefined } = {}) => {
  const credentials = new Map<string, Credential>();
  const audit: AuditAppendInput[] = [];
  return {
    audit,
    deps: {
      auditEvents: {
        append: (event: AuditAppendInput) => {
          audit.push(event);
          return Promise.resolve({
            ...event,
            seq: audit.length,
            payloadHash: 'payload-hash',
            prevHash: 'prev-hash',
            hash: 'hash',
          });
        },
        findById: () => Promise.resolve(null),
        list: () => Promise.resolve([]),
        findBySeq: () => Promise.resolve(null),
        verifyChain: () => Promise.resolve(ok({ seq: 0, hash: 'head' })),
      },
      clock: { nowIso: () => now },
      credentials: {
        create: (credential: Credential) => {
          credentials.set(credential.id, credential);
          return Promise.resolve(credential);
        },
        findById: (id: string) => Promise.resolve(credentials.get(id) ?? null),
        list: () => Promise.resolve([...credentials.values()]),
        revoke: (id: string, revokedAt: string) => {
          const credential = credentials.get(id);
          if (credential === undefined) return Promise.resolve(null);
          const revoked = { ...credential, revokedAt };
          credentials.set(id, revoked);
          return Promise.resolve(revoked);
        },
      },
      connections: {
        create: () => Promise.reject(new Error('unused')),
        findById: (id: string) => Promise.resolve(id === connectionId ? connection : null),
      },
      hasher: { sha256Hex: (input: string) => `hash:${input}` },
      ids: {
        nextId: () => (credentials.size === 0 ? credentialId : '00000000-0000-4000-8000-000000000099'),
      },
      patternEngine,
      registry: createOperationRegistry(descriptors),
      secretHasher: {
        generateSecret: () => 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12',
        hashSecret: (secret: string) => `scrypt$${secret}`,
        verifySecret: (secret: string, secretHash: string) => secretHash === `scrypt$${secret}`,
      },
      containmentResolver: overrides.containmentResolver,
      tokenSupplier: overrides.tokenSupplier,
    },
  };
};

const tokenSupplier = {
  withProviderClient: <Output>(_provider: string, _connectionId: string, useClient: (client: unknown) => Promise<Output>) =>
    useClient({}),
};

const canonicalRootResolver = (
  resolve: (id: string) => { canonicalId: string; container: boolean; shared: boolean },
): ContainmentResolverPort => ({
  canonicalRoot: (_ctx: ProviderCtx, _relation: string, id: string) => Promise.resolve(ok(resolve(id))),
  chain: () => Promise.resolve(ok({ kind: 'resolved', ids: ['leaf', 'root'], sharedHop: null })),
});

const sharedRootMessage =
  'shared_root: anything placed under this folder is visible to its collaborators; auto writes are refused there unless allowShared';

describe('issueCredential custody', () => {
  const owner = { actor: { kind: 'owner', authId: null } } as const;
  const secretGrant = { operationId: 'outbound.call', constraints: secretScope };

  it('issues a connection-less credential when every grant has secrets custody', async () => {
    const state = deps();
    const result = await issueCredential(state.deps, owner, { name: 'todo-assistant', executionMode: 'approval', grants: [secretGrant] });

    expect(result).toMatchObject({ ok: true, value: { credential: { id: credentialId, connectionId: null } } });
    expect(state.audit).toHaveLength(1);
    expect(state.audit[0]?.subject).toEqual({ credentialId });
    expect(state.audit[0]?.payload).toMatchObject({ connectionId: null });
    await expect(state.deps.credentials.findById(credentialId)).resolves.toMatchObject({ connectionId: null });
    await expect(revokeCredential(state.deps, owner, { id: credentialId })).resolves.toMatchObject({ ok: true });
    expect(state.audit[1]).toMatchObject({ action: 'credential.revoked', subject: { credentialId } });
    expect(state.audit[1]?.subject).not.toHaveProperty('connectionId');
  });

  it('refuses a credential mixing connection and secrets custody with mixed_custody', async () => {
    const state = deps();
    const result = await issueCredential(state.deps, owner, {
      name: 'mixed',
      connectionId,
      executionMode: 'approval',
      grants: [{ operationId: 'fixture.write', constraints: { id: { kind: 'exact', value: 'x' } } }, secretGrant],
    });

    expect(result).toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'mixed_custody' } } });
    expect(state.audit).toEqual([]);
  });

  it('refuses a connection on a secrets-only credential and a missing connection on a connection credential', async () => {
    const state = deps();

    await expect(
      issueCredential(state.deps, owner, { name: 'secrets', connectionId, executionMode: 'approval', grants: [secretGrant] }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'custody_mismatch' } } });
    await expect(
      issueCredential(state.deps, owner, {
        name: 'mail',
        executionMode: 'approval',
        grants: [{ operationId: 'fixture.write', constraints: { id: { kind: 'exact', value: 'x' } } }],
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'custody_mismatch' } } });
    expect(state.audit).toEqual([]);
  });

  it('issues a connection-less credential with no grants, for release grants only, and refuses an empty grant list next to a connection', async () => {
    const state = deps();

    await expect(issueCredential(state.deps, owner, { name: 'device', executionMode: 'approval', grants: [] })).resolves.toMatchObject({
      ok: true,
      value: { credential: { connectionId: null, grants: [] } },
    });
    await expect(issueCredential(state.deps, owner, { name: 'connected', connectionId, executionMode: 'approval', grants: [] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'custody_mismatch' } },
    });
    expect(state.audit.map((event) => event.action)).toEqual(['credential.issued']);
  });

  it('lists the release grants on the credential they name and leaves other credentials as they were', async () => {
    const state = deps();
    await issueCredential(state.deps, owner, { name: 'device', executionMode: 'approval', grants: [] });
    const grant = { credentialId, profileId: '00000000-0000-4000-8000-0000000000a1', profile: 'gh-fleet', mode: 'approval', releasesPerDay: 500, leaseUntil: null } as const;
    const other = { ...grant, credentialId: '00000000-0000-4000-8000-0000000000a2' };
    const listed = await listCredentials({ ...state.deps, releases: { credentialGrants: () => Promise.resolve([grant, other]) } }, owner);
    expect(listed).toMatchObject({ ok: true, value: [{ id: credentialId, releaseGrants: [{ profileId: grant.profileId, profile: 'gh-fleet', mode: 'approval', releasesPerDay: 500, leaseUntil: null }] }] });
    const unlisted = await listCredentials({ ...state.deps, releases: { credentialGrants: () => Promise.resolve([other]) } }, owner);
    expect(unlisted.ok ? unlisted.value[0] : null).not.toHaveProperty('releaseGrants');
  });

  it('refuses a secrets grant without required pool and secret constraints with secret_scope_required', async () => {
    const state = deps();
    const withoutPool = { secret: secretScope.secret, method: secretScope.method };

    await expect(
      issueCredential(state.deps, owner, {
        name: 'wide',
        executionMode: 'approval',
        grants: [{ operationId: 'outbound.call', constraints: withoutPool }],
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation', details: { path: 'pool', reason: 'secret_scope_required' } } });
    await expect(
      issueCredential(state.deps, owner, {
        name: 'empty',
        executionMode: 'approval',
        grants: [{ operationId: 'outbound.call', constraints: {} }],
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'secret_scope_required' } } });
  });

  it('keeps refusing an auto credential for the irreversible secrets operation until the auto policy story', async () => {
    const state = deps();

    await expect(
      issueCredential(state.deps, owner, { name: 'auto', executionMode: 'auto', allowHighRiskAuto: true, grants: [secretGrant] }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'not_reversible' } });
  });

  it('refuses an unknown operation before looking up any connection', async () => {
    const state = deps();

    await expect(
      issueCredential(state.deps, owner, {
        name: 'unknown',
        connectionId: '00000000-0000-4000-8000-0000000000ff',
        executionMode: 'approval',
        grants: [{ operationId: 'fixture.missing', constraints: {} }],
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation', message: 'Grant references an unknown operation' } });
  });
});

describe('issueCredential', () => {
  it('validates grants, audits the acknowledgement and returns the token once', async () => {
    const state = deps();
    const result = await issueCredential(state.deps, { actor: { kind: 'owner', authId: null } }, {
      name: 'agent',
      connectionId,
      executionMode: 'auto',
      grants: [{ operationId: 'fixture.read', constraints: { q: { kind: 'pattern', regex: 'inbox' } } }],
      allowHighRiskAuto: true,
    });

    expect(result).toMatchObject({
      ok: true,
      value: {
        credential: {
          id: credentialId,
          allowHighRiskAuto: true,
        },
        warnings: [
          {
            operationId: 'fixture.read',
            path: 'q',
            reason: 'absence_widens_without_required',
            message: 'q constrained but not required; an input omitting q widens scope',
          },
        ],
      },
    });
    expect(result.ok ? result.value.token : '').toMatch(
      /^ztab_00000000-0000-4000-8000-000000000002_[A-Za-z0-9_-]{43}$/u,
    );
    expect(result.ok ? result.value.credential : {}).not.toHaveProperty('secretHash');
    expect(state.audit[0]).toMatchObject({
      action: 'credential.issued',
      payload: { allowHighRiskAuto: true },
    });
  });

  it('returns an advisory reason for a constrained search query', async () => {
    const state = deps();
    const result = await issueCredential(state.deps, { actor: { kind: 'owner', authId: null } }, {
      name: 'agent',
      connectionId,
      executionMode: 'approval',
      grants: [{ operationId: 'fixture.advisory', constraints: { q: { kind: 'exact', value: 'inbox' } } }],
    });

    expect(result).toMatchObject({
      ok: true,
      value: { warnings: [{ operationId: 'fixture.advisory', path: 'q', reason: 'advisory_constraint' }] },
    });
    expect(state.audit[0]?.payload).toMatchObject({ warnings: [{ reason: 'advisory_constraint' }] });
  });

  it('serializes range constraints into the audit payload', async () => {
    const state = deps();
    await expect(
      issueCredential(state.deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'approval',
        grants: [{ operationId: 'fixture.write', constraints: { id: { kind: 'range', min: 1, max: 2 } } }],
      }),
    ).resolves.toMatchObject({ ok: true });

    expect(state.audit[0]?.payload).toMatchObject({
      grants: [
        {
          constraints: {
            id: { kind: 'range', min: 1, max: 2 },
          },
        },
      ],
    });
  });

  it('serializes open-ended range constraints into the audit payload', async () => {
    const state = deps();
    await expect(
      issueCredential(state.deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'approval',
        grants: [
          {
            operationId: 'fixture.write',
            constraints: {
              id: { kind: 'range', max: 2 },
            },
          },
        ],
      }),
    ).resolves.toMatchObject({ ok: true });

    expect(state.audit[0]?.payload).toMatchObject({
      grants: [{ constraints: { id: { kind: 'range', max: 2 } } }],
    });
  });

  it('refuses containment-required grants unless containmentWaived is acknowledged and audited', async () => {
    const refused = deps();
    await expect(
      issueCredential(refused.deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'approval',
        grants: [{ operationId: 'fixture.contained', constraints: { name: { kind: 'pattern', regex: '.+' } } }],
      }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { path: 'parentId', reason: 'containment_required' } },
    });

    const waived = deps();
    await expect(
      issueCredential(waived.deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'approval',
        grants: [{ operationId: 'fixture.contained', constraints: {}, containmentWaived: true }],
      }),
    ).resolves.toMatchObject({ ok: true, value: { credential: { grants: [{ containmentWaived: true }] } } });
    expect(waived.audit[0]?.payload).toMatchObject({
      grants: [{ operationId: 'fixture.contained', containmentWaived: true }],
    });
  });

  it('resolves within roots at issuance, stores canonical ids and warns for shared roots', async () => {
    const state = deps({
      tokenSupplier,
      containmentResolver: canonicalRootResolver((id) => ({
        canonicalId: id,
        container: true,
        shared: id === 'shared-root',
      })),
    });

    await expect(
      issueCredential(state.deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'approval',
        grants: [
          {
            operationId: 'fixture.contained',
            constraints: {
              parentId: { kind: 'within', roots: ['shared-root'], allowShared: false, required: true },
              name: { kind: 'pattern', regex: '.+' },
            },
          },
        ],
      }),
    ).resolves.toMatchObject({
      ok: true,
      value: {
        credential: {
          grants: [{ constraints: { parentId: { roots: ['shared-root'] } } }],
        },
        warnings: [{ path: 'parentId', reason: 'shared_root', message: sharedRootMessage }],
      },
    });
    expect(state.audit[0]?.payload).toMatchObject({
      grants: [{ constraints: { parentId: { roots: ['shared-root'] } } }],
      warnings: [{ reason: 'shared_root', message: sharedRootMessage }],
    });
  });

  it('warns when an ancestor of a within root is shared and refuses roots whose ancestors cannot be resolved', async () => {
    const containedGrant = {
      operationId: 'fixture.contained',
      constraints: {
        parentId: { kind: 'within' as const, roots: ['private-root'], allowShared: false, required: true },
        name: { kind: 'pattern' as const, regex: '.+' },
      },
    };
    const sharedAbove = deps({
      tokenSupplier,
      containmentResolver: {
        canonicalRoot: (_ctx: ProviderCtx, _relation: string, id: string) => Promise.resolve(ok({ canonicalId: id, container: true, shared: false })),
        chain: () => Promise.resolve(ok({ kind: 'resolved', ids: ['private-root', 'shared-parent', 'top'], sharedHop: 'shared-parent' })),
      },
    });

    await expect(
      issueCredential(sharedAbove.deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'auto',
        grants: [containedGrant],
      }),
    ).resolves.toMatchObject({
      ok: true,
      value: {
        warnings: [
          {
            operationId: 'fixture.contained',
            path: 'parentId',
            reason: 'shared_ancestor',
            message:
              'shared_ancestor: a folder above this root is shared, so anything placed under it is visible to its collaborators; auto writes are refused there unless allowShared',
          },
        ],
      },
    });

    const sharedItself = deps({
      tokenSupplier,
      containmentResolver: {
        canonicalRoot: (_ctx: ProviderCtx, _relation: string, id: string) => Promise.resolve(ok({ canonicalId: id, container: true, shared: true })),
        chain: () => Promise.resolve(ok({ kind: 'resolved', ids: ['private-root', 'top'], sharedHop: 'private-root' })),
      },
    });
    const sharedRootResult = await issueCredential(sharedItself.deps, { actor: { kind: 'owner', authId: null } }, {
      name: 'agent',
      connectionId,
      executionMode: 'auto',
      grants: [containedGrant],
    });
    expect(sharedRootResult.ok ? sharedRootResult.value.warnings.map((warning) => warning.reason) : []).toEqual(['shared_root']);

    const missingAncestor = deps({
      tokenSupplier,
      containmentResolver: {
        canonicalRoot: (_ctx: ProviderCtx, _relation: string, id: string) => Promise.resolve(ok({ canonicalId: id, container: true, shared: false })),
        chain: () => Promise.resolve(err(notFound('missing ancestor'))),
      },
    });
    await expect(
      issueCredential(missingAncestor.deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'auto',
        grants: [containedGrant],
      }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'containment_unresolved', root: 'private-root' } },
    });
  });

  it('warns that whole-Drive auto writes refuse shared destinations unless the audited waiver allows shared', async () => {
    const wholeDriveAutoMessage = 'wholeDrive auto: shared destinations are refused unless allowShared';
    const refusing = deps();
    await expect(
      issueCredential(refusing.deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'auto',
        grants: [{ operationId: 'fixture.contained', constraints: {}, containmentWaived: true }],
      }),
    ).resolves.toMatchObject({
      ok: true,
      value: {
        warnings: [
          { operationId: 'fixture.contained', path: 'parentId', reason: 'containment_waiver_auto', message: wholeDriveAutoMessage },
          { reason: 'unconstrained_grant' },
          { reason: 'unconstrained_grant' },
        ],
      },
    });

    const approval = deps();
    const approvalResult = await issueCredential(approval.deps, { actor: { kind: 'owner', authId: null } }, {
      name: 'agent',
      connectionId,
      executionMode: 'approval',
      grants: [{ operationId: 'fixture.contained', constraints: {}, containmentWaived: true }],
    });
    expect(approvalResult.ok ? approvalResult.value.warnings.map((warning) => warning.reason) : []).not.toContain('containment_waiver_auto');

    const allowing = deps();
    const allowingResult = await issueCredential(allowing.deps, { actor: { kind: 'owner', authId: null } }, {
      name: 'agent',
      connectionId,
      executionMode: 'auto',
      grants: [{ operationId: 'fixture.contained', constraints: {}, containmentWaived: true, allowShared: true }],
    });
    expect(allowingResult).toMatchObject({
      ok: true,
      value: { credential: { grants: [{ containmentWaived: true, allowShared: true }] } },
    });
    expect(allowingResult.ok ? allowingResult.value.warnings.map((warning) => warning.reason) : []).not.toContain('containment_waiver_auto');
    expect(allowing.audit[0]?.payload).toMatchObject({
      grants: [{ operationId: 'fixture.contained', containmentWaived: true, allowShared: true }],
    });

    const unwaived = deps();
    await expect(
      issueCredential(unwaived.deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'auto',
        grants: [{ operationId: 'fixture.write', constraints: {}, allowShared: true }],
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'allow_shared_without_waiver' } } });
  });

  it('refuses non-canonical and non-folder containment roots at issuance', async () => {
    const aliased = deps({
      tokenSupplier,
      containmentResolver: canonicalRootResolver(() => ({
        canonicalId: 'canonical-root',
        container: true,
        shared: false,
      })),
    });

    await expect(
      issueCredential(aliased.deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'approval',
        grants: [
          {
            operationId: 'fixture.contained',
            constraints: { parentId: { kind: 'within', roots: ['root'], allowShared: false, required: true } },
          },
        ],
      }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'non_canonical_root', canonicalId: 'canonical-root' } },
    });

    const nonFolder = deps({
      tokenSupplier,
      containmentResolver: canonicalRootResolver((id) => ({
        canonicalId: id,
        container: false,
        shared: false,
      })),
    });

    await expect(
      issueCredential(nonFolder.deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'approval',
        grants: [
          {
            operationId: 'fixture.contained',
            constraints: { parentId: { kind: 'within', roots: ['file-root'], allowShared: false, required: true } },
          },
        ],
      }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'containment_refused' } },
    });
  });

  it('returns validation when containment roots cannot be resolved or canonicalized', async () => {
    const unresolved = deps({
      tokenSupplier,
      containmentResolver: {
        canonicalRoot: () => Promise.resolve(err(notFound('missing root'))),
        chain: () => Promise.resolve(ok({ kind: 'resolved', ids: ['leaf', 'root'], sharedHop: null })),
      },
    });
    await expect(
      issueCredential(unresolved.deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'approval',
        grants: [
          {
            operationId: 'fixture.contained',
            constraints: { parentId: { kind: 'within', roots: ['missing-root'], allowShared: false, required: true } },
          },
        ],
      }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'containment_unresolved', root: 'missing-root' } },
    });

    const missingResolver = deps({ tokenSupplier });
    await expect(
      issueCredential(missingResolver.deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'approval',
        grants: [
          {
            operationId: 'fixture.contained',
            constraints: { parentId: { kind: 'within', roots: ['root'], allowShared: false, required: true } },
          },
        ],
      }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'containment_unresolved' } },
    });

    const noOwnerContext = deps();
    await expect(
      issueCredential(noOwnerContext.deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'approval',
        grants: [
          {
            operationId: 'fixture.contained',
            constraints: { parentId: { kind: 'within', roots: ['root'], allowShared: false, required: true } },
          },
        ],
      }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Containment resolver is not configured' },
    });
  });

  it('serializes required constraints and max-absent ranges into the audit payload', async () => {
    const state = deps();
    await expect(
      issueCredential(state.deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'approval',
        grants: [
          {
            operationId: 'fixture.write',
            constraints: {
              id: { kind: 'range', min: 1, required: true },
            },
          },
        ],
      }),
    ).resolves.toMatchObject({ ok: true });

    expect(state.audit[0]?.payload).toMatchObject({
      grants: [{ constraints: { id: { kind: 'range', min: 1, required: true } } }],
    });
  });

  it('serializes pattern flags and permits acknowledged high-risk auto grants', async () => {
    const state = deps();
    await expect(
      issueCredential(state.deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'auto',
        grants: [{ operationId: 'fixture.high', constraints: { id: { kind: 'pattern', regex: 'msg-.+', flags: 'i' } } }],
        allowHighRiskAuto: true,
      }),
    ).resolves.toMatchObject({ ok: true });

    expect(state.audit[0]?.payload).toMatchObject({
      grants: [{ constraints: { id: { kind: 'pattern', regex: 'msg-.+', flags: 'i' } } }],
      allowHighRiskAuto: true,
    });
  });

  it('rejects auto credentials for irreversible and unacknowledged high-risk operations', async () => {
    await expect(
      issueCredential(deps().deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'auto',
        grants: [{ operationId: 'fixture.send', constraints: { id: { kind: 'exact', value: '1' } } }],
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'not_reversible' } });

    await expect(
      issueCredential(deps().deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'auto',
        grants: [{ operationId: 'fixture.high', constraints: { id: { kind: 'exact', value: '1' } } }],
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
  });

  it('denies non-owner issuance and missing connections', async () => {
    const state = deps();
    await expect(
      issueCredential(state.deps, { actor: { kind: 'system' } }, {
        name: 'agent',
        connectionId,
        executionMode: 'approval',
        grants: [{ operationId: 'fixture.read', constraints: {} }],
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'forbidden' } });

    await expect(
      issueCredential(state.deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId: '00000000-0000-4000-8000-000000000404',
        executionMode: 'approval',
        grants: [{ operationId: 'fixture.read', constraints: {} }],
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
  });

  it('rejects unknown and nested constraint paths', async () => {
    await expect(
      issueCredential(deps().deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'approval',
        grants: [{ operationId: 'fixture.missing', constraints: {} }],
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });

    await expect(
      issueCredential(deps().deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'approval',
        grants: [{ operationId: 'fixture.write', constraints: { missing: { kind: 'exact', value: '1' } } }],
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });

    await expect(
      issueCredential(deps().deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'approval',
        grants: [{ operationId: 'fixture.write', constraints: { 'id.value': { kind: 'exact', value: '1' } } }],
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
  });

  it('refuses grants outside the connection provider set', async () => {
    const state = deps();
    state.deps.connections.findById = (id: string) =>
      Promise.resolve(id === connectionId ? { ...connection, providers: ['gmail'] } : null);

    await expect(
      issueCredential(state.deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'approval',
        grants: [{ operationId: 'fixture.write', constraints: { id: { kind: 'exact', value: '1' } } }],
      }),
    ).resolves.toMatchObject({
      ok: false,
      error: {
        code: 'validation',
        details: { operationId: 'fixture.write', provider: 'fixture', providers: ['gmail'] },
      },
    });
  });

  it('refuses a within grant outside the connection provider set before resolving roots', async () => {
    let rootResolutions = 0;
    const state = deps({
      tokenSupplier,
      containmentResolver: canonicalRootResolver((id) => {
        rootResolutions += 1;
        return { canonicalId: id, container: true, shared: false };
      }),
    });
    state.deps.connections.findById = (id: string) =>
      Promise.resolve(id === connectionId ? { ...connection, providers: ['gmail'] } : null);

    await expect(
      issueCredential(state.deps, { actor: { kind: 'owner', authId: null } }, {
        name: 'agent',
        connectionId,
        executionMode: 'approval',
        grants: [
          {
            operationId: 'fixture.contained',
            constraints: { parentId: { kind: 'within', roots: ['root'], allowShared: false, required: true } },
          },
        ],
      }),
    ).resolves.toMatchObject({
      ok: false,
      error: {
        code: 'validation',
        details: { operationId: 'fixture.contained', providers: ['gmail'] },
      },
    });
    expect(rootResolutions).toBe(0);
  });
});

describe('revokeCredential', () => {
  it('lists credentials for owners and denies agents', async () => {
    const state = deps();
    await issueCredential(state.deps, { actor: { kind: 'owner', authId: null } }, {
      name: 'agent',
      connectionId,
      executionMode: 'approval',
      grants: [{ operationId: 'fixture.write', constraints: { id: { kind: 'exact', value: '1' } } }],
    });

    await expect(listCredentials(state.deps, { actor: { kind: 'owner', authId: null } })).resolves.toMatchObject({
      ok: true,
      value: [{ id: credentialId, name: 'agent' }],
    });
    const stored = await state.deps.credentials.findById(credentialId);
    if (stored === null) throw new Error('credential was not stored');
    await expect(listCredentials(state.deps, { actor: { kind: 'agent', credential: stored } })).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
  });

  it('returns not_found for a missing credential', async () => {
    await expect(
      revokeCredential(deps().deps, { actor: { kind: 'owner', authId: null } }, { id: credentialId }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
  });

  it('ends the release leases of a revoked credential with an owner audit factory when the release store can', async () => {
    const owner = { actor: { kind: 'owner', authId: null } } as const;
    const issue: Parameters<typeof issueCredential>[2] = { name: 'device', executionMode: 'approval', grants: [] };
    const ended: unknown[] = [];
    const state = deps();
    await issueCredential(state.deps, owner, issue);
    const endCredentialLeases: NonNullable<NonNullable<Parameters<typeof revokeCredential>[0]['releases']>['endCredentialLeases']> = (input) => {
      ended.push([input.credentialId, input.audit({ action: 'release.lease_ended', subject: { credentialId: input.credentialId }, payload: {} }).actor]);
      return Promise.resolve(1);
    };
    const withLeases = { ...state.deps, releases: { credentialGrants: () => Promise.resolve([]), endCredentialLeases } };
    await expect(revokeCredential(withLeases, owner, { id: credentialId })).resolves.toMatchObject({ ok: true });
    const listingOnly = deps();
    await issueCredential(listingOnly.deps, owner, issue);
    await expect(revokeCredential({ ...listingOnly.deps, releases: { credentialGrants: () => Promise.resolve([]) } }, owner, { id: credentialId })).resolves.toMatchObject({ ok: true });
    expect(ended).toEqual([[credentialId, owner.actor]]);
  });

  it('denies agent revocation and reports missing grant binding hashes', async () => {
    const state = deps();
    await issueCredential(state.deps, { actor: { kind: 'owner', authId: null } }, {
      name: 'agent',
      connectionId,
      executionMode: 'approval',
      grants: [{ operationId: 'fixture.write', constraints: { id: { kind: 'exact', value: '1' } } }],
    });
    const stored = await state.deps.credentials.findById(credentialId);
    if (stored === null) throw new Error('credential was not stored');

    await expect(
      revokeCredential(state.deps, { actor: { kind: 'agent', credential: stored } }, { id: credentialId }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'forbidden' } });
    expect(credentialGrantBindingHash(stored, 'fixture.missing', state.deps.hasher)).toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('changes the grant binding hash used by approval validation', async () => {
    const state = deps();
    const issued = await issueCredential(state.deps, { actor: { kind: 'owner', authId: null } }, {
      name: 'agent',
      connectionId,
      executionMode: 'approval',
      grants: [{ operationId: 'fixture.write', constraints: { id: { kind: 'exact', value: '1' } } }],
    });
    const credential = issued.ok ? await state.deps.credentials.findById(issued.value.credential.id) : null;
    if (credential === null) throw new Error('credential was not stored');
    const before = credentialGrantBindingHash(credential, 'fixture.write', state.deps.hasher);

    await expect(
      revokeCredential(state.deps, { actor: { kind: 'owner', authId: null } }, { id: credential.id }),
    ).resolves.toMatchObject({ ok: true });
    const revoked = await state.deps.credentials.findById(credential.id);
    if (revoked === null) throw new Error('credential was not revoked');
    const after = credentialGrantBindingHash(revoked, 'fixture.write', state.deps.hasher);

    expect(before.ok && after.ok ? before.value === after.value : false).toBe(false);
  });
});

describe('constraint value typing', () => {
  const issueTyped = async (constraints: Grant['constraints']) => {
    const state = deps();
    const result = await issueCredential(state.deps, { actor: { kind: 'owner', authId: null } }, {
      name: 'agent',
      connectionId,
      executionMode: 'approval',
      grants: [{ operationId: 'fixture.typed', constraints }],
    });
    return { state, result };
  };

  it('types each raw constraint value against the operation input schema', async () => {
    const { state, result } = await issueTyped({
      stringArg: { kind: 'exact', value: '50' },
      numberArg: { kind: 'exact', value: '50' },
      flagArg: { kind: 'exact', value: 'false' },
      listArg: { kind: 'one_of', values: ['alpha', 'beta'] },
    });

    expect(result).toMatchObject({ ok: true });
    const stored = await state.deps.credentials.findById(credentialId);
    expect(stored?.grants[0]?.constraints).toEqual({
      stringArg: { kind: 'exact', value: '50' },
      numberArg: { kind: 'exact', value: 50 },
      flagArg: { kind: 'exact', value: false },
      listArg: { kind: 'one_of', values: ['alpha', 'beta'] },
    });
  });

  it('types true and null scalar constraint strings against the operation input schema', async () => {
    const { state, result } = await issueTyped({
      flagArg: { kind: 'exact', value: 'true' },
      nullArg: { kind: 'exact', value: 'null' },
    });

    expect(result).toMatchObject({ ok: true });
    const stored = await state.deps.credentials.findById(credentialId);
    expect(stored?.grants[0]?.constraints).toMatchObject({
      flagArg: { kind: 'exact', value: true },
      nullArg: { kind: 'exact', value: null },
    });
  });

  it('refuses a constraint value the input schema cannot accept', async () => {
    const { result } = await issueTyped({ numberArg: { kind: 'exact', value: 'abc' } });

    expect(result).toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Constraint value does not match the operation input schema' },
    });
  });

  it('refuses a one_of value the input schema cannot accept', async () => {
    const { result } = await issueTyped({ numberArg: { kind: 'one_of', values: ['1', 'two'] } });

    expect(result).toMatchObject({ ok: false, error: { code: 'validation' } });
  });

  it('refuses a constraint path absent from the operation input schema', async () => {
    const state = deps();
    const result = await issueCredential(state.deps, { actor: { kind: 'owner', authId: null } }, {
      name: 'agent',
      connectionId,
      executionMode: 'approval',
      grants: [{ operationId: 'fixture.typed', constraints: { missingArg: { kind: 'exact', value: 'x' } } }],
    });

    expect(result).toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Constraint path is absent from the operation input schema' },
    });
  });

  it('refuses a grant for an operation the registry does not know', async () => {
    const state = deps();
    const result = await issueCredential(state.deps, { actor: { kind: 'owner', authId: null } }, {
      name: 'agent',
      connectionId,
      executionMode: 'approval',
      grants: [{ operationId: 'fixture.absent', constraints: {} }],
    });

    expect(result).toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Grant references an unknown operation' },
    });
  });
});

describe('unconstrained grants', () => {
  it('warns once per constrainable path and carries the warnings into the audit payload', async () => {
    const state = deps();
    const result = await issueCredential(state.deps, { actor: { kind: 'owner', authId: null } }, {
      name: 'agent',
      connectionId,
      executionMode: 'approval',
      grants: [{ operationId: 'fixture.typed', constraints: {} }],
    });
    if (!result.ok) throw new Error(result.error.message);

    expect(result.value.warnings).toEqual(
      typedMeta.constrainable.map((item) => ({
        operationId: 'fixture.typed',
        path: item.path,
        reason: 'unconstrained_grant',
        message: `${item.path} is constrainable but the grant leaves it unconstrained; the credential may set any value`,
      })),
    );
    expect(state.audit[0]?.payload).toMatchObject({ warnings: result.value.warnings });
  });
});
