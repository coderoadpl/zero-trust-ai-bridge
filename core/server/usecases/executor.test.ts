import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import type { NotificationEvent } from '#core/contract/index.js';
import {
  err,
  ok,
  providerError,
  rateLimited,
  type Approval,
  type AppError,
  type ConstraintPatternEngine,
  type Credential,
  type JsonValue,
  type ConnectionOperationMeta,
  type SecretsOperationMeta,
  type Project,
  type Result,
} from '#core/domain/index.js';

import { secretsCustodyHandlers } from '../provider-context.js';
import { createOperationRegistry } from '../registry.js';
import type {
  AuditAppendInput,
  ContainmentResolverPort,
  GoogleConnectionPlaintext,
  LedgerRepositories,
  NotifierPort,
  ConnectionOperationDescriptor,
  EgressCall,
  EgressPort,
  OperationDescriptor,
  OperationHandlers,
  OperationRecordPlaintext,
  ProviderCtx,
  SecretMetadataPort,
  SecretUsePort,
  SecretsOperationDescriptor,
  SecretsProviderCtx,
} from '../ports.js';
import { credentialGrantBindingHash } from './credentials.js';
import { executeProject, recoverInterruptedExecutions, retryOperation } from './executor.js';

const emptySecretMetadata: SecretMetadataPort & SecretUsePort = {
  findPoolByName: () => Promise.resolve(null),
  findByName: () => Promise.resolve(null),
  findById: () => Promise.resolve(null),
  markUsed: () => Promise.resolve(),
};

const now = '2026-09-22T08:00:00.000Z';
const later = '2026-09-22T08:01:00.000Z';
const connectionId = '00000000-0000-4000-8000-000000000001';
const credentialId = '00000000-0000-4000-8000-000000000002';
const projectId = '00000000-0000-4000-8000-000000000003';
const stringValue = (value: JsonValue | undefined): string => z.string().parse(value);
const patternEngine: ConstraintPatternEngine = {
  compile: ({ regex, flags }) => {
    const compiled = new RegExp(regex, flags);
    return ok({ test: (input) => compiled.test(input) });
  },
};
const nextRandom = (seed: number) => {
  let state = seed >>> 0;
  return () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state / 0x100000000;
  };
};

const pickOne = <Value>(values: readonly Value[], random: () => number): Value => {
  const value = values[Math.floor(random() * values.length)];
  if (value === undefined) throw new Error('empty values');
  return value;
};

const writeMeta = (overrides: { idempotent?: boolean } = {}): ConnectionOperationMeta => ({
  id: 'fixture.write',
  provider: 'fixture',
  version: '1',
  title: 'Write fixture',
  scopes: ['fixture.write'],
  input: z.strictObject({ id: z.string() }),
  constrainable: [{ path: 'id' }],
  idempotent: overrides.idempotent ?? true,
  custody: 'google',
  readOnly: false,
  reversible: true,
  undoReversible: true,
  riskClass: 'medium',
});

const highRiskLabelIds = new Set(['TRASH', 'SPAM']);
const gmailModifyMeta = {
  id: 'gmail.messages.modify',
  provider: 'gmail',
  version: '1',
  title: 'Modify message labels',
  scopes: ['https://www.googleapis.com/auth/gmail.modify'],
  input: z.strictObject({
    id: z.string().min(1),
    addLabelIds: z
      .string()
      .min(1)
      .refine((labelId) => !highRiskLabelIds.has(labelId), {
        message: 'Use gmail.messages.trash for TRASH and SPAM label additions',
      })
      .array()
      .optional(),
    removeLabelIds: z.string().min(1).array().optional(),
  }),
  constrainable: [{ path: 'id' }, { path: 'addLabelIds' }, { path: 'removeLabelIds' }],
  idempotent: true,
  custody: 'google',
  readOnly: false,
  reversible: true,
  undoReversible: true,
  riskClass: 'medium',
} satisfies ConnectionOperationMeta;

type StartExecutionInput = Parameters<LedgerRepositories['operationRecords']['startExecution']>[0];
type StartExecutionResult = ReturnType<LedgerRepositories['operationRecords']['startExecution']>;
type FinishExecutionInput = Parameters<LedgerRepositories['operationRecords']['finishExecution']>[0];
type FailBeforeExecutionInput = Parameters<LedgerRepositories['operationRecords']['failBeforeExecution']>[0];
type InterruptInput = Parameters<LedgerRepositories['operationRecords']['interruptExecuting']>[0];
type CredentialFindResult = ReturnType<LedgerRepositories['credentials']['findById']>;
type ConnectionFindResult = ReturnType<LedgerRepositories['googleConnections']['findById']>;

const credential = (executionMode: Credential['executionMode'] = 'auto'): Credential => ({
  id: credentialId,
  name: 'agent',
  connectionId,
  secretHash: 'hash',
  executionMode,
  grants: [{ operationId: 'fixture.write', constraints: { id: { kind: 'pattern', regex: '.+' } } }],
  expiresAt: null,
  rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1200, googleCallsPerDay: 20000 },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: now,
  lastUsedAt: now,
});

const project = (bound: Pick<Credential, 'executionMode' | 'allowHighRiskAuto'> = credential()): Project => ({
  id: projectId,
  name: 'batch',
  credentialId,
  connectionId,
  status: 'executing',
  note: null,
  createdAt: now,
  submittedAt: now,
  decidedAt: null,
  startedAt: now,
  finishedAt: null,
  expiresAt: later,
  projectHash: 'hash',
  previewedAt: null,
  boundExecutionMode: bound.executionMode,
  boundAllowHighRiskAuto: bound.allowHighRiskAuto,
});

const connection: GoogleConnectionPlaintext = {
  id: connectionId,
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

const record = (id: string, sequence: number, overrides: Partial<OperationRecordPlaintext> = {}): OperationRecordPlaintext => ({
  id,
  projectId,
  sequence,
  operationId: 'fixture.write',
  kind: 'write',
  clientRef: null,
  input: { id },
  inputHash: `hash:${id}`,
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
  ...overrides,
});

const approval = (operationRecordId: string, boundPreStateHash: string | null): Approval => ({
  id: `10000000-0000-4000-8000-${operationRecordId.slice(-12)}`,
  projectId,
  operationRecordId,
  decision: 'approve',
  boundCredentialId: credentialId,
  boundOperationId: 'fixture.write',
  boundInputHash: `hash:${operationRecordId}`,
  boundResourceIds: [operationRecordId],
  boundConstraintsHash:
    'hash:{"credentialId":"00000000-0000-4000-8000-000000000002","grant":{"constraints":{"id":{"kind":"pattern","regex":".+"}},"operationId":"fixture.write"},"operationId":"fixture.write","revokedAt":null}',
  boundRegistryVersion: '1',
  boundPreStateHash,
  allowStale: false,
  nonce: `nonce-${operationRecordId}`,
  expiresAt: later,
  consumedAt: null,
  decidedAt: now,
});

const deps = (options: {
  credential?: Credential;
  boundProject?: Pick<Credential, 'executionMode' | 'allowHighRiskAuto'>;
  descriptors?: readonly OperationDescriptor[];
  secrets?: SecretMetadataPort & SecretUsePort;
  executeResults?: JsonValue[];
  executeErrors?: number;
  lockConflict?: boolean;
  killSwitch?: 'off' | 'agent-writes' | 'all' | 'true';
  outboundCalls?: number;
  containmentResolver?: ContainmentResolverPort | undefined;
  egress?: EgressPort;
} = {}) => {
  const activeCredential = options.credential ?? credential();
  const projects = new Map([[projectId, project(options.boundProject ?? activeCredential)]]);
  const records = new Map<string, OperationRecordPlaintext>();
  const approvals = new Map<string, Approval>();
  const audit: AuditAppendInput[] = [];
  const executeResults = [...(options.executeResults ?? [])];
  const outboundChecks: string[] = [];
  let outboundBudget = options.outboundCalls ?? Number.POSITIVE_INFINITY;
  const providerCalls: string[] = [];
  let remainingExecuteErrors = options.executeErrors ?? 0;
  let idCounter = 0;
  const descriptor = {
    meta: writeMeta(),
    handlers: {
      resourceSelector: (input: { readonly [key: string]: JsonValue }) => [stringValue(input.id)],
      captureState: async (ctx: ProviderCtx, value: { readonly [key: string]: JsonValue }) => {
        const quota = await ctx.quota.consumeOutboundCall();
        if (!quota.ok) return quota;
        providerCalls.push('captureState');
        return ok({ before: stringValue(value.id) });
      },
      execute: async (ctx: ProviderCtx, _input, pre: JsonValue | null) => {
        const quota = await ctx.quota.consumeOutboundCall();
        if (!quota.ok) return quota;
        providerCalls.push('execute');
        if (remainingExecuteErrors > 0) {
          remainingExecuteErrors -= 1;
          return err(providerError('Provider failed'));
        }
        return ok(executeResults.shift() ?? { pre });
      },
      undo: () => Promise.resolve(ok({ undone: true })),
      preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
    },
  } satisfies ConnectionOperationDescriptor;
  return {
    audit,
    approvals,
    outboundChecks,
    providerCalls,
    records,
    projects,
    deps: {
      auditEvents: {
        append: (event: AuditAppendInput) => {
          audit.push(event);
          return Promise.resolve({ ...event, seq: audit.length, payloadHash: 'payload', prevHash: 'prev', hash: 'head' });
        },
        findById: () => Promise.resolve(null),
        list: () => Promise.resolve([]),
        findBySeq: () => Promise.resolve(null),
        verifyChain: () => Promise.resolve(ok({ seq: audit.length, hash: 'head' })),
      },
      approvals: {
        create: (item: Approval) => {
          approvals.set(item.id, item);
          return Promise.resolve(item);
        },
        findById: (id: string) => Promise.resolve(approvals.get(id) ?? null),
        findByOperationRecordId: (operationRecordId: string) =>
          Promise.resolve([...approvals.values()].find((item) => item.operationRecordId === operationRecordId) ?? null),
      },
      clock: { nowIso: () => now },
      egress: options.egress ?? null,
      connections: {
        create: () => Promise.reject(new Error('unused')),
        findById: (id: string | null): ConnectionFindResult => Promise.resolve(id === null ? null : connection),
      },
      credentials: {
        create: () => Promise.reject(new Error('unused')),
        findById: (): CredentialFindResult => Promise.resolve(activeCredential),
        list: () => Promise.resolve([activeCredential]),
        revoke: () => Promise.reject(new Error('unused')),
      },
      hasher: { sha256Hex: (input: string) => `hash:${input}` },
      ids: { nextId: () => `00000000-0000-4000-8000-${String(idCounter++).padStart(12, '0')}` },
      killSwitch: options.killSwitch ?? 'off',
      maxAttempts: 3,
      operationRecords: {
        create: (item: OperationRecordPlaintext) => {
          records.set(item.id, item);
          return Promise.resolve(item);
        },
        createProposed: (item: OperationRecordPlaintext) => {
          records.set(item.id, item);
          return Promise.resolve({ record: item, created: true });
        },
        findById: (id: string) => Promise.resolve(records.get(id) ?? null),
        findByProjectIdAndClientRef: () => Promise.resolve(null),
        listByProjectId: (id: string) => Promise.resolve([...records.values()].filter((item) => item.projectId === id)),
        listExecuting: () => Promise.resolve([...records.values()].filter((item) => item.status === 'executing')),
        listPending: () => Promise.resolve([]),
        storePreview: () => Promise.resolve(null),
        storeResultPreview: () => Promise.resolve(null),
        startExecution: (input: StartExecutionInput): StartExecutionResult => {
          const item = records.get(input.recordId);
          if (item === undefined) return Promise.resolve({ ok: false, reason: 'not_found' } as const);
          if (item.attempts >= input.maxAttempts) return Promise.resolve({ ok: false, reason: 'attempts_exhausted' } as const);
          const started = {
            ...item,
            status: 'executing' as const,
            preState: input.preState,
            preStateHash: input.preStateHash,
            attempts: item.attempts + 1,
            startedAt: input.startedAt,
            error: null,
          };
          records.set(started.id, started);
          return Promise.resolve({ ok: true, record: started, approval: input.approvalId === null ? null : approvals.get(input.approvalId) ?? null } as const);
        },
        finishExecution: (input: FinishExecutionInput) => {
          const item = records.get(input.recordId);
          if (item === undefined) return Promise.resolve(null);
          const finished = input.outcome.ok
            ? { ...item, status: input.successStatus, result: input.outcome.result, error: null, finishedAt: input.finishedAt }
            : { ...item, status: input.failureStatus, result: null, error: input.outcome.error, finishedAt: input.finishedAt };
          records.set(finished.id, finished);
          return Promise.resolve(finished);
        },
        failBeforeExecution: (input: FailBeforeExecutionInput) => {
          const item = records.get(input.recordId);
          if (item === undefined) return Promise.resolve(null);
          const failed = { ...item, status: input.toStatus, error: input.error, finishedAt: input.finishedAt };
          records.set(failed.id, failed);
          return Promise.resolve(failed);
        },
        interruptExecuting: (input: InterruptInput) => {
          const changed = [...records.values()].filter((item) => item.status === input.fromStatus).map((item) => {
            const failed = { ...item, status: input.toStatus, error: input.error, finishedAt: input.nowIso };
            records.set(failed.id, failed);
            return failed;
          });
          return Promise.resolve(changed);
        },
        startUndo: () => Promise.resolve({ ok: false, reason: 'conflict' } as const),
        finishUndo: () => Promise.resolve({ ok: false, reason: 'conflict' } as const),
      },
      patternEngine,
      projects: {
        create: (item: Project) => {
          projects.set(item.id, item);
          return Promise.resolve(item);
        },
        findById: (id: string) => Promise.resolve(projects.get(id) ?? null),
        list: () => Promise.resolve([...projects.values()]),
        listByCredentialId: () => Promise.resolve([...projects.values()]),
        withExecutionLock: async <Output,>(_projectId: string, run: () => Promise<Output>) =>
          options.lockConflict === true ? ({ ok: false, reason: 'conflict' } as const) : ({ ok: true, value: await run() } as const),
        freezeAndSubmit: () => Promise.resolve({ ok: false, reason: 'conflict' } as const),
        approveItems: () => Promise.resolve({ ok: false, reason: 'conflict' } as const),
        updateExecutionStatus: (input: { projectId: string; status: Project['status']; nowIso: string }) => {
          const item = projects.get(input.projectId);
          if (item === undefined) return Promise.resolve(null);
          const updated = { ...item, status: input.status, finishedAt: input.nowIso };
          projects.set(updated.id, updated);
          return Promise.resolve(updated);
        },
        reject: () => Promise.resolve({ ok: false, reason: 'not_found' } as const),
        cancel: () => Promise.resolve({ ok: false, reason: 'not_found' } as const),
        sweepExpired: () => Promise.resolve({ projects: 0, operations: 0 }),
      },
      rateLimits: {
        consumeInboundRequest: (): Promise<Result<void, AppError>> => Promise.resolve(ok(undefined)),
        peekInboundBucket: (): Promise<Result<void, AppError>> => Promise.resolve(ok(undefined)),
        checkOutboundCall: (): Promise<Result<void, AppError>> => {
          outboundChecks.push('outbound');
          if (outboundBudget <= 0) return Promise.resolve(err(rateLimited('Rate limit exceeded')));
          outboundBudget -= 1;
          return Promise.resolve(ok(undefined));
        },
        consumeSecretCall: (input: { credentialId: string; secretId: string }): Promise<Result<void, AppError>> => {
          outboundChecks.push(`secret:${input.credentialId}:${input.secretId}`);
          return Promise.resolve(ok(undefined));
        },
      },
      registry: createOperationRegistry(options.descriptors ?? [descriptor]),
      scopeCoverage: {},
      secrets: options.secrets ?? emptySecretMetadata,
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

describe('executeProject', () => {
  it('refuses stored gmail modify records that add trash labels through the medium-risk path', async () => {
    const gmailCredential = credential('auto');
    const state = deps({
      credential: {
        ...gmailCredential,
        grants: [{ operationId: 'gmail.messages.modify', constraints: { id: { kind: 'pattern', regex: '.+' } } }],
      },
      descriptors: [
        {
          meta: gmailModifyMeta,
          handlers: {
            resourceSelector: () => ['message-1'],
            execute: () => Promise.resolve(ok({})),
            preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
          },
        } satisfies ConnectionOperationDescriptor,
      ],
    });
    const item = record('00000000-0000-4000-8000-000000000201', 1, {
      operationId: 'gmail.messages.modify',
      input: { id: 'message-1', addLabelIds: ['TRASH'] },
    });
    state.records.set(item.id, item);

    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({ ok: true, value: { project: { status: 'failed' } } });
    expect(state.records.get(item.id)).toMatchObject({ status: 'failed', error: { code: 'validation' } });
  });

  it('captures state, persists results and updates the project status', async () => {
    const state = deps({ executeResults: [{ done: true }] });
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);

    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({
      ok: true,
      value: { project: { status: 'executed' } },
    });
    expect(state.records.get(item.id)).toMatchObject({
      status: 'executed',
      preState: { before: item.id },
      preStateHash: `hash:{"before":"${item.id}"}`,
      result: { done: true },
      attempts: 1,
    });
  });

  it('passes exactly the persisted pre-state into the execute handler', async () => {
    const state = deps();
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);

    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({ ok: true });

    expect(state.records.get(item.id)).toMatchObject({
      status: 'executed',
      preState: { before: item.id },
      result: { pre: { before: item.id } },
    });
  });

  it('continues past failed items and makes partially_failed reachable', async () => {
    const state = deps({ executeErrors: 1 });
    const first = record('00000000-0000-4000-8000-000000000101', 1);
    const second = record('00000000-0000-4000-8000-000000000102', 2);
    state.records.set(first.id, first);
    state.records.set(second.id, second);

    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({
      ok: true,
      value: { project: { status: 'partially_failed' } },
    });
    expect(state.records.get(first.id)?.status).toBe('failed');
    expect(state.records.get(second.id)?.status).toBe('executed');
  });

  it('enqueues an execution-failed notification after the terminal status update, and none on success', async () => {
    const events: NotificationEvent[] = [];
    const notifier: NotifierPort = {
      enabled: true,
      enqueue: (event) => {
        events.push(event);
        return Promise.resolve({ deliveryId: '00000000-0000-4000-8000-0000000000f1' });
      },
      lastDeliveryFailed: () => Promise.resolve(false),
    };
    const failing = deps({ executeErrors: 1 });
    const first = record('00000000-0000-4000-8000-000000000101', 1);
    const second = record('00000000-0000-4000-8000-000000000102', 2);
    failing.records.set(first.id, first);
    failing.records.set(second.id, second);
    await expect(executeProject({ ...failing.deps, notifier }, projectId)).resolves.toMatchObject({ ok: true });
    expect(events).toEqual([
      {
        event: 'project.execution_failed',
        projectId,
        connectionId,
        counts: { items: 2, awaitingApproval: 0, failed: 1 },
        status: 'partially_failed',
      },
    ]);

    const succeeding = deps();
    const item = record('00000000-0000-4000-8000-000000000103', 1);
    succeeding.records.set(item.id, item);
    await expect(executeProject({ ...succeeding.deps, notifier }, projectId)).resolves.toMatchObject({ ok: true });
    expect(events).toHaveLength(1);
  });

  it('returns conflict when the project execution lock is already held', async () => {
    const state = deps({ lockConflict: true });
    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict' },
    });
  });

  it('fails stale approved targets before calling the handler', async () => {
    const state = deps({ credential: credential('approval') });
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);
    state.approvals.set('10000000-0000-4000-8000-000000000101', approval(item.id, 'hash:stale'));

    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({
      ok: true,
      value: { project: { status: 'failed' } },
    });
    expect(state.records.get(item.id)).toMatchObject({
      status: 'failed',
      error: { code: 'stale_target' },
      attempts: 0,
    });
  });

  it('executes an approved item whose captured pre-state still matches the approval anchor', async () => {
    const state = deps({ credential: credential('approval'), executeResults: [{ applied: true }] });
    const item = record('00000000-0000-4000-8000-000000000102', 1);
    state.records.set(item.id, item);
    state.approvals.set(
      '10000000-0000-4000-8000-000000000102',
      approval(item.id, `hash:{"before":"${item.id}"}`),
    );

    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({
      ok: true,
      value: { project: { status: 'executed' } },
    });
    expect(state.records.get(item.id)).toMatchObject({
      status: 'executed',
      result: { applied: true },
      preStateHash: `hash:{"before":"${item.id}"}`,
    });
  });

  it('executes only generated writes whose final pre-call chain remains under a root', async () => {
    for (const seed of Array.from({ length: 12 }, (_value, index) => index + 1)) {
      const random = nextRandom(seed);
      const root = `root-${seed}`;
      const outside = `outside-${seed}`;
      const insideFolders = [`inside-${seed}-a`, `inside-${seed}-b`, `inside-${seed}-c`];
      const outsideFolders = [`outside-${seed}-a`, `outside-${seed}-b`];
      const leaves = Array.from({ length: 5 }, (_value, index) => `leaf-${seed}-${index}`);
      const parents = new Map<string, string | null>([
        [root, null],
        [outside, null],
        [insideFolders[0] ?? '', root],
        [insideFolders[1] ?? '', insideFolders[0] ?? root],
        [insideFolders[2] ?? '', pickOne([root, insideFolders[0] ?? root], random)],
        [outsideFolders[0] ?? '', outside],
        [outsideFolders[1] ?? '', outsideFolders[0] ?? outside],
      ]);
      for (const leaf of leaves) {
        parents.set(leaf, pickOne(insideFolders, random));
      }
      parents.set(leaves[1] ?? '', pickOne(outsideFolders, random));
      parents.set(insideFolders[1] ?? '', pickOne(outsideFolders, random));
      parents.set(leaves[3] ?? '', pickOne([root, insideFolders[2] ?? root], random));
      const executed: string[] = [];
      const finalChain = (id: string): readonly string[] => {
        const ids: string[] = [];
        const seen = new Set<string>();
        let current: string | null = id;
        while (current !== null && !seen.has(current)) {
          ids.push(current);
          seen.add(current);
          current = parents.get(current) ?? null;
        }
        return ids;
      };
      const finallyContained = new Set(leaves.filter((leaf) => finalChain(leaf).includes(root)));
      const containedMeta = {
        ...writeMeta(),
        input: z.strictObject({ id: z.string() }),
        constrainable: [
          {
            path: 'id',
            containment: { relation: 'fixture.parents', self: 'allowed', required: true },
          },
        ],
      } satisfies ConnectionOperationMeta;
      const containedDescriptor = {
        meta: containedMeta,
        handlers: {
          resourceSelector: (input: { readonly [key: string]: JsonValue }) => [stringValue(input.id)],
          captureState: (_ctx: ProviderCtx, input: { readonly [key: string]: JsonValue }) =>
            Promise.resolve(ok({ id: stringValue(input.id), parent: parents.get(stringValue(input.id)) ?? null })),
          execute: (_ctx: ProviderCtx, input: { readonly [key: string]: JsonValue }) => {
            executed.push(stringValue(input.id));
            return Promise.resolve(ok({ executed: stringValue(input.id) }));
          },
          undo: () => Promise.resolve(ok({ undone: true })),
          preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
        },
      } satisfies ConnectionOperationDescriptor;
      const containedCredential = credential('approval');
      const grant = {
        operationId: 'fixture.write',
        constraints: { id: { kind: 'within', roots: [root], allowShared: false, required: true } },
      } satisfies Credential['grants'][number];
      const state = deps({
        credential: { ...containedCredential, grants: [grant] },
        descriptors: [containedDescriptor],
      });
      const resolver: ContainmentResolverPort = {
        seedFromPre: (_relation, pre, obligation) => {
          const parsed = z.strictObject({ id: z.string(), parent: z.string().nullable() }).safeParse(pre);
          if (!parsed.success || parsed.data.id !== obligation.value) return null;
          return parsed.data;
        },
        chain: (_ctx, _relation, id, _memo, _nowIso, seededLeaf) => {
          const ids: string[] = [];
          const seeded = z.strictObject({ id: z.string(), parent: z.string().nullable() }).safeParse(seededLeaf);
          let current: string | null = id;
          if (seeded.success && seeded.data.id === id) {
            ids.push(seeded.data.id);
            current = seeded.data.parent;
          }
          while (current !== null) {
            ids.push(current);
            current = parents.get(current) ?? null;
          }
          return Promise.resolve(ok({ kind: 'resolved', ids, sharedHop: null }));
        },
      };
      const hash = credentialGrantBindingHash({ ...containedCredential, grants: [grant] }, 'fixture.write', state.deps.hasher);
      if (!hash.ok) throw new Error(hash.error.message);
      state.deps.containmentResolver = resolver;
      for (const [index, leaf] of leaves.entries()) {
        const item = record(leaf, index + 1);
        state.records.set(item.id, item);
        state.approvals.set(`approval-${seed}-${index}`, {
          ...approval(item.id, 'hash:stale'),
          id: `approval-${seed}-${index}`,
          boundConstraintsHash: hash.value,
          allowStale: true,
        });
      }

      await executeProject(state.deps, projectId);

      const expectedExecuted = [...finallyContained].sort();
      expect(executed.sort()).toEqual(expectedExecuted);
      expect(expectedExecuted.length).toBeGreaterThan(0);
      for (const leaf of leaves) {
        expect(state.records.get(leaf)).toMatchObject(
          finallyContained.has(leaf)
            ? { status: 'executed', error: null }
            : { status: 'failed', error: { code: 'stale_target', details: { reason: 'containment_changed' } } },
        );
      }
    }
  });

  it('fails constrained writes before execution when no containment resolver is configured', async () => {
    const containedMeta = {
      ...writeMeta(),
      constrainable: [
        {
          path: 'id',
          containment: { relation: 'fixture.parents', self: 'allowed', required: true },
        },
      ],
    } satisfies ConnectionOperationMeta;
    const activeCredential = {
      ...credential('approval'),
      grants: [{ operationId: 'fixture.write', constraints: { id: { kind: 'within', roots: ['root'], allowShared: false, required: true } } }],
    } satisfies Credential;
    const state = deps({
      credential: activeCredential,
      descriptors: [{
        meta: containedMeta,
        handlers: {
          resourceSelector: (input: { readonly [key: string]: JsonValue }) => [stringValue(input.id)],
          captureState: (_ctx: ProviderCtx, input: { readonly [key: string]: JsonValue }) =>
            Promise.resolve(ok({ id: stringValue(input.id), parent: 'root' })),
          execute: () => Promise.resolve(ok({ unreachable: true })),
          undo: () => Promise.resolve(ok({ undone: true })),
          preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
        },
      } satisfies ConnectionOperationDescriptor],
    });
    const item = record('missing-resolver-leaf', 1);
    const hash = credentialGrantBindingHash(activeCredential, item.operationId, state.deps.hasher);
    if (!hash.ok) throw new Error(hash.error.message);
    state.records.set(item.id, item);
    state.approvals.set('missing-resolver-approval', {
      ...approval(item.id, 'hash:stale'),
      id: 'missing-resolver-approval',
      boundConstraintsHash: hash.value,
      allowStale: true,
    });

    await executeProject(state.deps, projectId);

    expect(state.records.get(item.id)).toMatchObject({
      status: 'failed',
      attempts: 0,
      error: { code: 'stale_target', details: { reason: 'containment_changed' } },
    });
  });

  it('covers execution denial and edge branches', async () => {
    const expired = deps();
    const expiredRecord = record('00000000-0000-4000-8000-000000000111', 1);
    expired.records.set(expiredRecord.id, expiredRecord);
    const expiredProject = expired.projects.get(projectId);
    if (expiredProject === undefined) throw new Error('expected project');
    expired.projects.set(projectId, { ...expiredProject, expiresAt: '2026-09-22T07:59:59.999Z' });
    await expect(executeProject(expired.deps, projectId)).resolves.toMatchObject({
      ok: true,
      value: { project: { status: 'expired' } },
    });
    expect(expired.records.get(expiredRecord.id)).toMatchObject({ status: 'expired', error: { code: 'conflict' } });

    const captureFails = {
      meta: writeMeta(),
      handlers: {
        resourceSelector: (input: { readonly [key: string]: JsonValue }) => [stringValue(input.id)],
        captureState: async (ctx) => {
          const quota = await ctx.quota.consumeOutboundCall();
          return quota.ok ? err(providerError('Capture failed')) : quota;
        },
        execute: () => Promise.resolve(ok({ unreachable: true })),
        undo: () => Promise.resolve(ok({ undone: true })),
        preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
      },
    } satisfies ConnectionOperationDescriptor;
    const capture = deps({ descriptors: [captureFails] });
    const captureRecord = record('00000000-0000-4000-8000-000000000112', 1);
    capture.records.set(captureRecord.id, captureRecord);
    await executeProject(capture.deps, projectId);
    expect(capture.records.get(captureRecord.id)).toMatchObject({ status: 'failed', error: { code: 'provider_error' } });

    const missingApproval = deps({ credential: credential('approval') });
    const approvalRecord = record('00000000-0000-4000-8000-000000000113', 1);
    missingApproval.records.set(approvalRecord.id, approvalRecord);
    await executeProject(missingApproval.deps, projectId);
    expect(missingApproval.records.get(approvalRecord.id)).toMatchObject({ status: 'failed', error: { code: 'approval_invalid' } });

    const allowStale = deps({ credential: credential('approval'), executeResults: [{ allowed: true }] });
    const staleRecord = record('00000000-0000-4000-8000-000000000114', 1);
    const staleApproval = { ...approval(staleRecord.id, 'hash:stale'), allowStale: true };
    allowStale.records.set(staleRecord.id, staleRecord);
    allowStale.approvals.set(staleApproval.id, staleApproval);
    await executeProject(allowStale.deps, projectId);
    expect(allowStale.records.get(staleRecord.id)).toMatchObject({ status: 'executed', result: { allowed: true } });

    const outbound = deps();
    const outboundRecord = record('00000000-0000-4000-8000-000000000115', 1);
    outbound.records.set(outboundRecord.id, outboundRecord);
    outbound.deps.rateLimits.checkOutboundCall = () => Promise.resolve(err(rateLimited()));
    await executeProject(outbound.deps, projectId);
    expect(outbound.records.get(outboundRecord.id)).toMatchObject({ status: 'failed', error: { code: 'rate_limited' } });

    const executeOutbound = deps();
    const executeOutboundRecord = record('00000000-0000-4000-8000-000000000120', 1);
    let outboundChecks = 0;
    executeOutbound.records.set(executeOutboundRecord.id, executeOutboundRecord);
    executeOutbound.deps.rateLimits.checkOutboundCall = () => {
      outboundChecks += 1;
      return Promise.resolve(outboundChecks === 1 ? ok(undefined) : err(rateLimited()));
    };
    await executeProject(executeOutbound.deps, projectId);
    expect(executeOutbound.records.get(executeOutboundRecord.id)).toMatchObject({
      status: 'failed',
      error: { code: 'rate_limited' },
    });

    const noCapture = {
      meta: writeMeta(),
      handlers: {
        resourceSelector: (input: { readonly [key: string]: JsonValue }) => [stringValue(input.id)],
        execute: async (ctx) => {
          const quota = await ctx.quota.consumeOutboundCall();
          return quota.ok ? ok({ noCapture: true }) : quota;
        },
        undo: () => Promise.resolve(ok({ undone: true })),
        preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
      },
    } satisfies ConnectionOperationDescriptor;
    const noCaptureState = deps({ descriptors: [noCapture] });
    const noCaptureRecord = record('00000000-0000-4000-8000-000000000116', 1);
    noCaptureState.records.set(noCaptureRecord.id, noCaptureRecord);
    await executeProject(noCaptureState.deps, projectId);
    expect(noCaptureState.records.get(noCaptureRecord.id)).toMatchObject({
      status: 'executed',
      preState: null,
      preStateHash: null,
    });

    const revoked = deps({ credential: credential('auto') });
    const revokedRecord = record('00000000-0000-4000-8000-000000000117', 1);
    const revokedCredential = { ...credential('auto'), revokedAt: now };
    revoked.records.set(revokedRecord.id, revokedRecord);
    revoked.deps.credentials.findById = () => Promise.resolve(revokedCredential);
    await executeProject(revoked.deps, projectId);
    expect(revoked.records.get(revokedRecord.id)).toMatchObject({ status: 'failed', error: { code: 'credential_expired' } });

    const missingScope = deps();
    const missingScopeRecord = record('00000000-0000-4000-8000-000000000118', 1);
    missingScope.records.set(missingScopeRecord.id, missingScopeRecord);
    missingScope.deps.connections.findById = () => Promise.resolve({ ...connection, grantedScopes: [] });
    await executeProject(missingScope.deps, projectId);
    expect(missingScope.records.get(missingScopeRecord.id)).toMatchObject({ status: 'failed', error: { code: 'scope_missing' } });

    const killSwitch = deps({ killSwitch: 'agent-writes' });
    const killSwitchRecord = record('00000000-0000-4000-8000-000000000119', 1);
    killSwitch.records.set(killSwitchRecord.id, killSwitchRecord);
    await executeProject(killSwitch.deps, projectId);
    expect(killSwitch.records.get(killSwitchRecord.id)).toMatchObject({
      status: 'failed',
      error: { code: 'forbidden', message: 'Agent writes are disabled' },
    });

    const alias = deps({ killSwitch: 'true' });
    const aliasRecord = record('00000000-0000-4000-8000-000000000120', 1);
    alias.records.set(aliasRecord.id, aliasRecord);
    await executeProject(alias.deps, projectId);
    expect(alias.records.get(aliasRecord.id)).toMatchObject({
      status: 'failed',
      error: { code: 'forbidden', message: 'Agent writes are disabled' },
    });
  });

  it('recovers interrupted rows at boot and only retries non-idempotent descriptors after confirmation', async () => {
    const nonIdempotent = {
      meta: writeMeta({ idempotent: false }),
      handlers: {
        resourceSelector: (input: { readonly [key: string]: JsonValue }) => [stringValue(input.id)],
        captureState: (_ctx: unknown, input: { readonly [key: string]: JsonValue }) => Promise.resolve(ok({ before: stringValue(input.id) })),
        execute: () => Promise.resolve(ok({ retried: true })),
        undo: () => Promise.resolve(ok({ undone: true })),
        preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
      },
    } satisfies ConnectionOperationDescriptor;
    const state = deps({ descriptors: [nonIdempotent] });
    const item = record('00000000-0000-4000-8000-000000000101', 1, {
      status: 'executing',
      preState: { before: 'x' },
      preStateHash: 'hash:x',
      attempts: 1,
    });
    state.records.set(item.id, item);

    await expect(recoverInterruptedExecutions(state.deps)).resolves.toMatchObject({ ok: true });
    expect(state.records.get(item.id)).toMatchObject({ status: 'failed', error: { code: 'interrupted' } });
    await expect(retryOperation(state.deps, { actor: { kind: 'owner', authId: null } }, item.id, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict' },
    });
    await expect(
      retryOperation(state.deps, { actor: { kind: 'owner', authId: null } }, item.id, { confirmedOutcome: true }),
    ).resolves.toMatchObject({
      ok: true,
      value: { status: 'executed', result: { retried: true } },
    });
  });

  it('covers executor policy and persistence edge branches', async () => {
    const missingCredential = deps();
    const missingCredentialRecord = record('00000000-0000-4000-8000-000000000201', 1);
    missingCredential.records.set(missingCredentialRecord.id, missingCredentialRecord);
    missingCredential.deps.credentials.findById = () => Promise.resolve(null);
    await executeProject(missingCredential.deps, projectId);
    expect(missingCredential.records.get(missingCredentialRecord.id)).toMatchObject({ error: { code: 'not_found' } });

    const expiredCredential = deps();
    const expiredCredentialRecord = record('00000000-0000-4000-8000-000000000202', 1);
    expiredCredential.records.set(expiredCredentialRecord.id, expiredCredentialRecord);
    expiredCredential.deps.credentials.findById = () => Promise.resolve({ ...credential(), expiresAt: now });
    await executeProject(expiredCredential.deps, projectId);
    expect(expiredCredential.records.get(expiredCredentialRecord.id)).toMatchObject({ error: { code: 'credential_expired' } });

    const inbound = deps();
    const inboundRecord = record('00000000-0000-4000-8000-000000000203', 1);
    inbound.records.set(inboundRecord.id, inboundRecord);
    inbound.deps.rateLimits.peekInboundBucket = () => Promise.resolve(err(rateLimited()));
    await executeProject(inbound.deps, projectId);
    expect(inbound.records.get(inboundRecord.id)).toMatchObject({ error: { code: 'rate_limited' } });

    const missingDescriptor = deps();
    const missingDescriptorRecord = record('00000000-0000-4000-8000-000000000204', 1, { operationId: 'fixture.missing' });
    missingDescriptor.records.set(missingDescriptorRecord.id, missingDescriptorRecord);
    await executeProject(missingDescriptor.deps, projectId);
    expect(missingDescriptor.records.get(missingDescriptorRecord.id)).toMatchObject({ error: { code: 'not_found' } });

    const missingGrant = deps({ credential: { ...credential(), grants: [] } });
    const missingGrantRecord = record('00000000-0000-4000-8000-000000000205', 1);
    missingGrant.records.set(missingGrantRecord.id, missingGrantRecord);
    await executeProject(missingGrant.deps, projectId);
    expect(missingGrant.records.get(missingGrantRecord.id)).toMatchObject({ error: { code: 'forbidden' } });

    const invalidInput = deps();
    const invalidInputRecord = record('00000000-0000-4000-8000-000000000206', 1, { input: { id: 1 } });
    invalidInput.records.set(invalidInputRecord.id, invalidInputRecord);
    await executeProject(invalidInput.deps, projectId);
    expect(invalidInput.records.get(invalidInputRecord.id)).toMatchObject({ error: { code: 'validation' } });

    const constrained = deps({ credential: { ...credential(), grants: [{ operationId: 'fixture.write', constraints: { id: { kind: 'exact', value: 'allowed' } } }] } });
    const constrainedRecord = record('00000000-0000-4000-8000-000000000207', 1);
    constrained.records.set(constrainedRecord.id, constrainedRecord);
    await executeProject(constrained.deps, projectId);
    expect(constrained.records.get(constrainedRecord.id)).toMatchObject({ error: { code: 'constraint_violation' } });

    const missingConnection = deps();
    const missingConnectionRecord = record('00000000-0000-4000-8000-000000000208', 1);
    missingConnection.records.set(missingConnectionRecord.id, missingConnectionRecord);
    missingConnection.deps.connections.findById = () => Promise.resolve(null);
    await executeProject(missingConnection.deps, projectId);
    expect(missingConnection.records.get(missingConnectionRecord.id)).toMatchObject({ error: { code: 'not_found' } });

    const inactiveConnection = deps();
    const inactiveConnectionRecord = record('00000000-0000-4000-8000-000000000209', 1);
    inactiveConnection.records.set(inactiveConnectionRecord.id, inactiveConnectionRecord);
    inactiveConnection.deps.connections.findById = () => Promise.resolve({ ...connection, status: 'needs_reconnect' });
    await executeProject(inactiveConnection.deps, projectId);
    expect(inactiveConnection.records.get(inactiveConnectionRecord.id)).toMatchObject({ error: { code: 'reauth_required' } });

    const invalidApproval = deps({ credential: credential('approval') });
    const invalidApprovalRecord = record('00000000-0000-4000-8000-000000000210', 1);
    invalidApproval.records.set(invalidApprovalRecord.id, invalidApprovalRecord);
    invalidApproval.approvals.set('10000000-0000-4000-8000-000000000210', { ...approval(invalidApprovalRecord.id, null), boundInputHash: 'wrong' });
    await executeProject(invalidApproval.deps, projectId);
    expect(invalidApproval.records.get(invalidApprovalRecord.id)).toMatchObject({ error: { code: 'approval_invalid' } });

    const startFails = deps();
    const startFailsRecord = record('00000000-0000-4000-8000-000000000211', 1);
    startFails.records.set(startFailsRecord.id, startFailsRecord);
    startFails.deps.operationRecords.startExecution = () => Promise.resolve({ ok: false, reason: 'conflict' } as const);
    await expect(executeProject(startFails.deps, projectId)).resolves.toMatchObject({
      ok: true,
      value: { project: { status: 'failed' } },
    });
    expect(startFails.records.get(startFailsRecord.id)).toMatchObject({ status: 'failed', error: { code: 'conflict' } });

    const failBeforeMissing = deps();
    const failBeforeMissingRecord = record('00000000-0000-4000-8000-000000000221', 1, { operationId: 'fixture.missing' });
    failBeforeMissing.records.set(failBeforeMissingRecord.id, failBeforeMissingRecord);
    failBeforeMissing.deps.operationRecords.failBeforeExecution = () => Promise.resolve(null);
    await expect(executeProject(failBeforeMissing.deps, projectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const finishMissing = deps();
    const finishMissingRecord = record('00000000-0000-4000-8000-000000000212', 1);
    finishMissing.records.set(finishMissingRecord.id, finishMissingRecord);
    finishMissing.deps.operationRecords.finishExecution = () => Promise.resolve(null);
    await expect(executeProject(finishMissing.deps, projectId)).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });

    const missingProjectRun = deps();
    missingProjectRun.projects.delete(projectId);
    await expect(executeProject(missingProjectRun.deps, projectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const refreshProjectMissing = deps();
    const refreshProjectMissingRecord = record('00000000-0000-4000-8000-000000000222', 1);
    refreshProjectMissing.records.set(refreshProjectMissingRecord.id, refreshProjectMissingRecord);
    refreshProjectMissing.deps.projects.updateExecutionStatus = () => Promise.resolve(null);
    await expect(executeProject(refreshProjectMissing.deps, projectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const skippedCurrent = deps();
    const missingCurrentRecord = record('00000000-0000-4000-8000-000000000218', 1);
    const rejectedCurrentRecord = record('00000000-0000-4000-8000-000000000219', 2);
    skippedCurrent.records.set(missingCurrentRecord.id, missingCurrentRecord);
    skippedCurrent.records.set(rejectedCurrentRecord.id, rejectedCurrentRecord);
    skippedCurrent.deps.operationRecords.findById = (id: string) =>
      Promise.resolve(
        id === missingCurrentRecord.id
          ? null
          : ({ ...rejectedCurrentRecord, status: 'rejected' as const }),
      );
    await expect(executeProject(skippedCurrent.deps, projectId)).resolves.toMatchObject({
      ok: true,
      value: { project: { status: 'approved' } },
    });

    const retryMissing = deps();
    await expect(retryOperation(retryMissing.deps, { actor: { kind: 'owner', authId: null } }, '00000000-0000-4000-8000-000000000404', {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    const retryConflict = deps();
    const retryConflictRecord = record('00000000-0000-4000-8000-000000000213', 1, { status: 'executed' });
    retryConflict.records.set(retryConflictRecord.id, retryConflictRecord);
    await expect(retryOperation(retryConflict.deps, { actor: { kind: 'owner', authId: null } }, retryConflictRecord.id, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict' },
    });

    await expect(retryOperation(retryConflict.deps, { actor: { kind: 'agent', credential: credential() } }, retryConflictRecord.id, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });

    const retryDescriptorMissing = deps();
    const retryDescriptorMissingRecord = record('00000000-0000-4000-8000-000000000215', 1, {
      status: 'failed',
      operationId: 'fixture.missing',
    });
    retryDescriptorMissing.records.set(retryDescriptorMissingRecord.id, retryDescriptorMissingRecord);
    await expect(retryOperation(retryDescriptorMissing.deps, { actor: { kind: 'owner', authId: null } }, retryDescriptorMissingRecord.id, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const retryProjectMissing = deps();
    const retryProjectMissingRecord = record('00000000-0000-4000-8000-000000000216', 1, { status: 'failed' });
    retryProjectMissing.records.set(retryProjectMissingRecord.id, retryProjectMissingRecord);
    retryProjectMissing.projects.delete(projectId);
    await expect(retryOperation(retryProjectMissing.deps, { actor: { kind: 'owner', authId: null } }, retryProjectMissingRecord.id, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const retryRefreshMissing = deps();
    const retryRefreshMissingRecord = record('00000000-0000-4000-8000-000000000217', 1, { status: 'failed' });
    retryRefreshMissing.records.set(retryRefreshMissingRecord.id, retryRefreshMissingRecord);
    let retryFindCount = 0;
    retryRefreshMissing.deps.operationRecords.findById = (id: string) => {
      retryFindCount += 1;
      return Promise.resolve(retryFindCount > 1 ? null : retryRefreshMissing.records.get(id) ?? null);
    };
    await expect(retryOperation(retryRefreshMissing.deps, { actor: { kind: 'owner', authId: null } }, retryRefreshMissingRecord.id, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const retryExecutionFails = deps({ executeErrors: 1 });
    const retryExecutionFailsRecord = record('00000000-0000-4000-8000-000000000220', 1, { status: 'failed' });
    retryExecutionFails.records.set(retryExecutionFailsRecord.id, retryExecutionFailsRecord);
    Object.assign(retryExecutionFails.deps, { containmentMemoSeconds: undefined });
    retryExecutionFails.deps.operationRecords.startExecution = () => Promise.resolve({ ok: false, reason: 'conflict' } as const);
    await expect(retryOperation(retryExecutionFails.deps, { actor: { kind: 'owner', authId: null } }, retryExecutionFailsRecord.id, {})).resolves.toMatchObject({
      ok: true,
      value: { status: 'failed', error: { code: 'conflict' } },
    });

    const recoveredMissingProject = deps();
    const orphan = record('00000000-0000-4000-8000-000000000214', 1, { status: 'executing', projectId: null });
    recoveredMissingProject.records.set(orphan.id, orphan);
    await expect(recoverInterruptedExecutions(recoveredMissingProject.deps)).resolves.toMatchObject({ ok: true });
  });
});

const noCaptureDescriptor: ConnectionOperationDescriptor = {
  meta: {
    id: 'fixture.write',
    provider: 'fixture',
    version: '1',
    title: 'Send fixture',
    scopes: ['fixture.write'],
    input: z.strictObject({ id: z.string() }),
    constrainable: [{ path: 'id' }],
    idempotent: false,
    custody: 'google',
    readOnly: false,
    reversible: false,
    riskClass: 'irreversible',
  },
  handlers: {
    resourceSelector: () => [],
    execute: async (ctx) => {
      const quota = await ctx.quota.consumeOutboundCall();
      return quota.ok ? ok({ sent: true }) : quota;
    },
    preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
  },
};

describe('executor secrets custody', () => {
  const secretCallMeta = {
    ...writeMeta(),
    id: 'outbound.call',
    provider: 'outbound',
    scopes: [],
    input: z.strictObject({ id: z.string() }),
    custody: 'secrets',
  } satisfies SecretsOperationMeta;
  const secretsGrant = { operationId: 'outbound.call', constraints: { id: { kind: 'pattern', regex: '.+' } } } as const;
  const connectionLess = (): Credential => ({ ...credential('auto'), connectionId: null, grants: [secretsGrant] });
  const seen: string[][] = [];
  const secretsHandlers: OperationHandlers<SecretsProviderCtx> = {
    resourceSelector: (input: { readonly [key: string]: JsonValue }) => [stringValue(input.id)],
    captureState: (ctx: SecretsProviderCtx) => {
      seen.push(Object.keys(ctx).sort());
      return Promise.resolve(ok({ anchor: true }));
    },
    execute: async (ctx: SecretsProviderCtx) => {
      seen.push(Object.keys(ctx).sort());
      const quota = await ctx.quota.consumeSecretCall({ id: 'secret-1', rateLimit: { callsPerMinute: 1, callsPerDay: 1 } });
      return quota.ok ? ok({ called: true }) : quota;
    },
    preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
    previewResult: (ctx: SecretsProviderCtx) => {
      seen.push(Object.keys(ctx).sort());
      return Promise.resolve(ok({ block: { kind: 'count', label: 'Result', value: 1 }, untrusted: [] }));
    },
  };
  const secretsItem = () => record('00000000-0000-4000-8000-000000000501', 1, { operationId: 'outbound.call' });

  it('runs a connection-less project through the secrets context without a connection lookup', async () => {
    seen.length = 0;
    const state = deps({ credential: connectionLess(), descriptors: [{ meta: secretCallMeta, handlers: secretsCustodyHandlers(secretsHandlers) }] });
    const lookups: (string | null)[] = [];
    state.deps.connections.findById = (id: string | null): ConnectionFindResult => {
      lookups.push(id);
      return Promise.resolve(connection);
    };
    const stored = state.projects.get(projectId);
    if (stored === undefined) throw new Error('missing project');
    state.projects.set(projectId, { ...stored, connectionId: null });
    const item = secretsItem();
    state.records.set(item.id, item);

    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({ ok: true, value: { project: { status: 'executed' } } });

    expect(state.records.get(item.id)).toMatchObject({ status: 'executed', result: { called: true } });
    expect(seen).toEqual([
      ['audit', 'egress', 'executionMode', 'quota', 'secrets'],
      ['audit', 'egress', 'executionMode', 'quota', 'secrets'],
      ['audit', 'egress', 'executionMode', 'quota', 'secrets'],
    ]);
    expect(state.outboundChecks).toEqual([`secret:${connectionLess().id}:secret-1`]);
    expect(lookups).toEqual([]);
  });

  it('hands the composed egress to the handler and records one http.call per send', async () => {
    const outboundSecretId = '00000000-0000-4000-8000-0000000000e1';
    const sent: string[] = [];
    const egress: EgressPort = {
      send: (_prepared, target) => {
        sent.push(target.secretId);
        const call: EgressCall = {
          outcome: err(providerError('The host name did not resolve', { reason: 'dns_failed', requestSent: false })),
          record: { secretId: target.secretId, secret: null, request: null, response: null, egress: null, requestSent: false },
        };
        return Promise.resolve(call);
      },
    };
    const calling: OperationHandlers<SecretsProviderCtx> = {
      ...secretsHandlers,
      execute: async (ctx: SecretsProviderCtx) => {
        const call = await ctx.egress.send(
          { configVersion: 1, method: 'GET', scheme: 'https', host: 'api.example.com', port: 443, path: '/v1', query: [], headers: [], body: null },
          { secretId: outboundSecretId },
        );
        return call.outcome.ok ? ok({ called: true }) : call.outcome;
      },
    };
    const state = deps({ credential: connectionLess(), egress, descriptors: [{ meta: secretCallMeta, handlers: secretsCustodyHandlers(calling) }] });
    const stored = state.projects.get(projectId);
    if (stored === undefined) throw new Error('missing project');
    state.projects.set(projectId, { ...stored, connectionId: null });
    const item = secretsItem();
    state.records.set(item.id, item);

    await executeProject(state.deps, projectId);

    expect(sent).toEqual([outboundSecretId]);
    expect(state.records.get(item.id)).toMatchObject({ error: { code: 'provider_error', details: { reason: 'dns_failed' } } });
    const httpCalls = state.audit.filter((event) => event.action === 'http.call');
    expect(httpCalls).toHaveLength(1);
    expect(httpCalls[0]).toMatchObject({
      subject: { secretId: outboundSecretId, operationRecordId: item.id },
      callKind: 'execute',
      payload: { secretId: outboundSecretId, requestSent: false },
    });
  });

  it('fails a secrets item queued under a credential that holds a connection', async () => {
    const state = deps({
      credential: { ...credential('auto'), grants: [secretsGrant] },
      descriptors: [{ meta: secretCallMeta, handlers: secretsCustodyHandlers(secretsHandlers) }],
    });
    const item = secretsItem();
    state.records.set(item.id, item);

    await executeProject(state.deps, projectId);

    expect(state.records.get(item.id)).toMatchObject({ status: 'failed', attempts: 0, error: { code: 'forbidden', details: { reason: 'custody_mismatch' } } });
  });

  it('fails a secrets item whose handlers were never guarded for secrets custody', async () => {
    const state = deps({ credential: connectionLess(), descriptors: [
        {
          meta: secretCallMeta,
          handlers: {
            resourceSelector: () => ['unguarded'],
            execute: () => Promise.resolve(ok({})),
            preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
          },
        } satisfies SecretsOperationDescriptor,
      ],
    });
    const item = secretsItem();
    state.records.set(item.id, item);

    await executeProject(state.deps, projectId);

    expect(state.records.get(item.id)).toMatchObject({ status: 'failed', error: { code: 'forbidden', details: { reason: 'custody_mismatch' } } });
  });

  it('never hands a secrets item a connection context for containment', async () => {
    const containedMeta = {
      ...secretCallMeta,
      constrainable: [{ path: 'id', containment: { relation: 'fixture.parents', self: 'allowed', required: true } }],
    } satisfies SecretsOperationMeta;
    const state = deps({
      credential: { ...connectionLess(), grants: [{ operationId: 'outbound.call', constraints: { id: { kind: 'within', roots: ['root'], allowShared: false, required: true } } }] },
      descriptors: [{ meta: containedMeta, handlers: secretsCustodyHandlers(secretsHandlers) }],
      containmentResolver: { chain: () => Promise.resolve(ok({ kind: 'resolved', ids: ['leaf', 'root'], sharedHop: null })) },
    });
    const item = secretsItem();
    state.records.set(item.id, item);

    await executeProject(state.deps, projectId);

    expect(state.records.get(item.id)).toMatchObject({ status: 'failed', attempts: 0, error: { code: 'forbidden', details: { reason: 'custody_mismatch' } } });
  });
});

describe('executor outbound accounting', () => {
  it('spends one outbound unit per provider call when there is nothing to capture', async () => {
    const state = deps({ descriptors: [noCaptureDescriptor], credential: credential('approval'), outboundCalls: 1 });
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);
    state.approvals.set('a', { ...approval(item.id, null), boundResourceIds: [] });

    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({ ok: true });
    expect(state.records.get(item.id)).toMatchObject({ status: 'executed', error: null });
    expect(state.outboundChecks).toHaveLength(1);
  });

  it('spends two outbound units when the descriptor captures state first', async () => {
    const state = deps({ outboundCalls: 1 });
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);

    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({ ok: true });
    expect(state.records.get(item.id)).toMatchObject({ status: 'failed', error: { code: 'rate_limited' } });
    expect(state.providerCalls).toEqual(['captureState']);
  });
});

describe('executor mode routing at execution time', () => {
  it('refuses an auto item whose descriptor turned non-reversible after the proposal', async () => {
    const state = deps({ descriptors: [noCaptureDescriptor] });
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);

    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({ ok: true });
    expect(state.records.get(item.id)).toMatchObject({ status: 'failed', error: { code: 'approval_required' } });
    expect(state.providerCalls).toEqual([]);
  });

  it('refuses an auto item whose descriptor turned high risk without acknowledgement', async () => {
    const highRisk: ConnectionOperationDescriptor = {
      meta: {
        id: 'fixture.write',
        provider: 'fixture',
        version: '1',
        title: 'High risk fixture',
        scopes: ['fixture.write'],
        input: z.strictObject({ id: z.string() }),
        constrainable: [{ path: 'id' }],
        idempotent: true,
        custody: 'google',
        readOnly: false,
        reversible: true,
        undoReversible: true,
        riskClass: 'high',
      },
      handlers: {
        resourceSelector: () => [],
        captureState: () => Promise.resolve(ok({})),
        undo: () => Promise.resolve(ok({})),
        execute: () => Promise.resolve(ok({})),
        preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
      },
    };
    const state = deps({ descriptors: [highRisk] });
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);

    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({ ok: true });
    expect(state.records.get(item.id)).toMatchObject({ status: 'failed', error: { code: 'forbidden' } });
  });

  it('refuses an auto item whose registry version moved since the proposal', async () => {
    const state = deps();
    const item = record('00000000-0000-4000-8000-000000000101', 1, { boundRegistryVersion: '0' });
    state.records.set(item.id, item);

    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({ ok: true });
    expect(state.records.get(item.id)).toMatchObject({ status: 'failed', error: { code: 'approval_invalid' } });
    expect(state.providerCalls).toEqual([]);
  });

  it('executes an approval-mode item even when the registry version moved', async () => {
    const state = deps({ credential: credential('approval') });
    const item = record('00000000-0000-4000-8000-000000000101', 1, { boundRegistryVersion: '0' });
    state.records.set(item.id, item);
    state.approvals.set('a', approval(item.id, `hash:{"before":"${item.id}"}`));

    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({ ok: true });
    expect(state.records.get(item.id)?.status).toBe('executed');
  });
});

describe('execution binding to the submitted credential settings', () => {
  it('refuses an approved item when the live credential was switched to auto after submit', async () => {
    const state = deps({ credential: credential('auto'), boundProject: credential('approval') });
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);

    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({ ok: true });
    expect(state.records.get(item.id)).toMatchObject({
      status: 'failed',
      error: { code: 'approval_invalid', details: { reason: 'execution_binding_changed' } },
    });
    expect(state.providerCalls).toEqual([]);
  });

  it('refuses an auto item when the live credential gained allowHighRiskAuto after submit', async () => {
    const state = deps({ credential: { ...credential('auto'), allowHighRiskAuto: true }, boundProject: credential('auto') });
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);

    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({ ok: true });
    expect(state.records.get(item.id)).toMatchObject({
      status: 'failed',
      error: { code: 'approval_invalid', details: { reason: 'execution_binding_changed' } },
    });
    expect(state.providerCalls).toEqual([]);
  });

  it('refuses a project that carries no binding', async () => {
    const state = deps();
    state.projects.set(projectId, { ...project(), boundExecutionMode: null, boundAllowHighRiskAuto: null });
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);

    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({ ok: true });
    expect(state.records.get(item.id)).toMatchObject({ status: 'failed', error: { code: 'approval_invalid' } });
    expect(state.providerCalls).toEqual([]);
  });

  it('refuses a retry when the live credential disagrees with the binding', async () => {
    const state = deps({ credential: credential('auto'), boundProject: credential('approval') });
    const item = record('00000000-0000-4000-8000-000000000101', 1, { status: 'failed' });
    state.records.set(item.id, item);

    await expect(retryOperation(state.deps, { actor: { kind: 'owner', authId: null } }, item.id, {})).resolves.toMatchObject({
      ok: true,
      value: { status: 'failed', error: { code: 'approval_invalid', details: { reason: 'execution_binding_changed' } } },
    });
    expect(state.providerCalls).toEqual([]);
  });
});

describe('approval expiry versus project expiry', () => {
  it('ends an item with an expired approval as expired, not failed', async () => {
    const state = deps({ credential: credential('approval') });
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);
    state.approvals.set('a', {
      ...approval(item.id, `hash:{"before":"${item.id}"}`),
      expiresAt: '2026-09-22T07:00:00.000Z',
    });

    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({ ok: true });
    expect(state.records.get(item.id)).toMatchObject({
      status: 'expired',
      error: { code: 'approval_invalid', message: 'Approval expired' },
    });
  });

  it('ends an item with a broken approval binding as failed', async () => {
    const state = deps({ credential: credential('approval') });
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);
    state.approvals.set('a', { ...approval(item.id, `hash:{"before":"${item.id}"}`), boundInputHash: 'other' });

    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({ ok: true });
    expect(state.records.get(item.id)?.status).toBe('failed');
  });
});

describe('retry, stale override and failure notification edges', () => {
  const owner = { actor: { kind: 'owner', authId: null } } as const;
  const recordingNotifier = () => {
    const events: NotificationEvent[] = [];
    const notifier: NotifierPort = {
      enabled: true,
      enqueue: (event) => {
        events.push(event);
        return Promise.resolve({ deliveryId: '00000000-0000-4000-8000-0000000000f2' });
      },
      lastDeliveryFailed: () => Promise.resolve(false),
    };
    return { events, notifier };
  };

  it('refuses a retry over an expired approval with approval_invalid and leaves the record failed', async () => {
    const state = deps({ credential: credential('approval') });
    const item = record('00000000-0000-4000-8000-000000000101', 1, { status: 'failed' });
    state.records.set(item.id, item);
    state.approvals.set('a', { ...approval(item.id, `hash:{"before":"${item.id}"}`), expiresAt: '2026-09-22T07:00:00.000Z' });

    await expect(retryOperation(state.deps, owner, item.id, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'approval_invalid', details: { reason: 'approval_expired' } },
    });
    expect(state.records.get(item.id)?.status).toBe('failed');
    expect(state.providerCalls).toEqual([]);
  });

  it('refuses a retry inside an expired project with the project-expired conflict', async () => {
    const state = deps({ credential: credential('approval') });
    state.projects.set(projectId, { ...project(credential('approval')), expiresAt: '2026-09-22T07:00:00.000Z' });
    const item = record('00000000-0000-4000-8000-000000000101', 1, { status: 'failed' });
    state.records.set(item.id, item);
    state.approvals.set('a', approval(item.id, `hash:{"before":"${item.id}"}`));

    await expect(retryOperation(state.deps, owner, item.id, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict', message: 'Project is expired' },
    });
    expect(state.records.get(item.id)?.status).toBe('failed');
  });

  it('records an allow-stale override in the operation.executing audit payload', async () => {
    const state = deps({ credential: credential('approval') });
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);
    state.approvals.set('a', { ...approval(item.id, 'hash:stale'), allowStale: true });

    await expect(executeProject(state.deps, projectId)).resolves.toMatchObject({ ok: true, value: { project: { status: 'executed' } } });

    expect(state.audit.find((event) => event.action === 'operation.executing')?.payload).toEqual({
      operationRecordId: item.id,
      attempt: 1,
      staleOverride: true,
      boundPreStateHash: 'hash:stale',
      capturedPreStateHash: `hash:{"before":"${item.id}"}`,
    });
  });

  it('enqueues one execution-failed notification per transition into failure', async () => {
    const { events, notifier } = recordingNotifier();
    const state = deps({ credential: credential('approval') });
    const first = record('00000000-0000-4000-8000-000000000101', 1, { status: 'executing', attempts: 1 });
    const second = record('00000000-0000-4000-8000-000000000102', 2, { status: 'executing', attempts: 1 });
    state.records.set(first.id, first);
    state.records.set(second.id, second);
    state.approvals.set('a', approval(first.id, `hash:{"before":"${first.id}"}`));

    await expect(recoverInterruptedExecutions({ ...state.deps, notifier })).resolves.toMatchObject({ ok: true });
    expect(events.map((event) => event.event)).toEqual(['project.execution_failed']);

    await expect(retryOperation({ ...state.deps, notifier }, owner, first.id, { confirmedOutcome: true })).resolves.toMatchObject({
      ok: true,
      value: { status: 'executed' },
    });
    expect(state.projects.get(projectId)?.status).toBe('partially_failed');
    expect(events).toHaveLength(1);
  });
});

describe('retryOperation under the kill switch', () => {
  it('refuses an owner retry while agent writes are disabled', async () => {
    const state = deps({ killSwitch: 'agent-writes' });
    const item = record('00000000-0000-4000-8000-000000000101', 1, { status: 'failed' });
    state.records.set(item.id, item);

    await expect(
      retryOperation(state.deps, { actor: { kind: 'owner', authId: null } }, item.id, {}),
    ).resolves.toMatchObject({ ok: false, error: { code: 'forbidden' } });
    expect(state.records.get(item.id)?.status).toBe('failed');
  });

  it('retries the same item once the kill switch is off', async () => {
    const state = deps({ credential: credential('approval') });
    const item = record('00000000-0000-4000-8000-000000000101', 1, { status: 'failed' });
    state.records.set(item.id, item);
    state.approvals.set('a', approval(item.id, `hash:{"before":"${item.id}"}`));

    await expect(
      retryOperation(state.deps, { actor: { kind: 'owner', authId: null } }, item.id, {}),
    ).resolves.toMatchObject({ ok: true, value: { status: 'executed' } });
  });
});

describe('retryOperation against a read record', () => {
  const readDescriptor: ConnectionOperationDescriptor = {
    meta: {
      id: 'fixture.read',
      provider: 'fixture',
      version: '1',
      title: 'Read fixture',
      scopes: ['fixture.read'],
      input: z.strictObject({ id: z.string() }),
      constrainable: [{ path: 'id' }],
      idempotent: true,
      custody: 'google',
      readOnly: true,
      riskClass: 'low',
    },
    handlers: {
      resourceSelector: () => [],
      execute: async (ctx) => {
        const quota = await ctx.quota.consumeOutboundCall();
        return quota.ok ? ok({ read: true }) : quota;
      },
      preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
    },
  };

  it('refuses to re-run a failed read through the executor', async () => {
    const state = deps({ descriptors: [readDescriptor] });
    const item = record('00000000-0000-4000-8000-000000000101', 1, {
      operationId: 'fixture.read',
      kind: 'read',
      sequence: null,
      status: 'failed',
    });
    state.records.set(item.id, item);

    await expect(retryOperation(state.deps, { actor: { kind: 'owner', authId: null } }, item.id, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict', message: 'Read operations must use /api/read' },
    });
    expect(state.records.get(item.id)?.status).toBe('failed');
    expect(state.providerCalls).toEqual([]);
  });
});

describe('boot recovery across undo', () => {
  it('recovers an interrupted undo on both records and re-opens the original for undo', async () => {
    const state = deps();
    const original = record('00000000-0000-4000-8000-000000000101', 1, { status: 'undoing' });
    const compensation = record('00000000-0000-4000-8000-000000000102', 2, {
      sequence: null,
      kind: 'undo',
      status: 'executing',
      undoesOperationId: original.id,
    });
    state.records.set(original.id, original);
    state.records.set(compensation.id, compensation);

    const recovered = await recoverInterruptedExecutions(state.deps);

    expect(recovered).toMatchObject({ ok: true });
    expect(state.records.get(original.id)?.status).toBe('undo_failed');
    expect(state.records.get(compensation.id)?.status).toBe('failed');
    expect(state.audit.filter((event) => event.action === 'operation.interrupted')).toHaveLength(2);
  });
});

describe('multi-scope descriptors at execution time', () => {
  const twoScopeDescriptor: ConnectionOperationDescriptor = {
    meta: { ...writeMeta(), scopes: ['fixture.write', 'fixture.extra'] },
    handlers: {
      resourceSelector: () => [],
      captureState: () => Promise.resolve(ok({})),
      undo: () => Promise.resolve(ok({})),
      execute: () => Promise.resolve(ok({})),
      preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
    },
  };

  const executeWithScopes = async (grantedScopes: readonly string[]) => {
    const state = deps({ descriptors: [twoScopeDescriptor] });
    state.deps.connections.findById = () => Promise.resolve({ ...connection, grantedScopes: [...grantedScopes] });
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);
    await executeProject(state.deps, projectId);
    return state.records.get(item.id);
  };

  it('fails an item when only one of the two required scopes is granted', async () => {
    await expect(executeWithScopes(['fixture.write'])).resolves.toMatchObject({
      status: 'failed',
      error: { code: 'scope_missing' },
    });
    await expect(executeWithScopes(['fixture.extra'])).resolves.toMatchObject({
      status: 'failed',
      error: { code: 'scope_missing' },
    });
  });

  it('executes the item once both required scopes are granted', async () => {
    await expect(executeWithScopes(['fixture.write', 'fixture.extra'])).resolves.toMatchObject({ status: 'executed' });
  });
});
