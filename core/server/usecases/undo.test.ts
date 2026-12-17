import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import {
  err,
  ok,
  providerError,
  rateLimited,
  type AppError,
  type Credential,
  type JsonValue,
  type ConnectionOperationMeta,
  type Project,
  type Result,
} from '#core/domain/index.js';

import { createOperationRegistry } from '../registry.js';
import type {
  AuditAppendInput,
  GoogleConnectionPlaintext,
  LedgerRepositories,
  ConnectionOperationDescriptor,
  OperationRecordPlaintext,
  ProviderCtx,
  SecretsOperationDescriptor,
} from '../ports.js';
import { undoOperation, undoProject } from './undo.js';

const now = '2026-09-22T08:00:00.000Z';
const connectionId = '00000000-0000-4000-8000-000000000001';
const credentialId = '00000000-0000-4000-8000-000000000002';
const projectId = '00000000-0000-4000-8000-000000000003';
const stringValue = (value: JsonValue | undefined): string => z.string().parse(value);

const meta = (options: { readOnly?: boolean; reversible?: boolean; undoReversible?: boolean } = {}): ConnectionOperationMeta => {
  const base = {
    id: 'fixture.write',
    provider: 'fixture',
    version: '1',
    title: 'Write fixture',
    scopes: ['fixture.write'],
    input: z.strictObject({ id: z.string() }),
    constrainable: [{ path: 'id' }],
    idempotent: true,
    custody: 'google' as const,
  };
  if (options.readOnly === true) {
    return {
      ...base,
      readOnly: true,
      riskClass: 'low',
    };
  }
  if (options.reversible === false) {
    return {
      ...base,
      readOnly: false,
      reversible: false,
      riskClass: 'irreversible',
    };
  }
  return {
    ...base,
    readOnly: false,
    reversible: true,
    undoReversible: options.undoReversible ?? true,
    riskClass: 'medium',
  };
};

type StartUndoInput = Parameters<LedgerRepositories['operationRecords']['startUndo']>[0];
type FinishUndoInput = Parameters<LedgerRepositories['operationRecords']['finishUndo']>[0];
type StartUndoResult = ReturnType<LedgerRepositories['operationRecords']['startUndo']>;
type FinishUndoResult = ReturnType<LedgerRepositories['operationRecords']['finishUndo']>;

const project = (): Project => ({
  id: projectId,
  name: 'batch',
  credentialId,
  connectionId,
  status: 'executed',
  note: null,
  createdAt: now,
  submittedAt: now,
  decidedAt: null,
  startedAt: now,
  finishedAt: now,
  expiresAt: null,
  projectHash: 'hash',
  previewedAt: null,
  boundExecutionMode: null,
  boundAllowHighRiskAuto: null,
});

const credential: Credential = {
  id: credentialId,
  name: 'agent',
  connectionId,
  secretHash: 'hash',
  executionMode: 'approval',
  grants: [{ operationId: 'fixture.write', constraints: {} }],
  expiresAt: null,
  rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1200, googleCallsPerDay: 20_000 },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: now,
  lastUsedAt: now,
};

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
  status: 'executed',
  preState: { before: id },
  preStateHash: `hash:before:${id}`,
  preStatePurgedAt: null,
  preview: null,
  previewedAt: null,
  resultPreview: null,
  result: { after: id },
  error: null,
  attempts: 1,
  undoesOperationId: null,
  undoneByOperationId: null,
  boundRegistryVersion: null,
  proposedAt: now,
  decidedAt: now,
  startedAt: now,
  finishedAt: now,
  ...overrides,
});

const deps = (options: {
  undoErrors?: number;
  undoReversible?: boolean;
  reversible?: boolean;
  killSwitch?: 'off' | 'agent-writes' | 'all' | 'true';
  captureError?: boolean;
  noCapture?: boolean;
  noUndo?: boolean;
  readOnly?: boolean;
  connectionMissing?: boolean;
  connectionStatus?: GoogleConnectionPlaintext['status'];
  grantedScopes?: GoogleConnectionPlaintext['grantedScopes'];
  outboundCalls?: number;
} = {}) => {
  const records = new Map<string, OperationRecordPlaintext>();
  const projects = new Map([[projectId, project()]]);
  const audit: AuditAppendInput[] = [];
  const finishUndoCalls: FinishUndoInput[] = [];
  const providerCalls: string[] = [];
  let outboundBudget = options.outboundCalls ?? Number.POSITIVE_INFINITY;
  let outboundChecks = 0;
  let undoErrors = options.undoErrors ?? 0;
  let idCounter = 100;
  const descriptor = {
    meta: meta({
      ...(options.readOnly === undefined ? {} : { readOnly: options.readOnly }),
      ...(options.reversible === undefined ? {} : { reversible: options.reversible }),
      ...(options.undoReversible === undefined ? {} : { undoReversible: options.undoReversible }),
    }),
    handlers: {
      resourceSelector: (input: { readonly [key: string]: JsonValue }) => [stringValue(input.id)],
      ...(options.noCapture === true
        ? {}
        : {
            captureState: async (ctx: ProviderCtx, input: { readonly [key: string]: JsonValue }) => {
              const quota = await ctx.quota.consumeOutboundCall();
              if (!quota.ok) return quota;
              providerCalls.push('captureState');
              return options.captureError === true
                ? err(providerError('Capture failed'))
                : ok({ current: stringValue(input.id) });
            },
          }),
      execute: () => Promise.resolve(ok({ done: true })),
      ...(options.noUndo === true
        ? {}
        : {
            undo: async (ctx: ProviderCtx) => {
              const quota = await ctx.quota.consumeOutboundCall();
              if (!quota.ok) return quota;
              providerCalls.push('undo');
              if (undoErrors > 0) {
                undoErrors -= 1;
                return err(providerError('Undo failed'));
              }
              return ok({ restored: true });
            },
          }),
      preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
    },
  } satisfies ConnectionOperationDescriptor;
  return {
    audit,
    finishUndoCalls,
    get outboundChecks() {
      return outboundChecks;
    },
    projects,
    providerCalls,
    records,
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
      clock: { nowIso: () => now },
      connections: {
        create: () => Promise.reject(new Error('unused')),
        findById: (): Promise<GoogleConnectionPlaintext | null> =>
          Promise.resolve(
            options.connectionMissing === true
              ? null
              : {
                  ...connection,
                  status: options.connectionStatus ?? connection.status,
                  grantedScopes: options.grantedScopes ?? connection.grantedScopes,
                },
          ),
      },
      credentials: {
        create: () => Promise.reject(new Error('unused')),
        findById: () => Promise.resolve(credential),
        list: () => Promise.resolve([credential]),
        revoke: () => Promise.resolve(null),
      },
      rateLimits: {
        consumeInboundRequest: () => Promise.resolve(ok(undefined)),
        peekInboundBucket: () => Promise.resolve(ok(undefined)),
        checkOutboundCall: () => {
          outboundChecks += 1;
          if (outboundBudget <= 0) return Promise.resolve(err(rateLimited('Rate limit exceeded')));
          outboundBudget -= 1;
          return Promise.resolve(ok(undefined));
        },
      },
      hasher: { sha256Hex: (input: string) => `hash:${input}` },
      ids: { nextId: () => `00000000-0000-4000-8000-${String(idCounter++).padStart(12, '0')}` },
      killSwitch: options.killSwitch ?? 'off',
      ledgerRetentionDays: 30,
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
        startExecution: () => Promise.resolve({ ok: false, reason: 'conflict' } as const),
        finishExecution: () => Promise.resolve(null),
        failBeforeExecution: () => Promise.resolve(null),
        interruptExecuting: () => Promise.resolve([]),
        startUndo: (input: StartUndoInput): StartUndoResult => {
          const original = records.get(input.originalId);
          if (original === undefined) return Promise.resolve({ ok: false, reason: 'not_found' } as const);
          if (original.status !== 'executed' && original.status !== 'undo_failed') {
            return Promise.resolve({ ok: false, reason: 'conflict' } as const);
          }
          const undoing = { ...original, status: 'undoing' as const, startedAt: input.startedAt };
          records.set(undoing.id, undoing);
          records.set(input.undoRecord.id, input.undoRecord);
          audit.push(...input.audits);
          return Promise.resolve({ ok: true, original: undoing, undoRecord: input.undoRecord } as const);
        },
        finishUndo: (input: FinishUndoInput): FinishUndoResult => {
          finishUndoCalls.push(input);
          const original = records.get(input.originalId);
          const undo = records.get(input.undoRecordId);
          if (original === undefined || undo === undefined) return Promise.resolve({ ok: false, reason: 'not_found' } as const);
          const undoRecord = input.outcome.ok
            ? { ...undo, status: input.successUndoStatus, result: input.outcome.result, finishedAt: input.finishedAt }
            : { ...undo, status: input.failureUndoStatus, error: input.outcome.error, finishedAt: input.finishedAt };
          const originalRecord = input.outcome.ok
            ? {
                ...original,
                status: input.successOriginalStatus,
                undoneByOperationId: undo.id,
                finishedAt: input.finishedAt,
              }
            : { ...original, status: input.failureOriginalStatus, error: input.outcome.error, finishedAt: input.finishedAt };
          records.set(undoRecord.id, undoRecord);
          records.set(originalRecord.id, originalRecord);
          audit.push(input.audit);
          return Promise.resolve({ ok: true, original: originalRecord, undoRecord } as const);
        },
      },
      projects: {
        create: (item: Project) => {
          projects.set(item.id, item);
          return Promise.resolve(item);
        },
        findById: (id: string) => Promise.resolve(projects.get(id) ?? null),
        list: () => Promise.resolve([...projects.values()]),
        listByCredentialId: () => Promise.resolve([...projects.values()]),
        withExecutionLock: async <Output,>(_projectId: string, run: () => Promise<Output>) => ({ ok: true, value: await run() }) as const,
        freezeAndSubmit: () => Promise.resolve({ ok: false, reason: 'conflict' } as const),
        approveItems: () => Promise.resolve({ ok: false, reason: 'conflict' } as const),
        updateExecutionStatus: (input: { projectId: string; status: Project['status'] }) => {
          const existing = projects.get(input.projectId);
          if (existing === undefined) return Promise.resolve(null);
          const updated = { ...existing, status: input.status };
          projects.set(updated.id, updated);
          return Promise.resolve(updated);
        },
        reject: () => Promise.resolve({ ok: false, reason: 'not_found' } as const),
        cancel: () => Promise.resolve({ ok: false, reason: 'not_found' } as const),
        sweepExpired: () => Promise.resolve({ projects: 0, operations: 0 }),
      },
      registry: createOperationRegistry([descriptor]),
      scopeCoverage: {},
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

describe('undo use-cases', () => {
  it('undoes one operation and records owner authorization', async () => {
    const state = deps();
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);

    await expect(undoOperation(state.deps, { actor: { kind: 'owner', authId: null } }, item.id)).resolves.toMatchObject({
      ok: true,
      value: { original: { status: 'undone' }, undoRecord: { status: 'executed', kind: 'undo' } },
    });
    expect(state.audit.map((event) => event.action)).toContain('undo.requested');
  });

  it('keeps failed compensation retryable', async () => {
    const state = deps({ undoErrors: 1 });
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);

    await expect(undoOperation(state.deps, { actor: { kind: 'owner', authId: null } }, item.id)).resolves.toMatchObject({
      ok: true,
      value: { original: { status: 'undo_failed' }, undoRecord: { status: 'failed' } },
    });
    await expect(undoOperation(state.deps, { actor: { kind: 'owner', authId: null } }, item.id)).resolves.toMatchObject({
      ok: true,
      value: { original: { status: 'undone' }, undoRecord: { status: 'executed' } },
    });
  });

  it('runs project undo LIFO and reports skipped records', async () => {
    const state = deps();
    const first = record('00000000-0000-4000-8000-000000000101', 1);
    const second = record('00000000-0000-4000-8000-000000000102', 2);
    const failed = record('00000000-0000-4000-8000-000000000103', 3, { status: 'failed' });
    const purged = record('00000000-0000-4000-8000-000000000104', 4, { preStatePurgedAt: now });
    const undo = record('00000000-0000-4000-8000-000000000105', 5, { kind: 'undo', sequence: null, undoesOperationId: first.id });
    const read = record('00000000-0000-4000-8000-000000000106', 6, { kind: 'read', sequence: null });
    const undone = record('00000000-0000-4000-8000-000000000107', 7, { status: 'undone' });
    for (const item of [first, second, failed, purged, undo, read, undone]) state.records.set(item.id, item);

    const result = await undoProject(state.deps, { actor: { kind: 'owner', authId: null } }, projectId);

    expect(result).toMatchObject({ ok: true });
    expect(result.ok ? result.value.undone.map((item) => item.original.id) : []).toEqual([second.id, first.id]);
    expect(result.ok ? result.value.skipped.map((item) => item.operationRecordId) : []).toEqual([
      undone.id,
      purged.id,
      failed.id,
      undo.id,
      read.id,
    ]);
  });

  it('ignores rejected records during project undo', async () => {
    const state = deps();
    const executed = record('00000000-0000-4000-8000-000000000108', 1);
    const rejected = record('00000000-0000-4000-8000-000000000109', 2, { status: 'rejected' });
    for (const item of [executed, rejected]) state.records.set(item.id, item);

    const result = await undoProject(state.deps, { actor: { kind: 'owner', authId: null } }, projectId);

    expect(result).toMatchObject({ ok: true });
    expect(result.ok ? result.value.undone.map((item) => item.original.id) : []).toEqual([executed.id]);
    expect(result.ok ? result.value.skipped : []).toEqual([]);
  });

  it('enforces reversibility, purged retention and kill-switch rules', async () => {
    const nonReversible = deps({ reversible: false });
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    nonReversible.records.set(item.id, item);
    await expect(undoOperation(nonReversible.deps, { actor: { kind: 'owner', authId: null } }, item.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_reversible' },
    });

    const irreversibleAnchor = deps({ reversible: false, noUndo: true });
    irreversibleAnchor.records.set(item.id, item);
    await expect(undoOperation(irreversibleAnchor.deps, { actor: { kind: 'owner', authId: null } }, item.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_reversible' },
    });

    const purged = deps();
    purged.records.set(item.id, { ...item, preStatePurgedAt: now });
    await expect(undoOperation(purged.deps, { actor: { kind: 'owner', authId: null } }, item.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_reversible', message: 'Pre-state was purged under ZTAB_LEDGER_RETENTION_DAYS' },
    });

    const agentWrites = deps({ killSwitch: 'agent-writes' });
    agentWrites.records.set(item.id, item);
    await expect(undoOperation(agentWrites.deps, { actor: { kind: 'owner', authId: null } }, item.id)).resolves.toMatchObject({ ok: true });

    const alias = deps({ killSwitch: 'true' });
    alias.records.set(item.id, item);
    await expect(undoOperation(alias.deps, { actor: { kind: 'owner', authId: null } }, item.id)).resolves.toMatchObject({ ok: true });

    const all = deps({ killSwitch: 'all' });
    all.records.set(item.id, item);
    await expect(undoOperation(all.deps, { actor: { kind: 'owner', authId: null } }, item.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
  });

  it('covers undo conflict and missing dependency branches', async () => {
    const notFound = deps();
    await expect(undoOperation(notFound.deps, { actor: { kind: 'owner', authId: null } }, '00000000-0000-4000-8000-000000000404')).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(undoOperation(notFound.deps, { actor: { kind: 'agent', credential: {
      id: credentialId,
      name: 'agent',
      connectionId,
      secretHash: 'hash',
      executionMode: 'auto',
      grants: [],
      expiresAt: null,
      rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1200, googleCallsPerDay: 20000 },
      allowHighRiskAuto: false,
      revokedAt: null,
      createdAt: now,
      lastUsedAt: now,
    } } }, '00000000-0000-4000-8000-000000000404')).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });

    const notExecuted = deps();
    const proposed = record('00000000-0000-4000-8000-000000000201', 1, { status: 'approved' });
    notExecuted.records.set(proposed.id, proposed);
    await expect(undoOperation(notExecuted.deps, { actor: { kind: 'owner', authId: null } }, proposed.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict' },
    });

    const noResult = deps();
    const resultless = record('00000000-0000-4000-8000-000000000202', 1, { result: null });
    noResult.records.set(resultless.id, resultless);
    await expect(undoOperation(noResult.deps, { actor: { kind: 'owner', authId: null } }, resultless.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict' },
    });

    const missingPreState = deps();
    const stateless = record('00000000-0000-4000-8000-000000000212', 1, { preState: null });
    missingPreState.records.set(stateless.id, stateless);
    await expect(undoOperation(missingPreState.deps, { actor: { kind: 'owner', authId: null } }, stateless.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_reversible' },
    });

    const missingDescriptor = deps();
    const descriptorless = record('00000000-0000-4000-8000-000000000208', 1, { operationId: 'fixture.missing' });
    missingDescriptor.records.set(descriptorless.id, descriptorless);
    await expect(undoOperation(missingDescriptor.deps, { actor: { kind: 'owner', authId: null } }, descriptorless.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const readOnly = deps({ readOnly: true });
    const readOnlyRecord = record('00000000-0000-4000-8000-000000000209', 1);
    readOnly.records.set(readOnlyRecord.id, readOnlyRecord);
    await expect(undoOperation(readOnly.deps, { actor: { kind: 'owner', authId: null } }, readOnlyRecord.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_reversible' },
    });

    const missingUndoHandler = deps({ noUndo: true });
    const missingUndoHandlerRecord = record('00000000-0000-4000-8000-000000000210', 1);
    missingUndoHandler.records.set(missingUndoHandlerRecord.id, missingUndoHandlerRecord);
    await expect(undoOperation(missingUndoHandler.deps, { actor: { kind: 'owner', authId: null } }, missingUndoHandlerRecord.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_reversible' },
    });

    const missingProject = deps();
    const projectless = record('00000000-0000-4000-8000-000000000203', 1);
    missingProject.records.set(projectless.id, projectless);
    missingProject.projects.delete(projectId);
    await expect(undoOperation(missingProject.deps, { actor: { kind: 'owner', authId: null } }, projectless.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const nullProject = deps();
    const orphan = record('00000000-0000-4000-8000-000000000213', 1, { projectId: null });
    nullProject.records.set(orphan.id, orphan);
    await expect(undoOperation(nullProject.deps, { actor: { kind: 'owner', authId: null } }, orphan.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const missingConnection = deps({ connectionMissing: true });
    const disconnected = record('00000000-0000-4000-8000-000000000204', 1);
    missingConnection.records.set(disconnected.id, disconnected);
    await expect(undoOperation(missingConnection.deps, { actor: { kind: 'owner', authId: null } }, disconnected.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const noCapture = deps({ noCapture: true });
    const item = record('00000000-0000-4000-8000-000000000205', 1);
    noCapture.records.set(item.id, item);
    await expect(undoOperation(noCapture.deps, { actor: { kind: 'owner', authId: null } }, item.id)).resolves.toMatchObject({
      ok: true,
      value: { undoRecord: { preState: null, preStateHash: null } },
    });

    const captureFails = deps({ captureError: true });
    const captureFailsRecord = record('00000000-0000-4000-8000-000000000211', 1);
    captureFails.records.set(captureFailsRecord.id, captureFailsRecord);
    await expect(undoOperation(captureFails.deps, { actor: { kind: 'owner', authId: null } }, captureFailsRecord.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });

    const startFails = deps();
    const startFailsRecord = record('00000000-0000-4000-8000-000000000206', 1);
    startFails.records.set(startFailsRecord.id, startFailsRecord);
    startFails.deps.operationRecords.startUndo = () => Promise.resolve({ ok: false, reason: 'conflict' } as const);
    await expect(undoOperation(startFails.deps, { actor: { kind: 'owner', authId: null } }, startFailsRecord.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict' },
    });

    const finishFails = deps();
    const finishFailsRecord = record('00000000-0000-4000-8000-000000000207', 1);
    finishFails.records.set(finishFailsRecord.id, finishFailsRecord);
    finishFails.deps.operationRecords.finishUndo = () => Promise.resolve({ ok: false, reason: 'conflict' } as const);
    await expect(undoOperation(finishFails.deps, { actor: { kind: 'owner', authId: null } }, finishFailsRecord.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict' },
    });
  });

  it('allows undo of reversible undo records and refuses irreversible undo records', async () => {
    const writeId = '00000000-0000-4000-8000-000000000199';
    const write = record(writeId, 1);
    const undoRecord = record('00000000-0000-4000-8000-000000000101', 1, {
      kind: 'undo',
      sequence: null,
      undoesOperationId: writeId,
      input: { operationRecordId: writeId, operationId: 'fixture.write' },
    });

    const reversible = deps({ undoReversible: true });
    reversible.records.set(write.id, write);
    reversible.records.set(undoRecord.id, undoRecord);
    await expect(undoOperation(reversible.deps, { actor: { kind: 'owner', authId: null } }, undoRecord.id)).resolves.toMatchObject({
      ok: true,
      value: { original: { status: 'undone' }, undoRecord: { preState: { current: writeId } } },
    });

    const orphaned = deps({ undoReversible: true });
    orphaned.records.set(undoRecord.id, undoRecord);
    await expect(undoOperation(orphaned.deps, { actor: { kind: 'owner', authId: null } }, undoRecord.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const irreversible = deps({ undoReversible: false });
    irreversible.records.set(write.id, write);
    irreversible.records.set(undoRecord.id, undoRecord);
    await expect(undoOperation(irreversible.deps, { actor: { kind: 'owner', authId: null } }, undoRecord.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_reversible' },
    });
  });

  it('reports per-record undo errors as project skips', async () => {
    const state = deps({ reversible: false });
    const item = record('00000000-0000-4000-8000-000000000301', 1);
    state.records.set(item.id, item);

    await expect(undoProject(state.deps, { actor: { kind: 'owner', authId: null } }, projectId)).resolves.toMatchObject({
      ok: true,
      value: { skipped: [{ operationRecordId: item.id, reason: 'not_reversible' }] },
    });

    await expect(undoProject(state.deps, { actor: { kind: 'agent', credential: {
      id: credentialId,
      name: 'agent',
      connectionId,
      secretHash: 'hash',
      executionMode: 'auto',
      grants: [],
      expiresAt: null,
      rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1200, googleCallsPerDay: 20000 },
      allowHighRiskAuto: false,
      revokedAt: null,
      createdAt: now,
      lastUsedAt: now,
    } } }, projectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });

    await expect(undoProject(state.deps, { actor: { kind: 'owner', authId: null } }, '00000000-0000-4000-8000-000000000404')).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });
});

describe('undo outbound guards', () => {
  it('runs capture and compensation for the owner even when the agent outbound bucket is exhausted', async () => {
    const state = deps({ outboundCalls: 0 });
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);

    await expect(undoOperation(state.deps, { actor: { kind: 'owner', authId: null } }, item.id)).resolves.toMatchObject({
      ok: true,
      value: { original: { status: 'undone' }, undoRecord: { status: 'executed' } },
    });
    expect(state.providerCalls).toEqual(['captureState', 'undo']);
    expect(state.outboundChecks).toBe(0);
    expect(state.audit.map((event) => [event.action, event.actor.kind])).toEqual([
      ['undo.requested', 'owner'],
      ['operation.proposed', 'owner'],
      ['operation.executing', 'owner'],
      ['operation.undone', 'system'],
    ]);
  });

  it('refuses an undo over a connection that needs reconnecting', async () => {
    const state = deps({ connectionStatus: 'needs_reconnect' });
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);

    await expect(undoOperation(state.deps, { actor: { kind: 'owner', authId: null } }, item.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'reauth_required' },
    });
    expect(state.providerCalls).toEqual([]);
  });

  it('refuses an undo whose descriptor scope is no longer granted', async () => {
    const state = deps({ grantedScopes: ['other.scope'] });
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);

    await expect(undoOperation(state.deps, { actor: { kind: 'owner', authId: null } }, item.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'scope_missing' },
    });
    expect(state.providerCalls).toEqual([]);
  });

  it('refuses an undo whose descriptor holds secrets custody even when it declares an undo handler', async () => {
    const state = deps();
    const secretsDescriptor: SecretsOperationDescriptor = {
      meta: { ...meta(), custody: 'secrets' },
      handlers: {
        resourceSelector: () => [],
        execute: () => Promise.resolve(ok({})),
        undo: () => {
          state.providerCalls.push('undo');
          return Promise.resolve(ok({}));
        },
        preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
      },
    };
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);

    await expect(
      undoOperation({ ...state.deps, registry: createOperationRegistry([secretsDescriptor]) }, { actor: { kind: 'owner', authId: null } }, item.id),
    ).resolves.toMatchObject({ ok: false, error: { code: 'not_reversible' } });
    expect(state.providerCalls).toEqual([]);
  });

  it('refuses an undo whose project has no connection without looking one up', async () => {
    const state = deps();
    const lookups: string[] = [];
    state.projects.set(projectId, { ...project(), connectionId: null });
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);
    const connections = {
      ...state.deps.connections,
      findById: (id: string) => {
        lookups.push(id);
        return Promise.resolve(connection);
      },
    };

    await expect(
      undoOperation({ ...state.deps, connections }, { actor: { kind: 'owner', authId: null } }, item.id),
    ).resolves.toMatchObject({ ok: false, error: { code: 'not_found', message: 'Connection not found' } });
    expect(lookups).toEqual([]);
    expect(state.providerCalls).toEqual([]);
  });
});

describe('undo bookkeeping', () => {
  it('passes the derived statuses to finishUndo verbatim for both outcomes', async () => {
    const succeeded = deps();
    const first = record('00000000-0000-4000-8000-000000000101', 1);
    succeeded.records.set(first.id, first);
    await undoOperation(succeeded.deps, { actor: { kind: 'owner', authId: null } }, first.id);

    expect(succeeded.finishUndoCalls[0]).toMatchObject({
      successOriginalStatus: 'undone',
      failureOriginalStatus: 'undo_failed',
      successUndoStatus: 'executed',
      failureUndoStatus: 'failed',
    });

    const failed = deps({ undoErrors: 1 });
    const second = record('00000000-0000-4000-8000-000000000101', 1);
    failed.records.set(second.id, second);
    await undoOperation(failed.deps, { actor: { kind: 'owner', authId: null } }, second.id);

    expect(failed.finishUndoCalls[0]).toMatchObject({
      successOriginalStatus: 'undone',
      failureOriginalStatus: 'undo_failed',
      successUndoStatus: 'executed',
      failureUndoStatus: 'failed',
    });
  });

  it('audits the compensation record lifecycle in order', async () => {
    const state = deps();
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);

    await undoOperation(state.deps, { actor: { kind: 'owner', authId: null } }, item.id);

    expect(state.audit.map((event) => event.action)).toEqual([
      'undo.requested',
      'operation.proposed',
      'operation.executing',
      'operation.undone',
    ]);
  });

  it('refreshes the project status once every write record is undone', async () => {
    const state = deps();
    const item = record('00000000-0000-4000-8000-000000000101', 1);
    state.records.set(item.id, item);

    await undoOperation(state.deps, { actor: { kind: 'owner', authId: null } }, item.id);

    expect(state.projects.get(projectId)?.status).toBe('undone');
  });

  it('reports partially_undone while one write record is still executed', async () => {
    const state = deps();
    const first = record('00000000-0000-4000-8000-000000000101', 1);
    const second = record('00000000-0000-4000-8000-000000000102', 2);
    state.records.set(first.id, first);
    state.records.set(second.id, second);

    await undoOperation(state.deps, { actor: { kind: 'owner', authId: null } }, first.id);

    expect(state.projects.get(projectId)?.status).toBe('partially_undone');
  });
});
