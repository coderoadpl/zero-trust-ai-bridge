import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import type { NotificationEvent } from '#core/contract/index.js';
import {
  err,
  internal,
  ok,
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
  ContainmentChain,
  ContainmentResolverPort,
  GoogleConnectionPlaintext,
  LedgerRepositories,
  NotifierPort,
  ConnectionOperationDescriptor,
  OperationDescriptor,
  OperationHandlers,
  OperationRecordPlaintext,
  SecretMetadataPort,
  SecretsOperationDescriptor,
  SecretsProviderCtx,
} from '../ports.js';
import {
  cancelProject,
  approveProject,
  createProject,
  getOperation,
  getProject,
  listProjects,
  modeRouting,
  previewProject,
  proposeOperation,
  rejectProject,
  submitProject,
  validateApproval,
} from './projects.js';

const emptySecretMetadata: SecretMetadataPort = {
  findPoolByName: () => Promise.resolve(null),
  findByName: () => Promise.resolve(null),
  findById: () => Promise.resolve(null),
};

const now = '2026-09-22T08:00:00.000Z';
const later = '2026-09-22T09:00:00.000Z';
const connectionId = '00000000-0000-4000-8000-000000000001';
const credentialId = '00000000-0000-4000-8000-000000000002';
const otherCredentialId = '00000000-0000-4000-8000-000000000003';

const patternEngine: ConstraintPatternEngine = {
  compile: ({ regex, flags }) => {
    const compiled = new RegExp(regex, flags);
    return ok({ test: (input) => compiled.test(input) });
  },
};

const baseHandlers: OperationHandlers = {
  resourceSelector: () => [],
  execute: () => Promise.resolve(ok({})),
  preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
};

const writeHandlers: OperationHandlers = {
  ...baseHandlers,
  captureState: () => Promise.resolve(ok({})),
  undo: () => Promise.resolve(ok({})),
};

const readMeta = {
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
} satisfies ConnectionOperationMeta;

const writeMeta = {
  id: 'fixture.write',
  provider: 'fixture',
  version: '1',
  title: 'Write fixture',
  scopes: ['fixture.write'],
  input: z.strictObject({ id: z.string(), label: z.string().optional() }),
  constrainable: [{ path: 'id' }, { path: 'label' }],
  idempotent: true,
  custody: 'google',
  readOnly: false,
  reversible: true,
  undoReversible: true,
  riskClass: 'medium',
} satisfies ConnectionOperationMeta;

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

const twoScopeMeta = {
  id: 'fixture.two-scope',
  provider: 'fixture',
  version: '1',
  title: 'Two scope fixture',
  scopes: ['fixture.write', 'fixture.extra'],
  input: z.strictObject({ id: z.string() }),
  constrainable: [{ path: 'id' }],
  idempotent: true,
  custody: 'google',
  readOnly: false,
  reversible: true,
  undoReversible: true,
  riskClass: 'medium',
} satisfies ConnectionOperationMeta;

const irreversibleMeta = {
  id: 'fixture.irreversible',
  provider: 'fixture',
  version: '1',
  title: 'Irreversible fixture',
  scopes: ['fixture.write'],
  input: z.strictObject({ id: z.string() }),
  constrainable: [{ path: 'id' }],
  idempotent: false,
  custody: 'google',
  readOnly: false,
  reversible: false,
  riskClass: 'irreversible',
} satisfies ConnectionOperationMeta;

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

const credential = (overrides: Partial<Credential> = {}): Credential => ({
  id: credentialId,
  name: 'agent',
  connectionId,
  secretHash: 'hash',
  executionMode: 'approval',
  grants: [{ operationId: 'fixture.write', constraints: { id: { kind: 'pattern', regex: '.+' } } }],
  expiresAt: null,
  rateLimit: {
    requestsPerMinute: 600,
    googleCallsPerMinute: 1200,
    googleCallsPerDay: 20000,
  },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: now,
  lastUsedAt: now,
  ...overrides,
});

const actor = (value: Credential) => ({ actor: { kind: 'agent', credential: value } }) as const;

const owner = { actor: { kind: 'owner', authId: null } } as const;

const deps = (
  options: {
    clock?: string;
    scopes?: string[];
    killSwitch?: 'off' | 'agent-writes' | 'all' | 'true';
    rateLimited?: boolean;
    connectionStatus?: GoogleConnectionPlaintext['status'];
    connectionMissing?: boolean;
    enqueueFails?: boolean;
    cancelMissing?: boolean;
    freezeMissing?: boolean;
    credential?: Credential;
    credentialMissing?: boolean;
    storePreviewMissing?: boolean;
    approveMissing?: boolean;
    approveConflict?: boolean;
    rejectMissing?: boolean;
    previewFails?: boolean;
    captureFails?: boolean;
    previewRefreshMissing?: boolean;
    descriptors?: readonly OperationDescriptor[];
    secrets?: SecretMetadataPort;
    containmentResolver?: ContainmentResolverPort | undefined;
    updateProjectHash?: boolean;
  } = {},
) => {
  const projects = new Map<string, Project>();
  const records = new Map<string, OperationRecordPlaintext>();
  const approvals = new Map<string, Approval>();
  const audit: AuditAppendInput[] = [];
  const enqueued: string[] = [];
  const ids = [
    '00000000-0000-4000-8000-000000000101',
    '00000000-0000-4000-8000-000000000102',
    '00000000-0000-4000-8000-000000000103',
    '00000000-0000-4000-8000-000000000104',
    '00000000-0000-4000-8000-000000000105',
    '00000000-0000-4000-8000-000000000106',
    '00000000-0000-4000-8000-000000000107',
    '00000000-0000-4000-8000-000000000108',
    '00000000-0000-4000-8000-000000000109',
    '00000000-0000-4000-8000-000000000110',
    '00000000-0000-4000-8000-000000000111',
    '00000000-0000-4000-8000-000000000112',
    '00000000-0000-4000-8000-000000000113',
    '00000000-0000-4000-8000-000000000114',
    '00000000-0000-4000-8000-000000000115',
    '00000000-0000-4000-8000-000000000116',
  ];
  let idIndex = 0;
  let projectFinds = 0;
  const operationDescriptors = options.descriptors ?? [
    { meta: readMeta, handlers: baseHandlers },
    {
      meta: writeMeta,
      handlers: {
        ...writeHandlers,
        ...(options.previewFails === true ? { preview: () => Promise.resolve(err(internal('Preview failed'))) } : {}),
        ...(options.captureFails === true ? { captureState: () => Promise.resolve(err(internal('Capture failed'))) } : {}),
      },
    },
    { meta: irreversibleMeta, handlers: baseHandlers },
    { meta: twoScopeMeta, handlers: writeHandlers },
  ] satisfies readonly OperationDescriptor[];
  const registry = createOperationRegistry(operationDescriptors);
  return {
    audit,
    approvals,
    enqueued,
    records,
    projects,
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
        verifyChain: () => Promise.resolve(ok({ seq: audit.length, hash: 'head' })),
      },
      clock: { nowIso: () => options.clock ?? now },
      connections: {
        create: () => Promise.reject(new Error('unused')),
        findById: (id: string | null) =>
          Promise.resolve(
            options.connectionMissing === true || id === null
              ? null
              : {
                  ...connection,
                  status: options.connectionStatus ?? connection.status,
                  grantedScopes: options.scopes ?? [...connection.grantedScopes],
                },
          ),
      },
      approvals: {
        create: (approval: Approval) => {
          approvals.set(approval.id, approval);
          return Promise.resolve(approval);
        },
        findById: (id: string) => Promise.resolve(approvals.get(id) ?? null),
        findByOperationRecordId: (operationRecordId: string) =>
          Promise.resolve([...approvals.values()].find((approval) => approval.operationRecordId === operationRecordId) ?? null),
      },
      approvalTtlMinutes: 60,
      credentials: {
        create: () => Promise.reject(new Error('unused')),
        findById: (id: string) =>
          Promise.resolve(id === credentialId && options.credentialMissing !== true ? options.credential ?? credential() : null),
        list: () => Promise.resolve([options.credential ?? credential()]),
        revoke: () => Promise.reject(new Error('unused')),
      },
      executorQueue: {
        enqueueProject: (projectId: string) => {
          enqueued.push(projectId);
          return Promise.resolve(options.enqueueFails === true ? err(internal('Queue failed')) : ok(undefined));
        },
      },
      hasher: { sha256Hex: (input: string) => `hash:${input}` },
      ids: {
        nextId: () => ids[idIndex++] ?? `00000000-0000-4000-8000-${String(900_000 + idIndex++).padStart(12, '0')}`,
      },
      killSwitch: options.killSwitch ?? 'off',
      operationRecords: {
        create: (record: OperationRecordPlaintext) => {
          records.set(record.id, record);
          return Promise.resolve(record);
        },
        createProposed: (record: OperationRecordPlaintext) => {
          if (record.projectId !== null && record.clientRef !== null) {
            const existing = [...records.values()].find(
              (item) => item.projectId === record.projectId && item.clientRef === record.clientRef,
            );
            if (existing !== undefined) return Promise.resolve({ record: existing, created: false });
          }
          records.set(record.id, record);
          return Promise.resolve({ record, created: true });
        },
        findById: (id: string) => Promise.resolve(records.get(id) ?? null),
        findByProjectIdAndClientRef: (projectId: string, clientRef: string) =>
          Promise.resolve(
            [...records.values()].find((record) => record.projectId === projectId && record.clientRef === clientRef) ??
              null,
          ),
        listByProjectId: (projectId: string) =>
          Promise.resolve([...records.values()].filter((record) => record.projectId === projectId)),
        storePreview: (input: {
          operationRecordId: string;
          preview: JsonValue;
          previewedAt: string;
          preStateHash: string | null;
        }) => {
          if (options.storePreviewMissing === true) return Promise.resolve(null);
          const record = records.get(input.operationRecordId);
          if (record === undefined) return Promise.resolve(null);
          const stored = {
            ...record,
            preview: input.preview,
            previewedAt: input.previewedAt,
            preStateHash: input.preStateHash,
          };
          records.set(record.id, stored);
          return Promise.resolve(stored);
        },
        storeResultPreview: () => Promise.resolve(null),
        startExecution: (input: {
          recordId: string;
          approvalId: string | null;
          preState: JsonValue | null;
          preStateHash: string | null;
          startedAt: string;
          maxAttempts: number;
        }) => {
          const approval = input.approvalId === null ? null : approvals.get(input.approvalId);
          if (input.approvalId !== null && approval === undefined) return Promise.resolve({ ok: false, reason: 'not_found' } as const);
          if (approval !== null && approval !== undefined && approval.operationRecordId !== input.recordId) {
            return Promise.resolve({ ok: false, reason: 'approval_mismatch' } as const);
          }
          const record = records.get(input.recordId);
          if (record === undefined) return Promise.resolve({ ok: false, reason: 'not_found' } as const);
          if (record.attempts >= input.maxAttempts) {
            return Promise.resolve({ ok: false, reason: 'attempts_exhausted' } as const);
          }
          if (record.status !== 'approved' && record.status !== 'failed') {
            return Promise.resolve({ ok: false, reason: 'conflict' } as const);
          }
          const consumed =
            approval === null || approval === undefined
              ? null
              : approval.consumedAt === null
                ? { ...approval, consumedAt: input.startedAt }
                : approval;
          if (consumed !== null) approvals.set(consumed.id, consumed);
          const started = {
            ...record,
            status: 'executing' as const,
            preState: input.preState,
            preStateHash: input.preStateHash,
            attempts: record.attempts + 1,
            startedAt: input.startedAt,
            error: null,
          };
          records.set(started.id, started);
          return Promise.resolve({ ok: true, record: started, approval: consumed } as const);
        },
        listExecuting: () => Promise.resolve([...records.values()].filter((record) => record.status === 'executing')),
        listPending: () => Promise.resolve([]),
        finishExecution: (input: {
          recordId: string;
          outcome: { ok: true; result: JsonValue } | { ok: false; error: OperationRecordPlaintext['error'] };
          finishedAt: string;
        }) => {
          const record = records.get(input.recordId);
          if (record === undefined) return Promise.resolve(null);
          const finished =
            input.outcome.ok
              ? { ...record, status: 'executed' as const, result: input.outcome.result, error: null, finishedAt: input.finishedAt }
              : { ...record, status: 'failed' as const, result: null, error: input.outcome.error, finishedAt: input.finishedAt };
          records.set(finished.id, finished);
          return Promise.resolve(finished);
        },
        failBeforeExecution: (input: {
          recordId: string;
          error: OperationRecordPlaintext['error'];
          finishedAt: string;
        }) => {
          const record = records.get(input.recordId);
          if (record === undefined) return Promise.resolve(null);
          const failed = { ...record, status: 'failed' as const, error: input.error, finishedAt: input.finishedAt };
          records.set(failed.id, failed);
          return Promise.resolve(failed);
        },
        interruptExecuting: (input: { nowIso: string; error: OperationRecordPlaintext['error'] }) => {
          const interruptedRecords: OperationRecordPlaintext[] = [];
          for (const record of records.values()) {
            if (record.status === 'executing') {
              const failed = { ...record, status: 'failed' as const, error: input.error, finishedAt: input.nowIso };
              records.set(failed.id, failed);
              interruptedRecords.push(failed);
            }
          }
          return Promise.resolve(interruptedRecords);
        },
        startUndo: (input: { originalId: string; undoRecord: OperationRecordPlaintext; startedAt: string }) => {
          const original = records.get(input.originalId);
          if (original === undefined) return Promise.resolve({ ok: false, reason: 'not_found' } as const);
          if (original.status !== 'executed' && original.status !== 'undo_failed') {
            return Promise.resolve({ ok: false, reason: 'conflict' } as const);
          }
          const undoing = { ...original, status: 'undoing' as const, startedAt: input.startedAt };
          records.set(undoing.id, undoing);
          records.set(input.undoRecord.id, input.undoRecord);
          return Promise.resolve({ ok: true, original: undoing, undoRecord: input.undoRecord } as const);
        },
        finishUndo: (input: {
          originalId: string;
          undoRecordId: string;
          outcome: { ok: true; result: JsonValue } | { ok: false; error: OperationRecordPlaintext['error'] };
          finishedAt: string;
        }) => {
          const original = records.get(input.originalId);
          const undo = records.get(input.undoRecordId);
          if (original === undefined || undo === undefined) return Promise.resolve({ ok: false, reason: 'not_found' } as const);
          const finishedUndo =
            input.outcome.ok
              ? { ...undo, status: 'executed' as const, result: input.outcome.result, finishedAt: input.finishedAt }
              : { ...undo, status: 'failed' as const, error: input.outcome.error, finishedAt: input.finishedAt };
          const finishedOriginal =
            input.outcome.ok
              ? { ...original, status: 'undone' as const, undoneByOperationId: undo.id, finishedAt: input.finishedAt }
              : { ...original, status: 'undo_failed' as const, error: input.outcome.error, finishedAt: input.finishedAt };
          records.set(finishedUndo.id, finishedUndo);
          records.set(finishedOriginal.id, finishedOriginal);
          return Promise.resolve({ ok: true, original: finishedOriginal, undoRecord: finishedUndo } as const);
        },
      },
      maxBatchItems: 1000,
      previewTtlMinutes: 15,
      projectTtlHours: 72,
      patternEngine,
      projects: {
        create: (project: Project) => {
          projects.set(project.id, project);
          return Promise.resolve(project);
        },
        findById: (id: string) => {
          projectFinds += 1;
          return Promise.resolve(options.previewRefreshMissing === true && projectFinds > 3 ? null : projects.get(id) ?? null);
        },
        list: () => Promise.resolve([...projects.values()]),
        listByCredentialId: (id: string) =>
          Promise.resolve([...projects.values()].filter((project) => project.credentialId === id)),
        withExecutionLock: async <Output,>(_projectId: string, run: () => Promise<Output>) => ({ ok: true, value: await run() }) as const,
        freezeAndSubmit: (input: {
          projectId: string;
          sequences: readonly { operationRecordId: string; sequence: number; status: OperationRecordPlaintext['status'] }[];
          submittedAt: string;
          expiresAt: string;
          projectHash: string;
          projectStatus: Project['status'];
          startedAt: string | null;
          boundExecutionMode: NonNullable<Project['boundExecutionMode']>;
          boundAllowHighRiskAuto: NonNullable<Project['boundAllowHighRiskAuto']>;
        }) => {
          if (options.freezeMissing === true) return Promise.resolve({ ok: false, reason: 'not_found' } as const);
          const project = projects.get(input.projectId);
          if (project === undefined) return Promise.resolve({ ok: false, reason: 'not_found' } as const);
          if (project.status !== 'draft') return Promise.resolve({ ok: false, reason: 'conflict' } as const);
          for (const sequence of input.sequences) {
            const record = records.get(sequence.operationRecordId);
            if (record !== undefined) {
              records.set(record.id, { ...record, sequence: sequence.sequence, status: sequence.status });
            }
          }
          const frozen = {
            ...project,
            status: input.projectStatus,
            submittedAt: input.submittedAt,
            expiresAt: input.expiresAt,
            projectHash: input.projectHash,
            startedAt: input.startedAt,
            boundExecutionMode: input.boundExecutionMode,
            boundAllowHighRiskAuto: input.boundAllowHighRiskAuto,
          };
          projects.set(frozen.id, frozen);
          return Promise.resolve({ ok: true, project: frozen } as const);
        },
        approveItems: (input: Parameters<LedgerRepositories['projects']['approveItems']>[0]) => {
          if (options.approveMissing === true) return Promise.resolve({ ok: false, reason: 'not_found' } as const);
          if (options.approveConflict === true) return Promise.resolve({ ok: false, reason: 'conflict' } as const);
          const project = projects.get(input.projectId);
          if (project === undefined) return Promise.resolve({ ok: false, reason: 'not_found' } as const);
          if (project.status !== 'submitted') return Promise.resolve({ ok: false, reason: 'conflict' } as const);
          for (const approval of input.approvals) {
            approvals.set(approval.id, approval);
            const record = records.get(approval.operationRecordId);
            if (record !== undefined) records.set(record.id, { ...record, status: 'approved', decidedAt: input.decidedAt });
          }
          for (const rejectedId of input.rejectItemIds) {
            const record = records.get(rejectedId);
            if (record !== undefined) {
              records.set(record.id, { ...record, status: 'rejected', decidedAt: input.decidedAt, finishedAt: input.decidedAt });
            }
          }
          const approved = { ...project, status: input.projectStatus, decidedAt: input.decidedAt, startedAt: input.startedAt };
          projects.set(approved.id, approved);
          return Promise.resolve({ ok: true, project: approved } as const);
        },
        updateExecutionStatus: (input: { projectId: string; status: Project['status']; nowIso: string }) => {
          const project = projects.get(input.projectId);
          if (project === undefined) return Promise.resolve(null);
          const updated = { ...project, status: input.status, finishedAt: input.nowIso };
          projects.set(updated.id, updated);
          return Promise.resolve(updated);
        },
        ...(options.updateProjectHash === true
          ? {
              updateProjectHash: (input: { projectId: string; projectHash: string; previewedAt: string }) => {
                const project = projects.get(input.projectId);
                if (project === undefined) return Promise.resolve(null);
                const updated = { ...project, projectHash: input.projectHash, previewedAt: input.previewedAt };
                projects.set(updated.id, updated);
                return Promise.resolve(updated);
              },
            }
          : {}),
        reject: (projectId: string, at: string) => {
          if (options.rejectMissing === true) return Promise.resolve({ ok: false, reason: 'not_found' } as const);
          const project = projects.get(projectId);
          if (project === undefined) return Promise.resolve({ ok: false, reason: 'not_found' } as const);
          if (project.status === 'rejected') return Promise.resolve({ ok: true, project } as const);
          if (project.status !== 'submitted') return Promise.resolve({ ok: false, reason: 'conflict' } as const);
          for (const record of records.values()) {
            if (record.projectId === projectId && record.status === 'proposed') {
              records.set(record.id, { ...record, status: 'rejected', decidedAt: at, finishedAt: at });
            }
          }
          const rejected = { ...project, status: 'rejected' as const, decidedAt: at, finishedAt: at };
          projects.set(projectId, rejected);
          return Promise.resolve({ ok: true, project: rejected } as const);
        },
        cancel: (projectId: string, at: string) => {
          if (options.cancelMissing === true) return Promise.resolve({ ok: false, reason: 'not_found' } as const);
          const project = projects.get(projectId);
          if (project === undefined) return Promise.resolve({ ok: false, reason: 'not_found' } as const);
          if (!['draft', 'submitted', 'approved', 'partially_approved', 'executing'].includes(project.status)) {
            return Promise.resolve({ ok: false, reason: 'conflict' } as const);
          }
          for (const record of records.values()) {
            if (record.projectId === projectId && !['executed', 'failed', 'undone', 'undo_failed'].includes(record.status)) {
              records.set(record.id, { ...record, status: 'rejected', decidedAt: at, finishedAt: at });
            }
          }
          const cancelled = { ...project, status: 'cancelled' as const, decidedAt: at, finishedAt: at };
          projects.set(projectId, cancelled);
          return Promise.resolve({ ok: true, project: cancelled } as const);
        },
        sweepExpired: () => Promise.resolve({ projects: 0, operations: 0 }),
      },
      queue: {
        enqueueProjectExecution: (id: string) => {
          enqueued.push(id);
          return Promise.resolve(options.enqueueFails === true ? err(internal('Queue failed')) : ok(undefined));
        },
      },
      rateLimits: {
        consumeInboundRequest: () =>
          Promise.resolve(options.rateLimited === true ? err(rateLimited('Rate limit exceeded')) : ok(undefined)),
        peekInboundBucket: () => Promise.resolve(ok(undefined)),
        checkOutboundCall: () =>
          Promise.resolve(options.rateLimited === true ? err(rateLimited('Rate limit exceeded')) : ok(undefined)),
      },
      registry,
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

const projectIdFrom = (result: Awaited<ReturnType<typeof createProject>>): string => {
  if (!result.ok) throw new Error(result.error.message);
  return result.value.project.id;
};

const recordIdFrom = (result: Awaited<ReturnType<typeof proposeOperation>>): string => {
  if (!result.ok) throw new Error(result.error.message);
  return result.value.records[0]?.id ?? '';
};

const secretCallMeta = {
  id: 'outbound.call',
  provider: 'outbound',
  version: '1',
  title: 'Outbound call',
  scopes: [],
  input: z.strictObject({ pool: z.string(), secret: z.string(), id: z.string() }),
  constrainable: [{ path: 'pool', mustConstrain: true }, { path: 'secret', mustConstrain: true }, { path: 'id' }],
  idempotent: false,
  readOnly: false,
  reversible: false,
  riskClass: 'irreversible',
  custody: 'secrets',
} satisfies SecretsOperationMeta;

const secretScope = {
  pool: { kind: 'exact', value: 'apis', required: true },
  secret: { kind: 'exact', value: 'todoist', required: true },
  id: { kind: 'pattern', regex: '.+' },
} as const;

const secretCallInput = { pool: 'apis', secret: 'todoist', id: 'item-1' };

const secretsCtxKeys: string[][] = [];

const secretCallDescriptor = (meta: SecretsOperationMeta = secretCallMeta): SecretsOperationDescriptor => ({
  meta,
  handlers: secretsCustodyHandlers({
    resourceSelector: () => ['secret:apis/todoist'],
    execute: () => Promise.resolve(ok({})),
    captureState: (ctx: SecretsProviderCtx) => {
      secretsCtxKeys.push(Object.keys(ctx).sort());
      return Promise.resolve(ok({ anchor: 'secret' }));
    },
    preview: (ctx: SecretsProviderCtx) => {
      secretsCtxKeys.push(Object.keys(ctx).sort());
      return Promise.resolve(ok({ block: { kind: 'text', label: 'Method', value: 'GET' }, untrusted: [] }));
    },
  }),
});

const secretsCredential = (overrides: Partial<Credential> = {}): Credential =>
  credential({ connectionId: null, grants: [{ operationId: 'outbound.call', constraints: secretScope }], ...overrides });

const manualRecord = (projectId: string, operationId: string, input: JsonValue): OperationRecordPlaintext => ({
  id: '00000000-0000-4000-8000-000000000311',
  projectId,
  sequence: null,
  operationId,
  kind: 'write',
  clientRef: null,
  input,
  inputHash: 'hash',
  status: 'proposed',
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
  decidedAt: null,
  startedAt: null,
  finishedAt: null,
});

describe('secrets custody in projects', () => {
  it('lets a connection-less credential propose a secrets operation and previews it through the secrets context', async () => {
    secretsCtxKeys.length = 0;
    const principal = secretsCredential();
    const state = deps({ credential: principal, descriptors: [secretCallDescriptor(), { meta: writeMeta, handlers: writeHandlers }] });
    const lookups: (string | null)[] = [];
    const findConnection = state.deps.connections.findById;
    state.deps.connections.findById = (id: string | null) => {
      lookups.push(id);
      return findConnection(id);
    };
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'calls' }));

    expect(state.projects.get(projectId)?.connectionId).toBeNull();
    expect(state.audit.at(-1)).toMatchObject({ action: 'project.created', subject: { projectId, credentialId } });
    expect(state.audit.at(-1)?.subject).not.toHaveProperty('connectionId');
    const proposed = await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'outbound.call', input: secretCallInput });
    expect(proposed).toMatchObject({ ok: true });
    expect(lookups).toEqual([]);
    expect(state.audit.at(-1)?.subject).not.toHaveProperty('connectionId');
    await expect(submitProject(state.deps, actor(principal), projectId)).resolves.toMatchObject({ ok: true, value: { awaiting: 'owner' } });
    expect(state.audit.at(-1)).toMatchObject({ action: 'project.submitted' });
    expect(state.audit.at(-1)?.subject).not.toHaveProperty('connectionId');

    await expect(previewProject(state.deps, owner, projectId)).resolves.toMatchObject({ ok: true });

    expect(state.records.get(recordIdFrom(proposed))).toMatchObject({
      preview: { block: { kind: 'text', label: 'Method', value: 'GET' } },
      preStateHash: 'hash:{"anchor":"secret"}',
    });
    expect(secretsCtxKeys).toEqual([
      ['audit', 'egress', 'executionMode', 'quota', 'secrets'],
      ['audit', 'egress', 'executionMode', 'quota', 'secrets'],
      ['audit', 'egress', 'executionMode', 'quota', 'secrets'],
      ['audit', 'egress', 'executionMode', 'quota', 'secrets'],
    ]);
  });

  it('records a refused secrets proposal without a connection subject', async () => {
    const principal = secretsCredential({ grants: [{ operationId: 'outbound.call', constraints: { pool: secretScope.pool, secret: secretScope.secret } }] });
    const state = deps({ credential: principal, descriptors: [secretCallDescriptor()] });
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'calls' }));

    await expect(
      proposeOperation(state.deps, actor(principal), projectId, { operationId: 'outbound.call', input: secretCallInput }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'constraint_violation' } });
    expect(state.audit.at(-1)).toMatchObject({ action: 'operation.proposed', payload: { denied: true } });
    expect(state.audit.at(-1)?.subject).not.toHaveProperty('connectionId');
  });

  it('shows the agent the whole recorded result of a secrets-custody item and only the listed fields of any other item', async () => {
    const principal = secretsCredential();
    const state = deps({ credential: principal, descriptors: [secretCallDescriptor()] });
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'calls' }));
    const recordId = recordIdFrom(await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'outbound.call', input: secretCallInput }));
    const recorded = {
      request: { method: 'GET', url: 'https://api.example.com/v1', headers: { authorization: '[ztab-secret:apis/todoist]' } },
      response: { status: 200, headers: {}, body: { encoding: 'json', value: { items: [] } }, bodyOmitted: null, scrubbed: 0 },
    };
    const stored = state.records.get(recordId);
    if (stored === undefined) throw new Error('expected record');
    state.records.set(recordId, { ...stored, status: 'executed', result: recorded });
    const other = { ...stored, id: '00000000-0000-4000-8000-000000000399', operationId: 'fixture.write', status: 'executed' as const, result: { id: 'm-1', snippet: 'private' } };
    state.records.set(other.id, other);

    await expect(getOperation(state.deps, actor(principal), recordId)).resolves.toMatchObject({ ok: true, value: { result: recorded } });
    const project = await getProject(state.deps, actor(principal), projectId);
    expect(project.ok && project.value.operations.find((item) => item.id === recordId)?.result).toEqual(recorded);
    await expect(getOperation(state.deps, actor(principal), other.id)).resolves.toMatchObject({ ok: true, value: { result: { id: 'm-1' } } });
    const otherView = await getOperation(state.deps, actor(principal), other.id);
    expect(otherView.ok && otherView.value.result).toEqual({ id: 'm-1' });
  });

  it('lists the secret, the request and the upstream status of a one-write secrets project, and the kinds of change of every project', async () => {
    const principal = secretsCredential();
    const state = deps({ credential: principal, descriptors: [secretCallDescriptor(), { meta: writeMeta, handlers: writeHandlers }] });
    const callProject = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'ztab call apis/todoist' }));
    const recordId = recordIdFrom(await proposeOperation(state.deps, actor(principal), callProject, { operationId: 'outbound.call', input: secretCallInput }));
    const stored = state.records.get(recordId);
    if (stored === undefined) throw new Error('expected record');
    state.records.set(recordId, {
      ...stored,
      input: { ...secretCallInput, method: 'GET', host: 'api.example.com', path: '/v1/tasks' },
      status: 'executed',
      result: { request: { method: 'GET' }, response: { status: 401, headers: {}, body: null, bodyOmitted: null } },
    });
    const twoCalls = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'two calls' }));
    state.records.set('00000000-0000-4000-8000-000000000391', { ...manualRecord(twoCalls, 'outbound.call', secretCallInput), id: '00000000-0000-4000-8000-000000000391' });
    state.records.set('00000000-0000-4000-8000-000000000392', { ...manualRecord(twoCalls, 'outbound.call', secretCallInput), id: '00000000-0000-4000-8000-000000000392' });
    const otherWrite = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'mail' }));
    state.records.set('00000000-0000-4000-8000-000000000393', { ...manualRecord(otherWrite, 'fixture.write', { id: 'x' }), id: '00000000-0000-4000-8000-000000000393' });

    const listed = await listProjects(state.deps, owner);
    if (!listed.ok) throw new Error('expected a list');
    const secretCall = (id: string) => listed.value.find((project) => project.id === id)?.secretCall;

    expect(secretCall(callProject)).toEqual({ pool: 'apis', secret: 'todoist', method: 'GET', host: 'api.example.com', path: '/v1/tasks', upstreamStatus: 401 });
    expect(secretCall(twoCalls)).toBeNull();
    expect(secretCall(otherWrite)).toBeNull();
    const changes = (id: string) => listed.value.find((project) => project.id === id)?.changes;
    expect(changes(twoCalls)).toEqual([{ operationId: 'outbound.call', provider: 'outbound', title: 'Outbound call', count: 2, reversible: false }]);
    expect(changes(otherWrite)).toEqual([{ operationId: 'fixture.write', provider: 'fixture', title: 'Write fixture', count: 1, reversible: true }]);
    state.records.set(recordId, { ...stored, status: 'proposed' });
    const pending = await listProjects(state.deps, actor(principal));
    expect(pending.ok && pending.value.find((project) => project.id === callProject)?.secretCall).toEqual({
      pool: 'apis',
      secret: 'todoist',
      method: null,
      host: null,
      path: null,
      upstreamStatus: null,
    });
  });

  it('refuses custody mismatches at proposal step 3a in both directions', async () => {
    const connectionCredential = credential({ grants: [{ operationId: 'outbound.call', constraints: secretScope }] });
    const connectionState = deps({ credential: connectionCredential, descriptors: [secretCallDescriptor()] });
    const connectionProject = projectIdFrom(await createProject(connectionState.deps, actor(connectionCredential), { name: 'calls' }));
    const connectionLess = secretsCredential({ grants: [{ operationId: 'fixture.write', constraints: { id: { kind: 'pattern', regex: '.+' } } }] });
    const connectionLessState = deps({ credential: connectionLess });
    const connectionLessProject = projectIdFrom(await createProject(connectionLessState.deps, actor(connectionLess), { name: 'mail' }));

    await expect(
      proposeOperation(connectionState.deps, actor(connectionCredential), connectionProject, { operationId: 'outbound.call', input: secretCallInput }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'forbidden', details: { reason: 'custody_mismatch' } } });
    await expect(
      proposeOperation(connectionLessState.deps, actor(connectionLess), connectionLessProject, { operationId: 'fixture.write', input: { id: 'x' } }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'forbidden', details: { reason: 'custody_mismatch' } } });
  });

  it('refuses a stored secrets grant without required pool and secret constraints at proposal', async () => {
    const principal = secretsCredential({
      grants: [{ operationId: 'outbound.call', constraints: { ...secretScope, pool: { kind: 'exact', value: 'apis' } } }],
    });
    const state = deps({ credential: principal, descriptors: [secretCallDescriptor()] });
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'calls' }));

    await expect(
      proposeOperation(state.deps, actor(principal), projectId, { operationId: 'outbound.call', input: secretCallInput }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation', details: { path: 'pool', reason: 'secret_scope_required' } } });
  });

  it('never gives a secrets operation a connection context for containment', async () => {
    const containedMeta = {
      ...secretCallMeta,
      constrainable: [...secretCallMeta.constrainable.slice(0, 2), { path: 'id', containment: { relation: 'fixture.parents', self: 'allowed', required: true } }],
    } satisfies SecretsOperationMeta;
    const principal = secretsCredential({
      grants: [{ operationId: 'outbound.call', constraints: { ...secretScope, id: { kind: 'within', roots: ['root'], allowShared: false, required: true } } }],
    });
    const state = deps({ credential: principal, descriptors: [secretCallDescriptor(containedMeta)] });
    state.deps.containmentResolver = { chain: () => Promise.resolve(ok({ kind: 'resolved', ids: ['item-1', 'root'], sharedHop: null })) };
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'calls' }));

    await expect(
      proposeOperation(state.deps, actor(principal), projectId, { operationId: 'outbound.call', input: secretCallInput }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'forbidden', details: { reason: 'custody_mismatch' } } });
    state.records.set('00000000-0000-4000-8000-000000000311', manualRecord(projectId, 'outbound.call', secretCallInput));

    await expect(previewProject(state.deps, owner, projectId)).resolves.toMatchObject({ ok: true });
    expect(state.records.get('00000000-0000-4000-8000-000000000311')?.preview).toEqual({
      block: { kind: 'unavailable', reason: 'Preview is unavailable' },
      untrusted: [],
    });
  });

  it('renders an unavailable preview when the record custody does not match the project', async () => {
    const principal = secretsCredential({ grants: [{ operationId: 'fixture.write', constraints: { id: { kind: 'pattern', regex: '.+' } } }] });
    const state = deps({ credential: principal });
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'mail' }));
    state.records.set('00000000-0000-4000-8000-000000000311', manualRecord(projectId, 'fixture.write', { id: 'x' }));

    await expect(previewProject(state.deps, owner, projectId)).resolves.toMatchObject({ ok: true });
    expect(state.records.get('00000000-0000-4000-8000-000000000311')?.preview).toEqual({
      block: { kind: 'unavailable', reason: 'Preview is unavailable' },
      untrusted: [],
    });
  });
});

describe('project lifecycle use-cases', () => {
  it('creates, lists, reads and cancels projects through capability-checked use-cases', async () => {
    const state = deps();
    const principal = credential();
    const created = await createProject(state.deps, actor(principal), { name: 'batch', note: 'agent note' });
    const projectId = projectIdFrom(created);

    await expect(listProjects(state.deps, actor(principal))).resolves.toMatchObject({
      ok: true,
      value: [{ id: projectId, status: 'draft' }],
    });
    await expect(getProject(state.deps, actor(principal), projectId)).resolves.toMatchObject({
      ok: true,
      value: { project: { id: projectId, status: 'draft' }, operations: [] },
    });
    await expect(cancelProject(state.deps, actor(principal), projectId)).resolves.toMatchObject({
      ok: true,
      value: { project: { id: projectId, status: 'cancelled' } },
    });
    expect(state.audit.map((event) => event.action)).toContain('project.created');
    expect(state.audit.find((event) => event.action === 'project.cancelled')).toMatchObject({
      actor: { kind: 'agent', credentialId: principal.id },
      subject: { projectId },
      payload: { projectId, status: 'cancelled' },
    });
  });

  it('scopes agent project reads and mutations to the creating credential without an enumeration oracle', async () => {
    const state = deps();
    const principal = credential();
    const created = await createProject(state.deps, actor(principal), { name: 'batch' });
    const projectId = projectIdFrom(created);
    const other = credential({ id: otherCredentialId });

    await expect(getProject(state.deps, actor(other), projectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(proposeOperation(state.deps, actor(other), projectId, { operationId: 'fixture.write', input: { id: '1' } })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('proposes write operations, records input hashes and honors clientRef idempotently', async () => {
    const state = deps();
    const principal = credential();
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    const first = await proposeOperation(state.deps, actor(principal), projectId, {
      operationId: 'fixture.write',
      input: { id: 'item-1' },
      clientRef: 'item-1',
    });
    const duplicate = await proposeOperation(state.deps, actor(principal), projectId, {
      operationId: 'fixture.write',
      input: { id: 'changed' },
      clientRef: 'item-1',
    });

    expect(first).toMatchObject({ ok: true, value: { created: true } });
    expect(duplicate).toMatchObject({ ok: true, value: { created: false } });
    expect(recordIdFrom(first)).toBe(recordIdFrom(duplicate));
    expect(first.ok ? first.value.records[0]?.inputHash : '').toBe('hash:{"id":"item-1"}');
    expect(state.audit.filter((event) => event.action === 'operation.proposed')).toHaveLength(1);
  });

  it('rejects auto gmail modify proposals that add trash labels through the medium-risk path', async () => {
    const gmailCredential = credential({
      executionMode: 'auto',
      grants: [{ operationId: 'gmail.messages.modify', constraints: { id: { kind: 'pattern', regex: '.+' } } }],
      allowHighRiskAuto: false,
    });
    const state = deps({
      credential: gmailCredential,
      descriptors: [{ meta: gmailModifyMeta, handlers: writeHandlers }],
      scopes: ['https://www.googleapis.com/auth/gmail.modify'],
    });
    const projectId = projectIdFrom(await createProject(state.deps, actor(gmailCredential), { name: 'gmail' }));

    await expect(
      proposeOperation(state.deps, actor(gmailCredential), projectId, {
        operationId: 'gmail.messages.modify',
        input: { id: 'message-1', addLabelIds: ['TRASH'] },
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
  });

  it('accepts batch proposal input and proposals without clientRef', async () => {
    const state = deps();
    const principal = credential();
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));

    await expect(
      proposeOperation(state.deps, actor(principal), projectId, {
        items: [
          { operationId: 'fixture.write', input: { id: 'item-1' } },
          { operationId: 'fixture.write', input: { id: 'item-2' } },
        ],
      }),
    ).resolves.toMatchObject({
      ok: true,
      value: { created: true, records: [{ clientRef: null }, { clientRef: null }] },
    });
  });

  it('accepts a 400-item batch proposal under default inbound limits', async () => {
    const state = deps();
    const principal = credential({
      executionMode: 'auto',
      grants: [{ operationId: 'fixture.write', constraints: { id: { kind: 'pattern', regex: 'item-[0-9]+' } } }],
    });
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'large batch' }));
    const items = Array.from({ length: 400 }, (_, index) => ({
      operationId: 'fixture.write',
      input: { id: `item-${index}` },
      clientRef: `item-${index}`,
    }));

    const proposed = await proposeOperation(state.deps, actor(principal), projectId, { items });
    if (!proposed.ok) throw new Error(`${proposed.error.code}: ${proposed.error.message}`);
    expect(proposed.value.records).toEqual(expect.arrayContaining([expect.objectContaining({ clientRef: 'item-399' })]));
    await expect(submitProject(state.deps, actor(principal), projectId)).resolves.toMatchObject({
      ok: true,
      value: { executorEnqueued: true, project: { status: 'executing' } },
    });
    expect(state.records.size).toBe(400);
    expect(state.enqueued).toEqual([projectId]);
  });

  it('denies proposal failures with an audit event and no operation record', async () => {
    const state = deps({ scopes: [] });
    const principal = credential();
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));

    await expect(
      proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.write', input: { id: 'item-1' } }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'scope_missing' },
    });
    expect([...state.records.values()]).toHaveLength(0);
    expect(state.audit.at(-1)).toMatchObject({
      action: 'operation.proposed',
      payload: { denied: true, error: { code: 'scope_missing' } },
    });
  });

  it('blocks submit when agent writes are disabled without freezing the draft', async () => {
    const state = deps({ killSwitch: 'agent-writes' });
    const principal = credential();
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    state.records.set('00000000-0000-4000-8000-000000000211', {
      id: '00000000-0000-4000-8000-000000000211',
      projectId,
      sequence: null,
      operationId: 'fixture.write',
      kind: 'write',
      clientRef: null,
      input: { id: 'item-1' },
      inputHash: 'hash',
      status: 'proposed',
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
      decidedAt: null,
      startedAt: null,
      finishedAt: null,
    });

    await expect(submitProject(state.deps, actor(principal), projectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden', message: 'Agent writes are disabled' },
    });
    expect(state.projects.get(projectId)?.status).toBe('draft');
    expect(state.records.get('00000000-0000-4000-8000-000000000211')?.status).toBe('proposed');
    expect(state.enqueued).toEqual([]);
    expect(state.audit.map((event) => event.action)).not.toContain('project.submitted');
  });

  it('fails closed across the proposal authorization chain', async () => {
    const cases = [
      {
        state: deps({ killSwitch: 'agent-writes' }),
        principal: credential(),
        item: { operationId: 'fixture.write', input: { id: 'item-1' } },
        code: 'forbidden',
      },
      {
        state: deps(),
        principal: credential({ revokedAt: now }),
        item: { operationId: 'fixture.write', input: { id: 'item-1' } },
        code: 'credential_expired',
      },
      {
        state: deps(),
        principal: credential({ expiresAt: now }),
        item: { operationId: 'fixture.write', input: { id: 'item-1' } },
        code: 'credential_expired',
      },
      {
        state: deps(),
        principal: credential(),
        item: { operationId: 'fixture.missing', input: { id: 'item-1' } },
        code: 'not_found',
      },
      {
        state: deps(),
        principal: credential({ grants: [] }),
        item: { operationId: 'fixture.write', input: { id: 'item-1' } },
        code: 'forbidden',
      },
      {
        state: deps(),
        principal: credential(),
        item: { operationId: 'fixture.write', input: { id: 1 } },
        code: 'validation',
      },
      {
        state: deps(),
        principal: credential(),
        item: { operationId: 'fixture.write', input: { id: 'item-1', label: 'unconstrained' } },
        code: 'constraint_violation',
      },
      {
        state: deps({ connectionMissing: true }),
        principal: credential(),
        item: { operationId: 'fixture.write', input: { id: 'item-1' } },
        code: 'not_found',
      },
      {
        state: deps({ connectionStatus: 'needs_reconnect' }),
        principal: credential(),
        item: { operationId: 'fixture.write', input: { id: 'item-1' } },
        code: 'reauth_required',
      },
    ] satisfies readonly {
      state: ReturnType<typeof deps>;
      principal: Credential;
      item: { operationId: string; input: { readonly [key: string]: JsonValue } };
      code: string;
    }[];

    for (const item of cases) {
      const projectId = projectIdFrom(await createProject(item.state.deps, actor(item.principal), { name: 'batch' }));
      const result = await proposeOperation(item.state.deps, actor(item.principal), projectId, item.item);
      expect(result).toMatchObject({ ok: false, error: { code: item.code } });
      expect([...item.state.records.values()]).toHaveLength(0);
    }
  });

  it('denies auto credentials that reach a non-reversible descriptor', async () => {
    const state = deps();
    const principal = credential({
      executionMode: 'auto',
      grants: [{ operationId: 'fixture.irreversible', constraints: { id: { kind: 'pattern', regex: '.+' } } }],
    });
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));

    await expect(
      proposeOperation(state.deps, actor(principal), projectId, {
        operationId: 'fixture.irreversible',
        input: { id: 'item-1' },
      }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'approval_required' },
    });
    expect([...state.records.values()]).toHaveLength(0);
  });

  it('rejects read-only proposals and new proposals after submit', async () => {
    const state = deps();
    const principal = credential({ grants: [{ operationId: 'fixture.read', constraints: { id: { kind: 'pattern', regex: '.+' } } }] });
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));

    await expect(
      proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.read', input: { id: 'item-1' } }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Read-only operations must use /api/read' },
    });

    const writePrincipal = credential();
    const existingProject = state.projects.get(projectId);
    if (existingProject === undefined) throw new Error('expected project');
    state.projects.set(projectId, { ...existingProject, credentialId: writePrincipal.id });
    await proposeOperation(state.deps, actor(writePrincipal), projectId, {
      operationId: 'fixture.write',
      input: { id: 'item-1' },
    });
    await submitProject(state.deps, actor(writePrincipal), projectId);
    await expect(
      proposeOperation(state.deps, actor(writePrincipal), projectId, {
        operationId: 'fixture.write',
        input: { id: 'item-2' },
      }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict' },
    });
  });

  it('freezes approval projects with dense write sequences and awaits the owner', async () => {
    const state = deps();
    const principal = credential({
      grants: [
        { operationId: 'fixture.write', constraints: { id: { kind: 'pattern', regex: '.+' } } },
        { operationId: 'fixture.irreversible', constraints: { id: { kind: 'pattern', regex: '.+' } } },
      ],
    });
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.write', input: { id: '1' } });
    await proposeOperation(state.deps, actor(principal), projectId, {
      operationId: 'fixture.irreversible',
      input: { id: '2' },
    });

    await expect(submitProject(state.deps, actor(principal), projectId)).resolves.toMatchObject({
      ok: true,
      value: { project: { status: 'submitted' }, awaiting: 'owner', executorEnqueued: false },
    });
    expect([...state.records.values()].map((record) => record.sequence)).toEqual([1, 2]);
    expect(state.enqueued).toEqual([]);
  });

  it('enqueues an awaiting-approval notification after an approval submit commits, and none for auto submits', async () => {
    const events: NotificationEvent[] = [];
    const notifier: NotifierPort = {
      enabled: true,
      enqueue: (event) => {
        events.push(event);
        return Promise.resolve({ deliveryId: '00000000-0000-4000-8000-0000000000f1' });
      },
      lastDeliveryFailed: () => Promise.resolve(false),
    };
    const approvalState = deps();
    const approver = credential();
    const approvalProject = projectIdFrom(await createProject(approvalState.deps, actor(approver), { name: 'Quarterly invoices' }));
    await proposeOperation(approvalState.deps, actor(approver), approvalProject, { operationId: 'fixture.write', input: { id: '1' } });
    await proposeOperation(approvalState.deps, actor(approver), approvalProject, { operationId: 'fixture.write', input: { id: '2' } });
    const submitted = await submitProject({ ...approvalState.deps, notifier }, actor(approver), approvalProject);
    expect(submitted.ok).toBe(true);
    expect(events).toEqual([
      {
        event: 'project.awaiting_approval',
        projectId: approvalProject,
        connectionId,
        counts: { items: 2, awaitingApproval: 2, failed: 0 },
        status: 'submitted',
      },
    ]);

    const emptyProject = projectIdFrom(await createProject(approvalState.deps, actor(approver), { name: 'nothing' }));
    await expect(submitProject({ ...approvalState.deps, notifier }, actor(approver), emptyProject)).resolves.toMatchObject({ ok: true });

    const autoState = deps();
    const autoPrincipal = credential({ executionMode: 'auto' });
    const autoProject = projectIdFrom(await createProject(autoState.deps, actor(autoPrincipal), { name: 'batch' }));
    await proposeOperation(autoState.deps, actor(autoPrincipal), autoProject, { operationId: 'fixture.write', input: { id: '1' } });
    await expect(submitProject({ ...autoState.deps, notifier }, actor(autoPrincipal), autoProject)).resolves.toMatchObject({ ok: true });
    expect(events).toHaveLength(1);
  });

  it('freezes auto projects, approves items and enqueues execution immediately', async () => {
    const state = deps();
    const principal = credential({ executionMode: 'auto' });
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.write', input: { id: '1' } });

    await expect(submitProject(state.deps, actor(principal), projectId)).resolves.toMatchObject({
      ok: true,
      value: { project: { status: 'executing' }, executorEnqueued: true },
    });
    expect([...state.records.values()].map((record) => record.status)).toEqual(['approved']);
    expect(state.enqueued).toEqual([projectId]);
  });

  it('returns executor enqueue failures after freezing auto projects', async () => {
    const state = deps({ enqueueFails: true });
    const principal = credential({ executionMode: 'auto' });
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.write', input: { id: '1' } });

    await expect(submitProject(state.deps, actor(principal), projectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'internal' },
    });
    expect(state.enqueued).toEqual([projectId]);
  });

  it('previews then approves per item with exact approval bindings and reject overrides', async () => {
    const principal = credential({
      grants: [
        { operationId: 'fixture.write', constraints: { id: { kind: 'pattern', regex: '.+' } } },
        { operationId: 'fixture.irreversible', constraints: { id: { kind: 'pattern', regex: '.+' } } },
      ],
    });
    const state = deps({ credential: principal });
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    const approvedId = recordIdFrom(
      await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.write', input: { id: '1' } }),
    );
    const rejectedId = recordIdFrom(
      await proposeOperation(state.deps, actor(principal), projectId, {
        operationId: 'fixture.irreversible',
        input: { id: '2' },
      }),
    );
    const submitted = await submitProject(state.deps, actor(principal), projectId);
    const expectedProjectHash = submitted.ok ? submitted.value.project.projectHash ?? '' : '';

    const previewed = await previewProject(state.deps, owner, projectId);
    expect(previewed).toMatchObject({ ok: true });
    expect(previewed.ok ? previewed.value.operations.find((record) => record.id === approvedId) : null).toMatchObject({
      id: approvedId,
      previewedAt: now,
      preStateHash: 'hash:{}',
    });
    await expect(
      approveProject(state.deps, owner, projectId, {
        expectedProjectHash,
        expectedItems: [{ operationRecordId: approvedId, preStateHash: 'hash:stale' }],
      }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'approval_invalid', message: 'Preview changed since review' },
    });
    await expect(
      approveProject(state.deps, owner, projectId, { expectedProjectHash, rejectItemIds: [rejectedId], allowStale: true }),
    ).resolves.toMatchObject({
      ok: true,
      value: {
        project: { status: 'executing' },
        operations: [
          { id: approvedId, status: 'approved' },
          { id: rejectedId, status: 'rejected' },
        ],
        executorEnqueued: true,
      },
    });

    const approvals = [...state.approvals.values()];
    expect(approvals).toHaveLength(1);
    expect(approvals[0]).toMatchObject({
      projectId,
      operationRecordId: approvedId,
      decision: 'approve',
      boundCredentialId: credentialId,
      boundOperationId: 'fixture.write',
      boundInputHash: 'hash:{"id":"1"}',
      boundResourceIds: [],
      boundConstraintsHash: 'hash:{"credentialId":"00000000-0000-4000-8000-000000000002","grant":{"constraints":{"id":{"kind":"pattern","regex":".+"}},"operationId":"fixture.write"},"operationId":"fixture.write","revokedAt":null}',
      boundRegistryVersion: '1',
      boundPreStateHash: 'hash:{}',
      allowStale: true,
      expiresAt: '2026-09-22T09:00:00.000Z',
      consumedAt: null,
      decidedAt: now,
    });
    expect(state.enqueued).toEqual([projectId]);
    expect(state.audit.find((event) => event.action === 'approval.granted')?.payload).toMatchObject({ allowStale: true });
    expect(state.audit.map((event) => event.action)).toContain('approval.rejected');
  });

  it('marks an all-rejected approval decision as rejected', async () => {
    const state = deps();
    const principal = credential();
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    const recordId = recordIdFrom(
      await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.write', input: { id: '1' } }),
    );
    const submitted = await submitProject(state.deps, actor(principal), projectId);
    const expectedProjectHash = submitted.ok ? submitted.value.project.projectHash ?? '' : '';

    await expect(
      approveProject(state.deps, owner, projectId, { expectedProjectHash, rejectItemIds: [recordId] }),
    ).resolves.toMatchObject({
      ok: true,
      value: {
        project: { status: 'rejected' },
        operations: [{ id: recordId, status: 'rejected' }],
        executorEnqueued: true,
      },
    });
  });

  it('fails approval closed on hash mismatches and missing or stale previews', async () => {
    const state = deps();
    const principal = credential();
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    const recordId = recordIdFrom(
      await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.write', input: { id: '1' } }),
    );
    const submitted = await submitProject(state.deps, actor(principal), projectId);
    const expectedProjectHash = submitted.ok ? submitted.value.project.projectHash ?? '' : '';

    await expect(approveProject(state.deps, owner, projectId, { expectedProjectHash: 'changed' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'approval_invalid', message: 'Project changed since preview' },
    });
    await expect(approveProject(state.deps, owner, projectId, { expectedProjectHash })).resolves.toMatchObject({
      ok: false,
      error: { code: 'approval_invalid', message: 'Preview required' },
    });

    await previewProject(state.deps, owner, projectId);
    const record = state.records.get(recordId);
    if (record === undefined) throw new Error('expected record');
    state.records.set(recordId, { ...record, previewedAt: '2026-09-22T07:44:59.000Z' });
    await expect(approveProject(state.deps, owner, projectId, { expectedProjectHash })).resolves.toMatchObject({
      ok: false,
      error: { code: 'approval_invalid', message: 'Preview required' },
    });
  });

  it.each([
    { label: 'preview', options: { previewFails: true } },
    { label: 'capture', options: { captureFails: true } },
  ])('renders a failed $label as unavailable and refuses to approve the item', async ({ options }) => {
    const state = deps(options);
    const principal = credential();
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    const recordId = recordIdFrom(
      await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.write', input: { id: '1' } }),
    );
    const submitted = await submitProject(state.deps, actor(principal), projectId);
    const expectedProjectHash = submitted.ok ? submitted.value.project.projectHash ?? '' : '';

    const previewed = await previewProject(state.deps, owner, projectId);

    expect(previewed.ok ? previewed.value.operations.find((record) => record.id === recordId) : null).toMatchObject({
      preview: { block: { kind: 'unavailable', reason: 'Preview is unavailable' }, untrusted: [] },
      previewedAt: now,
      preStateHash: null,
    });
    await expect(approveProject(state.deps, owner, projectId, { expectedProjectHash })).resolves.toMatchObject({
      ok: false,
      error: { code: 'approval_invalid' },
    });
  });

  it('renders unavailable when target state changes between capture and preview', async () => {
    let captures = 0;
    const state = deps({
      descriptors: [
        {
          meta: writeMeta,
          handlers: {
            ...writeHandlers,
            captureState: () => Promise.resolve(ok({ version: captures++ })),
          },
        },
      ],
    });
    const principal = credential();
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    const recordId = recordIdFrom(
      await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.write', input: { id: '1' } }),
    );
    const submitted = await submitProject(state.deps, actor(principal), projectId);
    const expectedProjectHash = submitted.ok ? submitted.value.project.projectHash ?? '' : '';

    const previewed = await previewProject(state.deps, owner, projectId);

    expect(previewed.ok ? previewed.value.operations.find((record) => record.id === recordId) : null).toMatchObject({
      preview: { block: { kind: 'unavailable' } },
      preStateHash: null,
    });
    await expect(approveProject(state.deps, owner, projectId, { expectedProjectHash })).resolves.toMatchObject({
      ok: false,
      error: { code: 'approval_invalid' },
    });
  });

  it('checks containment at proposal and previews with an unmetered owner context before rendering', async () => {
    let previewCalls = 0;
    let captureCalls = 0;
    const containedMeta = {
      ...writeMeta,
      input: z.strictObject({ id: z.string(), name: z.string().optional() }),
      constrainable: [
        {
          path: 'id',
          containment: { relation: 'fixture.parents', self: 'allowed', required: true },
        },
        { path: 'name' },
      ],
    } satisfies ConnectionOperationMeta;
    const descriptor = {
      meta: containedMeta,
      handlers: {
        ...writeHandlers,
        preview: () => {
          previewCalls += 1;
          return Promise.resolve(ok({
            block: {
              kind: 'group',
              blocks: [
                { kind: 'resource', provider: 'fixture', id: 'leaf', title: 'Leaf', meta: { shared: 'no' }, metaOrigin: 'provider' },
                { kind: 'count', label: 'Contained', value: 1 },
              ],
            },
            untrusted: [],
          }));
        },
        captureState: () => {
          captureCalls += 1;
          return Promise.resolve(ok({}));
        },
      },
    } satisfies ConnectionOperationDescriptor;
    const principal = credential({
      grants: [
        {
          operationId: 'fixture.write',
          constraints: {
            id: { kind: 'within', roots: ['root'], allowShared: true, required: true },
            name: { kind: 'pattern', regex: '.+' },
          },
        },
      ],
    });
    const state = deps({ credential: principal, descriptors: [descriptor] });
    const resolver = (ids: readonly string[], sharedHop: string | null = null): ContainmentResolverPort => ({
      chain: async (ctx) => {
        const quota = await ctx.quota.consumeOutboundCall();
        if (!quota.ok) return quota;
        await ctx.audit.providerCall({ callKind: 'resolve', request: { ids: [...ids] }, response: { ok: true } });
        return ok({ kind: 'resolved', ids, sharedHop });
      },
    });
    state.deps.containmentResolver = resolver(['leaf', 'outside']);
    const containedProjectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));

    state.deps.containmentResolver = undefined;
    await expect(
      proposeOperation(state.deps, actor(principal), containedProjectId, {
        operationId: 'fixture.write',
        input: { id: 'leaf', name: 'Report' },
      }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Containment resolver is not configured' },
    });

    state.deps.containmentResolver = resolver(['leaf', 'outside']);
    await expect(
      proposeOperation(state.deps, actor(principal), containedProjectId, {
        operationId: 'fixture.write',
        input: { id: 'leaf', name: 'Report' },
      }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'constraint_violation', details: { reason: 'outside_containment' } },
    });

    state.deps.containmentResolver = resolver(['leaf', 'root']);
    const recordId = recordIdFrom(
      await proposeOperation(state.deps, actor(principal), containedProjectId, {
        operationId: 'fixture.write',
        input: { id: 'leaf', name: 'Report' },
      }),
    );
    await submitProject(state.deps, actor(principal), containedProjectId);
    state.deps.rateLimits.checkOutboundCall = () => Promise.resolve(err(rateLimited()));
    state.deps.containmentResolver = resolver(['leaf', 'shared', 'root'], 'shared');

    const previewed = await previewProject(state.deps, owner, containedProjectId);

    expect(previewed.ok ? previewed.value.operations.find((record) => record.id === recordId) : null).toMatchObject({
      preview: {
        block: {
          kind: 'group',
          blocks: [
            { kind: 'resource', id: 'leaf', meta: { shared: 'yes', sharedVia: 'shared' } },
            { kind: 'count', label: 'Contained', value: 1 },
          ],
        },
        untrusted: [],
      },
      preStateHash: 'hash:{}',
    });
    expect(previewCalls).toBe(1);
    expect(captureCalls).toBe(2);
    expect(state.audit.filter((event) => event.callKind === 'resolve')).toHaveLength(3);
  });

  it('shares one containment memo across every item of a proposal batch', async () => {
    const containedMeta = {
      ...writeMeta,
      input: z.strictObject({ id: z.string() }),
      constrainable: [{ path: 'id', containment: { relation: 'fixture.parents', self: 'allowed', required: true } }],
    } satisfies ConnectionOperationMeta;
    const descriptor = { meta: containedMeta, handlers: writeHandlers } satisfies ConnectionOperationDescriptor;
    const principal = credential({
      grants: [{ operationId: 'fixture.write', constraints: { id: { kind: 'within', roots: ['root'], allowShared: false, required: true } } }],
    });
    const state = deps({ credential: principal, descriptors: [descriptor] });
    const parents = new Map<string, string>([
      ['folder', 'middle'],
      ['middle', 'root'],
    ]);
    const parentOf = (id: string): string | null => (id.startsWith('leaf-') ? 'folder' : (parents.get(id) ?? null));
    const hops: string[] = [];
    state.deps.containmentResolver = {
      chain: (ctx, relation, id, memo, nowIso) => {
        const ids: string[] = [];
        let current: string | null = id;
        while (current !== null) {
          const cached = ids.length === 0 ? null : memo.get({ connectionId: ctx.connection.id, relation, id: current, nowIso });
          if (cached !== null && cached.kind === 'resolved') {
            return Promise.resolve(ok({ kind: 'resolved', ids: [...ids, ...cached.ids], sharedHop: null }));
          }
          hops.push(current);
          ids.push(current);
          current = parentOf(current);
        }
        ids.slice(1).forEach((ancestor, index) => {
          memo.set({ connectionId: ctx.connection.id, relation, id: ancestor, nowIso, chain: { kind: 'resolved', ids: ids.slice(index + 1), sharedHop: null } });
        });
        return Promise.resolve(ok({ kind: 'resolved', ids, sharedHop: null }));
      },
    };
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    const items = Array.from({ length: 20 }, (_value, index) => ({ operationId: 'fixture.write', input: { id: `leaf-${String(index)}` } }));

    await expect(proposeOperation(state.deps, actor(principal), projectId, { items })).resolves.toMatchObject({ ok: true });

    expect(hops).toHaveLength(20 + 3);
  });

  it('annotates previews with containment paths and names the shared hop only when it is an ancestor', async () => {
    const containedMeta = {
      ...writeMeta,
      input: z.strictObject({ id: z.string(), to: z.string() }),
      constrainable: [
        { path: 'id', containment: { relation: 'fixture.parents', self: 'allowed', required: true } },
        { path: 'to', containment: { relation: 'fixture.parents', self: 'allowed', required: true } },
      ],
    } satisfies ConnectionOperationMeta;
    const resource = (id: string, role: string) =>
      ({ kind: 'resource', role, provider: 'fixture', id, title: id, meta: {}, metaOrigin: 'provider' }) as const;
    const descriptor = {
      meta: containedMeta,
      handlers: {
        ...writeHandlers,
        preview: () =>
          Promise.resolve(ok({
            block: { kind: 'group', blocks: [resource('leaf', 'Moving'), resource('parent', 'From'), resource('team', 'To')] },
            untrusted: [],
          })),
        captureState: () => Promise.resolve(ok({})),
      },
    } satisfies ConnectionOperationDescriptor;
    const within = { kind: 'within' as const, roots: ['root'], allowShared: true, required: true };
    const principal = credential({ grants: [{ operationId: 'fixture.write', constraints: { id: within, to: within } }] });
    const state = deps({ credential: principal, descriptors: [descriptor] });
    const chains: Record<string, Extract<ContainmentChain, { kind: 'resolved' }>> = {
      leaf: { kind: 'resolved', ids: ['leaf', 'parent', 'shared-folder', 'root'], names: ['Leaf', 'Parent', 'Team share', 'My Drive'], sharedHop: 'shared-folder' },
      team: { kind: 'resolved', ids: ['team', 'root'], names: ['Team', 'My Drive'], sharedHop: 'team' },
    };
    state.deps.containmentResolver = {
      chain: (_ctx, _relation, id) => Promise.resolve(ok(chains[id] ?? { kind: 'resolved', ids: [id, 'root'], sharedHop: null })),
    };
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'move' }));
    const recordId = recordIdFrom(
      await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.write', input: { id: 'leaf', to: 'team' } }),
    );
    await submitProject(state.deps, actor(principal), projectId);

    const previewed = await previewProject(state.deps, owner, projectId);

    expect(previewed.ok ? previewed.value.operations.find((record) => record.id === recordId)?.preview : null).toEqual({
      block: {
        kind: 'group',
        blocks: [
          { ...resource('leaf', 'Moving'), meta: { path: 'My Drive/Team share/Parent/Leaf', shared: 'yes', sharedVia: 'Team share' } },
          { ...resource('parent', 'From'), meta: { path: 'My Drive/Team share/Parent' } },
          { ...resource('team', 'To'), meta: { path: 'My Drive/Team', shared: 'yes' } },
        ],
      },
      untrusted: [],
    });
  });

  it('stores an unavailable preview when containment cannot be checked', async () => {
    const descriptor = {
      meta: {
        ...writeMeta,
        constrainable: [
          {
            path: 'id',
            containment: { relation: 'fixture.parents', self: 'allowed', required: true },
          },
        ],
      },
      handlers: writeHandlers,
    } satisfies ConnectionOperationDescriptor;
    const principal = credential({
      grants: [
        {
          operationId: 'fixture.write',
          constraints: { id: { kind: 'within', roots: ['root'], allowShared: false, required: true } },
        },
      ],
    });
    const state = deps({ credential: principal, descriptors: [descriptor] });
    state.deps.containmentResolver = {
      chain: () => Promise.resolve(ok({ kind: 'resolved', ids: ['leaf', 'root'], sharedHop: null })),
    };
    const containedProjectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    const containedRecordId = recordIdFrom(
      await proposeOperation(state.deps, actor(principal), containedProjectId, {
        operationId: 'fixture.write',
        input: { id: 'leaf' },
      }),
    );
    await submitProject(state.deps, actor(principal), containedProjectId);
    state.deps.containmentResolver = undefined;

    await expect(previewProject(state.deps, owner, containedProjectId)).resolves.toMatchObject({
      ok: true,
      value: {
        operations: [
          {
            id: containedRecordId,
            preview: { block: { kind: 'unavailable' }, untrusted: [] },
            preStateHash: null,
          },
        ],
      },
    });
  });

  it('reuses a fresh stored preview instead of rendering it again', async () => {
    const state = deps({ storePreviewMissing: true, updateProjectHash: true });
    const principal = credential();
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    const recordId = recordIdFrom(
      await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.write', input: { id: '1' } }),
    );
    await submitProject(state.deps, actor(principal), projectId);
    const record = state.records.get(recordId);
    if (record === undefined) throw new Error('expected record');
    state.records.set(recordId, {
      ...record,
      preview: { block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] },
      previewedAt: now,
      preStateHash: 'hash:{}',
    });

    await expect(previewProject(state.deps, owner, projectId)).resolves.toMatchObject({
      ok: true,
      value: { operations: [{ id: recordId, previewedAt: now }] },
    });
  });

  it('refuses to approve a capture-capable item whose anchor is missing', async () => {
    const state = deps();
    const principal = credential();
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    const recordId = recordIdFrom(
      await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.write', input: { id: '1' } }),
    );
    const submitted = await submitProject(state.deps, actor(principal), projectId);
    const expectedProjectHash = submitted.ok ? submitted.value.project.projectHash ?? '' : '';
    await previewProject(state.deps, owner, projectId);
    const record = state.records.get(recordId);
    if (record === undefined) throw new Error('expected record');
    state.records.set(recordId, { ...record, preStateHash: null });

    await expect(approveProject(state.deps, owner, projectId, { expectedProjectHash })).resolves.toMatchObject({
      ok: false,
      error: { code: 'approval_invalid', message: 'Preview required' },
    });
  });

  it('fails preview and approval closed across owner workflow edge cases', async () => {
    const principal = credential();
    const previewConnectionMissing = deps({ connectionMissing: true });
    const previewProjectId = projectIdFrom(await createProject(previewConnectionMissing.deps, actor(principal), { name: 'batch' }));
    await proposeOperation(previewConnectionMissing.deps, actor(principal), previewProjectId, {
      operationId: 'fixture.write',
      input: { id: '1' },
    });
    await submitProject(previewConnectionMissing.deps, actor(principal), previewProjectId);
    await expect(previewProject(previewConnectionMissing.deps, owner, previewProjectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const previewDescriptorMissing = deps();
    const descriptorProjectId = projectIdFrom(await createProject(previewDescriptorMissing.deps, actor(principal), { name: 'batch' }));
    const descriptorRecordId = recordIdFrom(
      await proposeOperation(previewDescriptorMissing.deps, actor(principal), descriptorProjectId, {
        operationId: 'fixture.write',
        input: { id: '1' },
      }),
    );
    await submitProject(previewDescriptorMissing.deps, actor(principal), descriptorProjectId);
    const descriptorRecord = previewDescriptorMissing.records.get(descriptorRecordId);
    if (descriptorRecord === undefined) throw new Error('expected descriptor record');
    previewDescriptorMissing.records.set(descriptorRecordId, { ...descriptorRecord, operationId: 'fixture.missing' });
    await expect(previewProject(previewDescriptorMissing.deps, owner, descriptorProjectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const previewStoreMissing = deps({ storePreviewMissing: true });
    const storeProjectId = projectIdFrom(await createProject(previewStoreMissing.deps, actor(principal), { name: 'batch' }));
    await proposeOperation(previewStoreMissing.deps, actor(principal), storeProjectId, {
      operationId: 'fixture.write',
      input: { id: '1' },
    });
    await submitProject(previewStoreMissing.deps, actor(principal), storeProjectId);
    await expect(previewProject(previewStoreMissing.deps, owner, storeProjectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    await expect(previewProject(deps().deps, owner, '00000000-0000-4000-8000-000000000404')).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const refreshMissing = deps({ previewRefreshMissing: true });
    const refreshMissingProjectId = projectIdFrom(await createProject(refreshMissing.deps, actor(principal), { name: 'batch' }));
    await proposeOperation(refreshMissing.deps, actor(principal), refreshMissingProjectId, {
      operationId: 'fixture.write',
      input: { id: '1' },
    });
    await submitProject(refreshMissing.deps, actor(principal), refreshMissingProjectId);
    await expect(previewProject(refreshMissing.deps, owner, refreshMissingProjectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const approvalState = deps({ credentialMissing: true });
    const approvalProjectId = projectIdFrom(await createProject(approvalState.deps, actor(principal), { name: 'batch' }));
    await proposeOperation(approvalState.deps, actor(principal), approvalProjectId, {
      operationId: 'fixture.write',
      input: { id: '1' },
    });
    const submitted = await submitProject(approvalState.deps, actor(principal), approvalProjectId);
    const expectedProjectHash = submitted.ok ? submitted.value.project.projectHash ?? '' : '';
    await expect(approveProject(approvalState.deps, owner, approvalProjectId, { expectedProjectHash })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(
      approveProject(deps().deps, actor(principal), approvalProjectId, { expectedProjectHash }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
    const invalidRejectState = deps();
    const invalidRejectProjectId = projectIdFrom(await createProject(invalidRejectState.deps, actor(principal), { name: 'batch' }));
    await proposeOperation(invalidRejectState.deps, actor(principal), invalidRejectProjectId, {
      operationId: 'fixture.write',
      input: { id: '1' },
    });
    const invalidRejectSubmitted = await submitProject(invalidRejectState.deps, actor(principal), invalidRejectProjectId);
    const invalidRejectHash = invalidRejectSubmitted.ok ? invalidRejectSubmitted.value.project.projectHash ?? '' : '';
    await expect(
      approveProject(invalidRejectState.deps, owner, invalidRejectProjectId, {
        expectedProjectHash: invalidRejectHash,
        rejectItemIds: ['00000000-0000-4000-8000-000000000999'],
      }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'approval_invalid' },
    });

    const approvalDescriptorMissing = deps();
    const approvalDescriptorProjectId = projectIdFrom(await createProject(approvalDescriptorMissing.deps, actor(principal), { name: 'batch' }));
    const approvalDescriptorRecordId = recordIdFrom(
      await proposeOperation(approvalDescriptorMissing.deps, actor(principal), approvalDescriptorProjectId, {
        operationId: 'fixture.write',
        input: { id: '1' },
      }),
    );
    const approvalDescriptorSubmitted = await submitProject(approvalDescriptorMissing.deps, actor(principal), approvalDescriptorProjectId);
    const approvalDescriptorHash = approvalDescriptorSubmitted.ok ? approvalDescriptorSubmitted.value.project.projectHash ?? '' : '';
    const approvalDescriptorRecord = approvalDescriptorMissing.records.get(approvalDescriptorRecordId);
    if (approvalDescriptorRecord === undefined) throw new Error('expected approval descriptor record');
    approvalDescriptorMissing.records.set(approvalDescriptorRecordId, {
      ...approvalDescriptorRecord,
      operationId: 'fixture.missing',
      preview: { block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] },
      previewedAt: now,
    });
    await expect(approveProject(approvalDescriptorMissing.deps, owner, approvalDescriptorProjectId, { expectedProjectHash: approvalDescriptorHash })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('reports approval transaction and queue failures without minting a fake success', async () => {
    const conflictState = deps({ approveConflict: true });
    const principal = credential();
    const conflictProjectId = projectIdFrom(await createProject(conflictState.deps, actor(principal), { name: 'batch' }));
    await proposeOperation(conflictState.deps, actor(principal), conflictProjectId, { operationId: 'fixture.write', input: { id: '1' } });
    const conflictSubmitted = await submitProject(conflictState.deps, actor(principal), conflictProjectId);
    const conflictHash = conflictSubmitted.ok ? conflictSubmitted.value.project.projectHash ?? '' : '';
    await previewProject(conflictState.deps, owner, conflictProjectId);
    await expect(approveProject(conflictState.deps, owner, conflictProjectId, { expectedProjectHash: conflictHash })).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict' },
    });

    const missingState = deps({ approveMissing: true });
    const missingProjectId = projectIdFrom(await createProject(missingState.deps, actor(principal), { name: 'batch' }));
    await proposeOperation(missingState.deps, actor(principal), missingProjectId, { operationId: 'fixture.write', input: { id: '1' } });
    const missingSubmitted = await submitProject(missingState.deps, actor(principal), missingProjectId);
    const missingHash = missingSubmitted.ok ? missingSubmitted.value.project.projectHash ?? '' : '';
    await previewProject(missingState.deps, owner, missingProjectId);
    await expect(approveProject(missingState.deps, owner, missingProjectId, { expectedProjectHash: missingHash })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const queueState = deps({ enqueueFails: true });
    const queueProjectId = projectIdFrom(await createProject(queueState.deps, actor(principal), { name: 'batch' }));
    await proposeOperation(queueState.deps, actor(principal), queueProjectId, { operationId: 'fixture.write', input: { id: '1' } });
    const queueSubmitted = await submitProject(queueState.deps, actor(principal), queueProjectId);
    const queueHash = queueSubmitted.ok ? queueSubmitted.value.project.projectHash ?? '' : '';
    await previewProject(queueState.deps, owner, queueProjectId);
    await expect(approveProject(queueState.deps, owner, queueProjectId, { expectedProjectHash: queueHash })).resolves.toMatchObject({
      ok: false,
      error: { code: 'internal' },
    });
  });

  it('denies hidden approvals and missing grant bindings', async () => {
    const principal = credential();
    const hiddenState = deps();
    await expect(
      approveProject(hiddenState.deps, owner, '00000000-0000-4000-8000-000000000404', { expectedProjectHash: 'hash' }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const missingGrantState = deps();
    const projectId = projectIdFrom(await createProject(missingGrantState.deps, actor(principal), { name: 'batch' }));
    const recordId = recordIdFrom(
      await proposeOperation(missingGrantState.deps, actor(principal), projectId, {
        operationId: 'fixture.write',
        input: { id: '1' },
      }),
    );
    const submitted = await submitProject(missingGrantState.deps, actor(principal), projectId);
    const expectedProjectHash = submitted.ok ? submitted.value.project.projectHash ?? '' : '';
    const record = missingGrantState.records.get(recordId);
    if (record === undefined) throw new Error('expected grant record');
    missingGrantState.records.set(recordId, {
      ...record,
      operationId: 'fixture.irreversible',
      preview: { block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] },
      previewedAt: now,
    });
    await expect(approveProject(missingGrantState.deps, owner, projectId, { expectedProjectHash })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('rejects only through owner capability and reports disappearing projects', async () => {
    const state = deps({ rejectMissing: true });
    const principal = credential();
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));

    await expect(rejectProject(state.deps, actor(principal), projectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
    await expect(rejectProject(state.deps, owner, '00000000-0000-4000-8000-000000000404')).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(rejectProject(state.deps, owner, projectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const conflictState = deps();
    const conflictProjectId = projectIdFrom(await createProject(conflictState.deps, actor(principal), { name: 'draft' }));
    await expect(rejectProject(conflictState.deps, owner, conflictProjectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict' },
    });
  });

  it('validates every approval binding condition independently', () => {
    const state = deps();
    const descriptor = state.deps.registry.get('fixture.write');
    if (descriptor === null) throw new Error('expected descriptor');
    const principal = credential();
    const record: OperationRecordPlaintext = {
      id: '00000000-0000-4000-8000-000000000501',
      projectId: '00000000-0000-4000-8000-000000000502',
      sequence: 1,
      operationId: 'fixture.write',
      kind: 'write',
      clientRef: null,
      input: { id: '1' },
      inputHash: 'hash:{"id":"1"}',
      status: 'approved',
      preState: null,
      preStateHash: 'state-hash',
      preStatePurgedAt: null,
      preview: { block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] },
      previewedAt: now,
      resultPreview: null,
      result: null,
      error: null,
      attempts: 0,
      undoesOperationId: null,
      undoneByOperationId: null,
      boundRegistryVersion: null,
      proposedAt: now,
      decidedAt: null,
      startedAt: null,
      finishedAt: null,
    };
    const constraintsHash = 'hash:{"credentialId":"00000000-0000-4000-8000-000000000002","grant":{"constraints":{"id":{"kind":"pattern","regex":".+"}},"operationId":"fixture.write"},"operationId":"fixture.write","revokedAt":null}';
    const approval: Approval = {
      id: '00000000-0000-4000-8000-000000000503',
      projectId: record.projectId ?? '',
      operationRecordId: record.id,
      decision: 'approve',
      boundCredentialId: principal.id,
      boundOperationId: record.operationId,
      boundInputHash: record.inputHash,
      boundResourceIds: [],
      boundConstraintsHash: constraintsHash,
      boundRegistryVersion: descriptor.meta.version,
      boundPreStateHash: record.preStateHash,
      allowStale: false,
      nonce: 'nonce',
      expiresAt: later,
      consumedAt: null,
      decidedAt: now,
    };

    expect(validateApproval({ approval, credential: principal, descriptor, hasher: state.deps.hasher, nowIso: now, record })).toEqual(
      ok(undefined),
    );
    const cases = [
      { approval: { ...approval, boundInputHash: 'changed' }, record, label: 'input' },
      { approval: { ...approval, boundOperationId: 'fixture.changed' }, record, label: 'operation' },
      { approval: { ...approval, boundCredentialId: otherCredentialId }, record, label: 'credential' },
      { approval: { ...approval, boundResourceIds: ['changed'] }, record, label: 'resource' },
      { approval, credential: { ...principal, revokedAt: now }, record, label: 'constraints' },
      { approval: { ...approval, boundRegistryVersion: '2' }, record, label: 'version' },
      { approval: { ...approval, operationRecordId: otherCredentialId }, record, label: 'record' },
      { approval: { ...approval, expiresAt: now }, record, label: 'expiry' },
      { approval, record: { ...record, inputHash: 'mutated' }, label: 'mutated-input' },
    ];
    for (const item of cases) {
      expect(
        validateApproval({
          approval: item.approval,
          credential: item.credential ?? principal,
          descriptor,
          hasher: state.deps.hasher,
          nowIso: now,
          record: item.record,
        }),
      ).toMatchObject({ ok: false, error: { code: 'approval_invalid' } });
    }
  });

  it('rejects every proposed item idempotently', async () => {
    const state = deps();
    const principal = credential();
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.write', input: { id: '1' } });
    await submitProject(state.deps, actor(principal), projectId);

    await expect(rejectProject(state.deps, owner, projectId)).resolves.toMatchObject({
      ok: true,
      value: { project: { status: 'rejected' }, operations: [{ status: 'rejected' }] },
    });
    expect(state.audit.filter((event) => event.action === 'project.rejected')).toMatchObject([
      { actor: { kind: 'owner' }, subject: { projectId }, payload: { projectId, status: 'rejected' } },
    ]);
    await expect(rejectProject(state.deps, owner, projectId)).resolves.toMatchObject({
      ok: true,
      value: { project: { status: 'rejected' }, operations: [{ status: 'rejected' }] },
    });
  });

  it('rejects auto submit when a write is no longer proposed', async () => {
    const state = deps();
    const principal = credential({ executionMode: 'auto' });
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    const recordId = recordIdFrom(
      await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.write', input: { id: '1' } }),
    );
    const record = state.records.get(recordId);
    if (record === undefined) throw new Error('expected proposed record');
    state.records.set(recordId, { ...record, status: 'approved' });

    await expect(submitProject(state.deps, actor(principal), projectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict' },
    });
  });

  it('rejects submit for expired and hidden projects', async () => {
    const expiredState = deps({ clock: later });
    const principal = credential();
    const expiredProject: Project = {
      id: '00000000-0000-4000-8000-000000000401',
      name: 'expired',
      credentialId,
      connectionId,
      status: 'submitted',
      note: null,
      createdAt: now,
      submittedAt: now,
      decidedAt: null,
      startedAt: null,
      finishedAt: null,
      expiresAt: '2026-09-22T08:30:00.000Z',
      projectHash: 'hash',
      previewedAt: null,
      boundExecutionMode: null,
      boundAllowHighRiskAuto: null,
    };
    expiredState.projects.set(expiredProject.id, expiredProject);

    await expect(submitProject(expiredState.deps, actor(principal), expiredProject.id)).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict' },
    });
    await expect(submitProject(expiredState.deps, actor(principal), '00000000-0000-4000-8000-000000000499')).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('rejects preview and approval for an expired submitted project', async () => {
    const state = deps({ clock: later });
    const principal = credential();
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    const recordId = recordIdFrom(
      await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.write', input: { id: '1' } }),
    );
    await submitProject(state.deps, actor(principal), projectId);
    const project = state.projects.get(projectId);
    const record = state.records.get(recordId);
    if (project === undefined || record === undefined || project.projectHash === null) throw new Error('expected submitted project');
    state.projects.set(projectId, { ...project, expiresAt: '2026-09-22T08:30:00.000Z' });
    state.records.set(recordId, {
      ...record,
      preview: { block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] },
      previewedAt: now,
      preStateHash: 'hash:{}',
    });

    await expect(previewProject(state.deps, owner, projectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict' },
    });
    await expect(approveProject(state.deps, owner, projectId, { expectedProjectHash: project.projectHash })).resolves.toMatchObject({
      ok: false,
      error: { code: 'approval_invalid' },
    });
  });

  it('rejects submit when the freeze detects a non-draft project', async () => {
    const state = deps();
    const principal = credential();
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.write', input: { id: '1' } });
    await cancelProject(state.deps, actor(principal), projectId);

    await expect(submitProject(state.deps, actor(principal), projectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict' },
    });
  });

  it('rejects submit when a visible project disappears during freeze', async () => {
    const state = deps({ freezeMissing: true });
    const principal = credential();
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.write', input: { id: '1' } });

    await expect(submitProject(state.deps, actor(principal), projectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('applies lazy TTL expiry on reads without requiring a sweep', async () => {
    const state = deps({ clock: later });
    const principal = credential();
    const project: Project = {
      id: '00000000-0000-4000-8000-000000000301',
      name: 'expired',
      credentialId,
      connectionId,
      status: 'submitted',
      note: null,
      createdAt: now,
      submittedAt: now,
      decidedAt: null,
      startedAt: null,
      finishedAt: null,
      expiresAt: '2026-09-22T08:30:00.000Z',
      projectHash: 'hash',
      previewedAt: null,
      boundExecutionMode: null,
      boundAllowHighRiskAuto: null,
    };
    state.projects.set(project.id, project);
    state.records.set('00000000-0000-4000-8000-000000000302', {
      id: '00000000-0000-4000-8000-000000000302',
      projectId: project.id,
      sequence: 1,
      operationId: 'fixture.write',
      kind: 'write',
      clientRef: null,
      input: { id: '1' },
      inputHash: 'hash',
      status: 'proposed',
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
      decidedAt: null,
      startedAt: null,
      finishedAt: null,
    });
    const expiringRecord = state.records.get('00000000-0000-4000-8000-000000000302');
    if (expiringRecord === undefined) throw new Error('expected expiring record');
    state.records.set('00000000-0000-4000-8000-000000000303', {
      ...expiringRecord,
      id: '00000000-0000-4000-8000-000000000303',
      kind: 'read',
      sequence: null,
      status: 'proposed',
    });
    state.records.set('00000000-0000-4000-8000-000000000304', {
      ...expiringRecord,
      id: '00000000-0000-4000-8000-000000000304',
      status: 'rejected',
    });

    await expect(getProject(state.deps, actor(principal), project.id)).resolves.toMatchObject({
      ok: true,
      value: {
        project: { status: 'expired' },
        operations: [{ status: 'expired' }, { status: 'proposed' }, { status: 'rejected' }],
      },
    });
    expect(state.projects.get(project.id)?.status).toBe('submitted');
  });

  it('keeps the derived status of projects that already ran once their TTL elapses', async () => {
    const state = deps({ clock: later });
    const principal = credential();
    const expiredProject = (id: string, name: string): Project => ({
      id,
      name,
      credentialId,
      connectionId,
      status: 'submitted',
      note: null,
      createdAt: now,
      submittedAt: now,
      decidedAt: now,
      startedAt: now,
      finishedAt: now,
      expiresAt: '2026-09-22T08:30:00.000Z',
      projectHash: 'hash',
      previewedAt: now,
      boundExecutionMode: null,
      boundAllowHighRiskAuto: null,
    });
    const record = (id: string, projectId: string, status: OperationRecordPlaintext['status']): OperationRecordPlaintext => ({
      id,
      projectId,
      sequence: 1,
      operationId: 'fixture.write',
      kind: 'write',
      clientRef: null,
      input: { id },
      inputHash: 'hash',
      status,
      preState: null,
      preStateHash: null,
      preStatePurgedAt: null,
      preview: null,
      previewedAt: null,
      resultPreview: null,
      result: null,
      error: null,
      attempts: 1,
      undoesOperationId: null,
      undoneByOperationId: null,
      boundRegistryVersion: null,
      proposedAt: now,
      decidedAt: now,
      startedAt: now,
      finishedAt: now,
    });
    const executed = expiredProject('00000000-0000-4000-8000-000000000311', 'executed');
    const partiallyFailed = expiredProject('00000000-0000-4000-8000-000000000312', 'partially failed');
    state.projects.set(executed.id, executed);
    state.projects.set(partiallyFailed.id, partiallyFailed);
    state.records.set('00000000-0000-4000-8000-000000000321', record('00000000-0000-4000-8000-000000000321', executed.id, 'executed'));
    state.records.set('00000000-0000-4000-8000-000000000322', record('00000000-0000-4000-8000-000000000322', partiallyFailed.id, 'executed'));
    state.records.set('00000000-0000-4000-8000-000000000323', record('00000000-0000-4000-8000-000000000323', partiallyFailed.id, 'failed'));

    await expect(getProject(state.deps, actor(principal), executed.id)).resolves.toMatchObject({
      ok: true,
      value: { project: { status: 'executed' } },
    });
    await expect(getProject(state.deps, actor(principal), partiallyFailed.id)).resolves.toMatchObject({
      ok: true,
      value: { project: { status: 'partially_failed' } },
    });
    const listed = await listProjects(state.deps, actor(principal));
    expect(listed.ok ? listed.value.map((project) => [project.name, project.status]) : []).toEqual(
      expect.arrayContaining([
        ['executed', 'executed'],
        ['partially failed', 'partially_failed'],
      ]),
    );
  });

  it('returns not found when cancelling a missing project', async () => {
    const state = deps();

    await expect(cancelProject(state.deps, actor(credential()), '00000000-0000-4000-8000-000000000404')).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('returns not found when a visible project disappears during cancellation', async () => {
    const state = deps({ cancelMissing: true });
    const principal = credential();
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));

    await expect(cancelProject(state.deps, actor(principal), projectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('returns conflict when cancelling a terminal project', async () => {
    const state = deps();
    const principal = credential();
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    const project = state.projects.get(projectId);
    if (project === undefined) throw new Error('expected project');
    state.projects.set(projectId, { ...project, status: 'executed' });

    await expect(cancelProject(state.deps, actor(principal), projectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict' },
    });
  });

  it('requires agent capability for agent use-cases and owner capability for owner reads', async () => {
    const state = deps();

    await expect(createProject(state.deps, owner, { name: 'nope' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
    await expect(proposeOperation(state.deps, owner, '00000000-0000-4000-8000-000000000401', { operationId: 'fixture.write', input: {} })).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
    await expect(submitProject(state.deps, owner, '00000000-0000-4000-8000-000000000401')).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
    await expect(previewProject(state.deps, actor(credential()), '00000000-0000-4000-8000-000000000401')).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
    await expect(cancelProject(state.deps, { actor: { kind: 'system' } }, '00000000-0000-4000-8000-000000000401')).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
    await expect(listProjects(state.deps, { actor: { kind: 'system' } })).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
    await expect(getProject(state.deps, { actor: { kind: 'system' } }, '00000000-0000-4000-8000-000000000401')).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
    await expect(getOperation(state.deps, { actor: { kind: 'system' } }, '00000000-0000-4000-8000-000000000401')).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
    await expect(listProjects(state.deps, owner)).resolves.toMatchObject({ ok: true });

    const principal = credential();
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    const recordId = recordIdFrom(
      await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.write', input: { id: 'message-1' } }),
    );
    await expect(getOperation(state.deps, actor(principal), recordId)).resolves.toMatchObject({
      ok: true,
      value: { id: recordId },
    });
  });
});

describe('multi-scope descriptors', () => {
  const twoScopeCredential = credential({
    grants: [{ operationId: 'fixture.two-scope', constraints: { id: { kind: 'pattern', regex: '.+' } } }],
  });

  const proposeTwoScope = async (scopes: string[]) => {
    const state = deps({ scopes, credential: twoScopeCredential });
    const created = await createProject(state.deps, actor(twoScopeCredential), { name: 'batch' });
    if (!created.ok) throw new Error(created.error.message);
    return proposeOperation(state.deps, actor(twoScopeCredential), created.value.project.id, {
      operationId: 'fixture.two-scope',
      input: { id: 'target' },
    });
  };

  it('refuses a proposal when only one of the two required scopes is granted', async () => {
    await expect(proposeTwoScope(['fixture.write'])).resolves.toMatchObject({
      ok: false,
      error: { code: 'scope_missing' },
    });
    await expect(proposeTwoScope(['fixture.extra'])).resolves.toMatchObject({
      ok: false,
      error: { code: 'scope_missing' },
    });
  });

  it('accepts a proposal once both required scopes are granted', async () => {
    await expect(proposeTwoScope(['fixture.write', 'fixture.extra'])).resolves.toMatchObject({ ok: true });
  });
});

describe('batch proposal atomicity', () => {
  it('persists nothing and names the failing item when one item of a batch is denied', async () => {
    const state = deps();
    const principal = credential({
      grants: [{ operationId: 'fixture.write', constraints: { id: { kind: 'pattern', regex: 'ok-.+' } } }],
    });
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));

    const result = await proposeOperation(state.deps, actor(principal), projectId, {
      items: [
        { operationId: 'fixture.write', clientRef: 'first', input: { id: 'ok-1' } },
        { operationId: 'fixture.write', clientRef: 'second', input: { id: 'denied' } },
        { operationId: 'fixture.write', clientRef: 'third', input: { id: 'ok-3' } },
      ],
    });

    expect(result).toMatchObject({
      ok: false,
      error: {
        code: 'constraint_violation',
        details: {
          items: [
            { index: 0, clientRef: 'first', ok: true },
            {
              index: 1,
              clientRef: 'second',
              operationId: 'fixture.write',
              ok: false,
              error: { code: 'constraint_violation', path: 'id', kind: 'pattern', reason: 'pattern_mismatch' },
            },
            { index: 2, clientRef: 'third', ok: true },
          ],
        },
      },
    });
    expect([...state.records.values()]).toHaveLength(0);
  });

  it('reports one created entry per item for a fully valid batch', async () => {
    const state = deps();
    const principal = credential();
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));

    const result = await proposeOperation(state.deps, actor(principal), projectId, {
      items: [
        { operationId: 'fixture.write', clientRef: 'first', input: { id: 'a' } },
        { operationId: 'fixture.write', input: { id: 'b' } },
      ],
    });
    if (!result.ok) throw new Error(result.error.message);

    expect(result.value.items).toMatchObject([
      { index: 0, clientRef: 'first', created: true },
      { index: 1, clientRef: null, created: true },
    ]);
    expect([...state.records.values()]).toHaveLength(2);
  });
});

describe('mode routing at submit time', () => {
  it('refuses an auto submit whose descriptor turned non-reversible after the proposal', async () => {
    const state = deps();
    const auto = credential({
      executionMode: 'auto',
      grants: [{ operationId: 'fixture.write', constraints: { id: { kind: 'pattern', regex: '.+' } } }],
    });
    const projectId = projectIdFrom(await createProject(state.deps, actor(auto), { name: 'batch' }));
    await proposeOperation(state.deps, actor(auto), projectId, {
      operationId: 'fixture.write',
      input: { id: 'item-1' },
    });
    state.deps.registry = createOperationRegistry([
      { meta: irreversibleMeta, handlers: baseHandlers },
      { meta: { ...irreversibleMeta, id: 'fixture.write' }, handlers: baseHandlers },
    ]);

    await expect(submitProject(state.deps, actor(auto), projectId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'approval_required' },
    });
  });
});

describe('execution binding at submit time', () => {
  it('binds the credential execution mode and high-risk flag onto the submitted project', async () => {
    const state = deps();
    const principal = credential({
      executionMode: 'auto',
      allowHighRiskAuto: true,
      grants: [{ operationId: 'fixture.write', constraints: { id: { kind: 'pattern', regex: '.+' } } }],
    });
    const projectId = projectIdFrom(await createProject(state.deps, actor(principal), { name: 'batch' }));
    expect(state.projects.get(projectId)).toMatchObject({ boundExecutionMode: null, boundAllowHighRiskAuto: null });
    await proposeOperation(state.deps, actor(principal), projectId, { operationId: 'fixture.write', input: { id: 'item-1' } });

    await expect(submitProject(state.deps, actor(principal), projectId)).resolves.toMatchObject({
      ok: true,
      value: { project: { boundExecutionMode: 'auto', boundAllowHighRiskAuto: true } },
    });
    expect(state.projects.get(projectId)).toMatchObject({ boundExecutionMode: 'auto', boundAllowHighRiskAuto: true });
  });
});

describe('mode routing (§3.35)', () => {
  const resourcePolicyMeta = { ...irreversibleMeta, custody: 'secrets', scopes: [], resourceAutoPolicy: true } satisfies SecretsOperationMeta;
  const routed = (meta: OperationDescriptor['meta']): OperationDescriptor =>
    meta.custody === 'secrets'
      ? {
          meta: { ...meta, custody: 'secrets' },
          handlers: secretsCustodyHandlers({
            resourceSelector: () => [],
            execute: () => Promise.resolve(ok({})),
            preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
          }),
        }
      : { meta: { ...meta, custody: 'google' }, handlers: writeHandlers };
  const allowed = (answer: Result<boolean, AppError>) => () => Promise.resolve(answer);
  const outcome = (result: Result<void, AppError>): string =>
    result.ok ? 'ok' : `${result.error.code}:${z.looseObject({ reason: z.string() }).safeParse(result.error.details).data?.reason ?? ''}`;

  it.each([
    ['an approval credential, whatever the policy', credential(), resourcePolicyMeta, allowed(ok(false)), 'ok'],
    ['an auto credential on a read', credential({ executionMode: 'auto' }), readMeta, undefined, 'ok'],
    ['an auto credential on an irreversible operation without the flag', credential({ executionMode: 'auto', allowHighRiskAuto: true }), irreversibleMeta, allowed(ok(true)), 'approval_required:'],
    ['an auto credential without allowHighRiskAuto', credential({ executionMode: 'auto' }), resourcePolicyMeta, allowed(ok(true)), 'approval_required:'],
    ['an auto credential and a descriptor without autoAllowed', credential({ executionMode: 'auto', allowHighRiskAuto: true }), resourcePolicyMeta, undefined, 'approval_required:'],
    ['an auto credential and a batch secret', credential({ executionMode: 'auto', allowHighRiskAuto: true }), resourcePolicyMeta, allowed(ok(false)), 'approval_required:secret_policy_batch'],
    ['an auto credential and a missing secret', credential({ executionMode: 'auto', allowHighRiskAuto: true }), resourcePolicyMeta, allowed(err(internal('lookup failed'))), 'internal:'],
    ['an auto credential and an auto secret', credential({ executionMode: 'auto', allowHighRiskAuto: true }), resourcePolicyMeta, allowed(ok(true)), 'ok'],
    ['an auto credential on a high-risk write without allowHighRiskAuto', credential({ executionMode: 'auto' }), { ...writeMeta, riskClass: 'high' }, undefined, 'forbidden:'],
  ] as const)('routes %s', async (_name, principal, meta, autoAllowed, expected) => {
    expect(outcome(await modeRouting(principal, routed(meta), autoAllowed, { id: 'x' }))).toBe(expected);
  });
});
