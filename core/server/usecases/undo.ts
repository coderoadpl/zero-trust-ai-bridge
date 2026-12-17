import type { OperationUndoOutput, ProjectUndoOutput } from '#core/contract/index.js';
import {
  canonicalize,
  conflict,
  deriveProjectStatus,
  err,
  forbidden,
  applyTransition,
  jsonObjectSchema,
  notFound,
  notReversible,
  ok,
  reauthRequired,
  scopeMissing,
  type AppError,
  type JsonObject,
  type JsonValue,
  type OperationRecord,
  type Project,
  type Result,
} from '#core/domain/index.js';

import { authorize, authorizeOwner, type UseCaseContext } from '../authorize.js';
import { stopsOwnerUndo, type KillSwitch } from '../kill-switch.js';
import { createProviderContext, isSecretsDescriptor, unmeteredQuota } from '../provider-context.js';
import type {
  Clock,
  ConnectionRepository,
  HasherPort,
  IdGenerator,
  LedgerRepositories,
  ConnectionOperationDescriptor,
  OperationHandlers,
  OperationRecordPlaintext,
  OperationRegistryPort,
  ProviderCtx,
  TokenSupplierPort,
} from '../ports.js';
import { scopesSatisfied, type ScopeCoverage } from '../scopes.js';

type UndoDescriptor = ConnectionOperationDescriptor & {
  handlers: ConnectionOperationDescriptor['handlers'] & { undo: NonNullable<ConnectionOperationDescriptor['handlers']['undo']> };
};

interface UndoDeps {
  auditEvents: LedgerRepositories['auditEvents'];
  clock: Clock;
  connections: Pick<ConnectionRepository, 'findById'>;
  hasher: HasherPort;
  ids: IdGenerator;
  killSwitch: KillSwitch;
  ledgerRetentionDays: number;
  operationRecords: LedgerRepositories['operationRecords'];
  projects: LedgerRepositories['projects'];
  registry: OperationRegistryPort;
  scopeCoverage: ScopeCoverage;
  tokenSupplier: TokenSupplierPort;
}

const operationError = (error: AppError): NonNullable<OperationRecord['error']> => ({
  code: error.code,
  message: error.message,
  ...(error.details === undefined ? {} : { details: error.details }),
});

const errorPayload = (error: AppError) => ({
  code: error.code,
  message: error.message,
});

const irreversible = (deps: UndoDeps, message = 'Operation is not reversible'): AppError =>
  notReversible(message, { retention: 'ZTAB_LEDGER_RETENTION_DAYS', days: deps.ledgerRetentionDays });

const descriptorForUndo = (
  deps: UndoDeps,
  record: OperationRecordPlaintext,
): Result<UndoDescriptor, AppError> => {
  const descriptor = deps.registry.get(record.operationId);
  if (descriptor === null) return err(notFound('Operation not found'));
  if (descriptor.meta.readOnly || isSecretsDescriptor(descriptor)) return err(irreversible(deps));
  if (!descriptor.meta.reversible || descriptor.handlers.undo === undefined) return err(irreversible(deps));
  if (record.kind === 'undo' && !descriptor.meta.undoReversible) return err(irreversible(deps));
  return ok({ ...descriptor, handlers: { ...descriptor.handlers, undo: descriptor.handlers.undo } });
};

const undoInput = (record: OperationRecordPlaintext): JsonValue => ({
  operationRecordId: record.id,
  operationId: record.operationId,
});

const undoRecord = (
  deps: UndoDeps,
  original: OperationRecordPlaintext,
  preState: JsonValue | null,
  preStateHash: string | null,
  now: string,
): OperationRecordPlaintext => {
  const input = undoInput(original);
  return {
    id: deps.ids.nextId(),
    projectId: original.projectId,
    sequence: null,
    operationId: original.operationId,
    kind: 'undo',
    clientRef: null,
    input,
    inputHash: deps.hasher.sha256Hex(canonicalize(input)),
    status: 'executing',
    preState,
    preStateHash,
    preStatePurgedAt: null,
    preview: null,
    previewedAt: null,
    resultPreview: null,
    result: null,
    error: null,
    attempts: 1,
    undoesOperationId: original.id,
    undoneByOperationId: null,
    boundRegistryVersion: null,
    proposedAt: now,
    decidedAt: now,
    startedAt: now,
    finishedAt: null,
  };
};

const skipped = (record: OperationRecordPlaintext, reason: string) => ({ operationRecordId: record.id, reason });

const reversiblePreState = (deps: UndoDeps, record: OperationRecordPlaintext): Result<JsonValue, AppError> => {
  if (record.preStatePurgedAt !== null) {
    return err(irreversible(deps, 'Pre-state was purged under ZTAB_LEDGER_RETENTION_DAYS'));
  }
  if (record.preState === null) return err(irreversible(deps));
  return ok(record.preState);
};

const descriptorInput = async (
  deps: UndoDeps,
  record: OperationRecordPlaintext,
): Promise<Result<JsonObject, AppError>> => {
  // why: an undo record stores the link to the write it compensates, never that write's descriptor input
  let origin = record;
  while (origin.kind === 'undo') {
    const source =
      origin.undoesOperationId === null ? null : await deps.operationRecords.findById(origin.undoesOperationId);
    if (source === null) return err(notFound('Operation not found'));
    origin = source;
  }
  return ok(jsonObjectSchema.parse(origin.input));
};

const captureUndoState = (
  capture: OperationHandlers['captureState'],
  providerCtx: ProviderCtx,
  input: JsonObject,
): Promise<Result<JsonValue | null, AppError>> =>
  capture === undefined ? Promise.resolve(ok(null)) : capture(providerCtx, input);

const refreshProjectStatus = async (deps: UndoDeps, project: Project): Promise<void> => {
  const operations = await deps.operationRecords.listByProjectId(project.id);
  const status = deriveProjectStatus(operations, { submitted: project.submittedAt !== null });
  await deps.projects.updateExecutionStatus({ projectId: project.id, status, nowIso: deps.clock.nowIso() });
};

export const undoOperation = async (
  deps: UndoDeps,
  ctx: UseCaseContext,
  operationRecordId: string,
): Promise<Result<OperationUndoOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'project:undo');
  if (!owner.ok) return owner;
  if (stopsOwnerUndo(deps.killSwitch)) return err(forbidden('Owner undo is disabled'));
  const original = await deps.operationRecords.findById(operationRecordId);
  if (original === null) return err(notFound('Operation not found'));
  if (original.status !== 'executed' && original.status !== 'undo_failed') {
    return err(conflict('Operation is not undoable'));
  }
  const descriptor = descriptorForUndo(deps, original);
  if (!descriptor.ok) return descriptor;
  const preState = reversiblePreState(deps, original);
  if (!preState.ok) return preState;
  if (original.result === null) return err(conflict('Operation has no result'));
  if (original.projectId === null) return err(notFound('Project not found'));
  const project = await deps.projects.findById(original.projectId);
  if (project === null) return err(notFound('Project not found'));
  const providerConnection = project.connectionId === null ? null : await deps.connections.findById(project.connectionId);
  if (providerConnection === null) return err(notFound('Connection not found'));
  if (providerConnection.status !== 'active') return err(reauthRequired('Connection requires reauthentication'));
  if (!scopesSatisfied(providerConnection.grantedScopes, descriptor.value.meta.scopes, deps.scopeCoverage)) {
    return err(scopeMissing('Required scope is missing'));
  }
  const now = deps.clock.nowIso();
  const input = await descriptorInput(deps, original);
  if (!input.ok) return input;
  const providerCtx = createProviderContext({
    auditEvents: deps.auditEvents,
    clock: deps.clock,
    connection: providerConnection,
    ids: deps.ids,
    operationRecordId: original.id,
    quota: unmeteredQuota,
    tokenSupplier: deps.tokenSupplier,
  });
  const captureHandler = descriptor.value.handlers.captureState;
  const undoPreState = await captureUndoState(captureHandler, providerCtx, input.value);
  if (!undoPreState.ok) return undoPreState;
  const undoPreStateHash = undoPreState.value === null ? null : deps.hasher.sha256Hex(canonicalize(undoPreState.value));
  const approvedUndo = applyTransition('proposed', 'ownerInitiated', { ownerInitiatedUndo: true });
  if (!approvedUndo.ok) return approvedUndo;
  const executingUndo = applyTransition(approvedUndo.value, 'executionStarted', { executionStartAllowed: true });
  if (!executingUndo.ok) return executingUndo;
  const originalUndoing = applyTransition(original.status, 'undoStarted', { undoStartAllowed: true });
  if (!originalUndoing.ok) return originalUndoing;
  const pendingUndo = { ...undoRecord(deps, original, undoPreState.value, undoPreStateHash, now), status: executingUndo.value };
  const started = await deps.operationRecords.startUndo({
    originalId: original.id,
    undoRecord: pendingUndo,
    startedAt: now,
    originalFromStatus: original.status,
    originalToStatus: originalUndoing.value,
    audits: [
      {
        id: deps.ids.nextId(),
        at: now,
        actor: owner.value,
        action: 'undo.requested',
        subject: {
          projectId: original.projectId,
          operationRecordId: original.id,
        },
        callKind: null,
        payload: { operationRecordId: original.id, undoRecordId: pendingUndo.id },
      },
      {
        id: deps.ids.nextId(),
        at: now,
        actor: owner.value,
        action: 'operation.proposed',
        subject: {
          projectId: original.projectId,
          operationRecordId: pendingUndo.id,
        },
        callKind: null,
        payload: { operationRecordId: pendingUndo.id, undoesOperationId: original.id },
      },
      {
        id: deps.ids.nextId(),
        at: now,
        actor: owner.value,
        action: 'operation.executing',
        subject: {
          projectId: original.projectId,
          operationRecordId: pendingUndo.id,
        },
        callKind: null,
        payload: { operationRecordId: pendingUndo.id, attempt: pendingUndo.attempts },
      },
    ],
  });
  if (!started.ok) return err(conflict(`Undo could not start: ${started.reason}`));
  const undoCtx = createProviderContext({
    auditEvents: deps.auditEvents,
    clock: deps.clock,
    connection: providerConnection,
    ids: deps.ids,
    operationRecordId: started.undoRecord.id,
    quota: unmeteredQuota,
    tokenSupplier: deps.tokenSupplier,
  });
  const undoHandler = descriptor.value.handlers.undo;
  const outcome = await undoHandler(undoCtx, preState.value, original.result);
  const finishedAt = deps.clock.nowIso();
  const originalFinished = applyTransition(
    originalUndoing.value,
    outcome.ok ? 'undoSucceeded' : 'undoFailed',
    outcome.ok ? { undoResultPersisted: true } : { undoErrorPersisted: true },
  );
  if (!originalFinished.ok) return originalFinished;
  const undoFinished = applyTransition(
    executingUndo.value,
    outcome.ok ? 'providerSucceeded' : 'providerFailed',
    outcome.ok ? { providerResultPersisted: true } : { providerErrorPersisted: true },
  );
  if (!undoFinished.ok) return undoFinished;
  const finished = await deps.operationRecords.finishUndo({
    originalId: original.id,
    undoRecordId: started.undoRecord.id,
    outcome: outcome.ok ? { ok: true, result: outcome.value } : { ok: false, error: operationError(outcome.error) },
    finishedAt,
    originalFromStatus: originalUndoing.value,
    successOriginalStatus: outcome.ok ? originalFinished.value : 'undone',
    failureOriginalStatus: outcome.ok ? 'undo_failed' : originalFinished.value,
    undoFromStatus: executingUndo.value,
    successUndoStatus: outcome.ok ? undoFinished.value : 'executed',
    failureUndoStatus: outcome.ok ? 'failed' : undoFinished.value,
    audit: {
      id: deps.ids.nextId(),
      at: finishedAt,
      actor: { kind: 'system' },
      action: outcome.ok ? 'operation.undone' : 'operation.failed',
      subject: {
        projectId: original.projectId,
        operationRecordId: started.undoRecord.id,
      },
      callKind: null,
      payload: outcome.ok
        ? { operationRecordId: original.id, undoRecordId: started.undoRecord.id }
        : { operationRecordId: original.id, undoRecordId: started.undoRecord.id, error: errorPayload(outcome.error) },
    },
  });
  if (!finished.ok) return err(conflict(`Undo could not finish: ${finished.reason}`));
  await refreshProjectStatus(deps, project);
  return ok({ original: finished.original, undoRecord: finished.undoRecord });
};

export const undoProject = async (
  deps: UndoDeps,
  ctx: UseCaseContext,
  projectId: string,
): Promise<Result<ProjectUndoOutput, AppError>> => {
  const allowed = authorize(ctx, 'project:undo');
  if (!allowed.ok) return allowed;
  const project = await deps.projects.findById(projectId);
  if (project === null) return err(notFound('Project not found'));
  const records = await deps.operationRecords.listByProjectId(project.id);
  const undone: OperationUndoOutput[] = [];
  const skippedRecords: ProjectUndoOutput['skipped'] = [];
  const ordered = [...records].sort((left, right) => (right.sequence ?? 0) - (left.sequence ?? 0));
  for (const record of ordered) {
    if (record.kind === 'undo') {
      skippedRecords.push(skipped(record, 'kind: undo'));
      continue;
    }
    if (record.kind === 'read') {
      skippedRecords.push(skipped(record, 'read'));
      continue;
    }
    if (record.status === 'undone' || record.status === 'undoing') {
      skippedRecords.push(skipped(record, 'already undone'));
      continue;
    }
    if (record.status === 'rejected') continue;
    if (record.status !== 'executed') {
      skippedRecords.push(skipped(record, 'failed'));
      continue;
    }
    if (record.preStatePurgedAt !== null) {
      skippedRecords.push(skipped(record, 'pre-state purged under ZTAB_LEDGER_RETENTION_DAYS'));
      continue;
    }
    const result = await undoOperation(deps, ctx, record.id);
    if (!result.ok) {
      skippedRecords.push(skipped(record, result.error.code));
      continue;
    }
    undone.push(result.value);
  }
  return ok({ undone, skipped: skippedRecords });
};
