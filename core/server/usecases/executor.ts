import type { ProjectGetOutput, OperationRetryInput } from '#core/contract/index.js';
import {
  approvalInvalid,
  applyTransition,
  canonicalize,
  compileGrantConstraints,
  conflict,
  constraintViolation,
  credentialExpired,
  deriveProjectStatus,
  err,
  forbidden,
  interrupted,
  isProjectExpiredAt,
  jsonObjectSchema,
  jsonValueSchema,
  notFound,
  ok,
  staleTarget,
  validation,
  type AppError,
  type Approval,
  type ContainmentObligation,
  type ConstraintPatternEngine,
  type Credential,
  type Grant,
  type JsonObject,
  type JsonValue,
  type Project,
  type ProjectStatus,
  type Result,
} from '#core/domain/index.js';
import { evaluate as evaluateConstraints } from '#core/domain/index.js';

import { authorize, type UseCaseContext } from '../authorize.js';
import { checkContainment, createContainmentMemo, grantContainmentObligations } from '../containment.js';
import { stopsAgentWrites, type KillSwitch } from '../kill-switch.js';
import {
  connectionContext,
  credentialQuota,
  custodyConnection,
  custodyMatches,
  custodyMismatch,
  isSecretsCustody,
  providerContextFor,
  secretCallQuota,
  usageMarkedEgress,
  type ProviderBinding,
} from '../provider-context.js';
import type {
  Clock,
  ConnectionRepository,
  ContainmentMemo,
  ContainmentResolverPort,
  EgressPort,
  HasherPort,
  IdGenerator,
  LedgerRepositories,
  NotifierPort,
  OperationDescriptor,
  OperationRecordPlaintext,
  OperationRegistryPort,
  RateLimitPort,
  SecretMetadataPort,
  SecretUsePort,
  TokenSupplierPort,
} from '../ports.js';
import type { ScopeCoverage } from '../scopes.js';
import { executionFailedEvent } from './notifications.js';
import { modeRouting, validateApproval } from './projects.js';

type SequencedApprovedWrite = OperationRecordPlaintext & { kind: 'write'; sequence: number; status: 'approved' };
type ExecuteRecordResult = 'completed' | 'stop';

const completedOrFailure = (result: Result<void, AppError>): Result<ExecuteRecordResult, AppError> => {
  if (!result.ok) return result;
  return ok('completed');
};

interface ExecutorDeps {
  auditEvents: LedgerRepositories['auditEvents'];
  approvals: LedgerRepositories['approvals'];
  clock: Clock;
  connections: Pick<ConnectionRepository, 'findById'>;
  credentials: LedgerRepositories['credentials'];
  egress: EgressPort | null;
  hasher: HasherPort;
  ids: IdGenerator;
  killSwitch: KillSwitch;
  maxAttempts: number;
  notifier?: NotifierPort | undefined;
  operationRecords: LedgerRepositories['operationRecords'];
  patternEngine: ConstraintPatternEngine;
  projects: LedgerRepositories['projects'];
  rateLimits: RateLimitPort;
  registry: OperationRegistryPort;
  scopeCoverage: ScopeCoverage;
  secrets: SecretMetadataPort & SecretUsePort;
  tokenSupplier: TokenSupplierPort;
  containmentResolver?: ContainmentResolverPort | undefined;
  containmentMemoSeconds?: number | undefined;
}

interface ExecutionContext {
  binding: ProviderBinding;
  credential: Credential;
  descriptor: OperationDescriptor;
  input: JsonObject;
  obligations: readonly ContainmentObligation[];
  project: Project;
}

const isSequencedApprovedWrite = (record: OperationRecordPlaintext): record is SequencedApprovedWrite =>
  record.kind === 'write' && record.status === 'approved' && record.sequence !== null;

const grantFor = (credential: Credential, operationId: string): Grant | null =>
  credential.grants.find((grant) => grant.operationId === operationId) ?? null;

const credentialActive = (credential: Credential, nowIso: string): Result<void, AppError> => {
  if (credential.revokedAt !== null) return err(credentialExpired('Credential expired or revoked'));
  if (credential.expiresAt !== null && Date.parse(credential.expiresAt) <= Date.parse(nowIso)) {
    return err(credentialExpired('Credential expired or revoked'));
  }
  return ok(undefined);
};

const executionBindingHolds = (project: Project, credential: Credential): boolean =>
  project.boundExecutionMode === credential.executionMode && project.boundAllowHighRiskAuto === credential.allowHighRiskAuto;

const parsedInput = (descriptor: OperationDescriptor, record: OperationRecordPlaintext): Result<JsonObject, AppError> => {
  const parsed = descriptor.meta.input.safeParse(record.input);
  if (!parsed.success) return err(validation('Invalid operation input', parsed.error.issues));
  const json = jsonObjectSchema.safeParse(parsed.data);
  if (!json.success) return err(validation('Operation input must be JSON-compatible', json.error.issues));
  return ok(json.data);
};

const detailView = (
  project: Project,
  operations: readonly OperationRecordPlaintext[],
): ProjectGetOutput => ({
  project: { ...project, status: deriveProjectStatus(operations, { submitted: project.submittedAt !== null }) },
  operations: [...operations],
});

const operationError = (error: AppError): NonNullable<OperationRecordPlaintext['error']> => ({
  code: error.code,
  message: error.message,
  ...(error.details === undefined ? {} : { details: error.details }),
});

const errorPayload = (error: AppError) => ({
  code: error.code,
  message: error.message,
});

const requestNotSent = (record: OperationRecordPlaintext): boolean => {
  const details = record.error?.details;
  return typeof details === 'object' && details !== null && 'requestSent' in details && details.requestSent === false;
};

const isApprovalExpired = (error: AppError): boolean =>
  typeof error.details === 'object' &&
  error.details !== null &&
  'reason' in error.details &&
  error.details.reason === 'approval_expired';

const versionAsOf = async (
  deps: ExecutorDeps,
  project: Project,
  record: OperationRecordPlaintext,
  credential: Credential,
  descriptor: OperationDescriptor,
): Promise<string | null> => {
  // why: §3.30 runs a retry with the current version, so only a first attempt is pinned to its approval or submit time
  if (!isSecretsCustody(descriptor) || record.status === 'failed') return null;
  if (credential.executionMode === 'auto') return project.submittedAt;
  return (await deps.approvals.findByOperationRecordId(record.id))?.decidedAt ?? null;
};

const executionContext = async (
  deps: ExecutorDeps,
  project: Project,
  record: OperationRecordPlaintext,
  now: string,
): Promise<Result<ExecutionContext, AppError>> => {
  const credential = await deps.credentials.findById(project.credentialId);
  if (credential === null) return err(notFound('Credential not found'));
  const active = credentialActive(credential, now);
  if (!active.ok) return active;
  if (!executionBindingHolds(project, credential)) {
    return err(approvalInvalid('Credential execution settings changed since submit', { reason: 'execution_binding_changed' }));
  }
  const inbound = await deps.rateLimits.peekInboundBucket(
    credential.id,
    { requestsPerMinute: credential.rateLimit.requestsPerMinute },
    now,
  );
  if (!inbound.ok) return inbound;
  const descriptor = deps.registry.get(record.operationId);
  if (descriptor === null) return err(notFound('Operation not found'));
  if (!custodyMatches(credential, descriptor)) return err(custodyMismatch());
  const grant = grantFor(credential, record.operationId);
  if (grant === null) return err(forbidden('Operation is not granted to this credential'));
  const input = parsedInput(descriptor, record);
  if (!input.ok) return input;
  const compiled = compileGrantConstraints(grant, { constrainable: [...descriptor.meta.constrainable] }, deps.patternEngine);
  if (!compiled.ok) return compiled;
  const constraints = evaluateConstraints(
    compiled.value.grant,
    { constrainable: [...descriptor.meta.constrainable] },
    input.value,
  );
  if (!constraints.ok) return err(constraintViolation('Constraint violation', constraints.error));
  const obligations = grantContainmentObligations(compiled.value.grant, descriptor.meta, input.value, credential.executionMode);
  const connection = await custodyConnection(deps, project.connectionId, descriptor);
  if (!connection.ok) return connection;
  if (
    credential.executionMode === 'auto' &&
    record.boundRegistryVersion !== null &&
    descriptor.meta.version !== record.boundRegistryVersion
  ) {
    return err(approvalInvalid('Registry version changed since proposal'));
  }
  const binding = providerContextFor(descriptor, {
    auditEvents: deps.auditEvents,
    clock: deps.clock,
    connection: connection.value,
    credentialId: credential.id,
    egress: deps.egress === null ? null : usageMarkedEgress(deps.egress, deps.secrets, deps.clock),
    executionMode: credential.executionMode,
    ids: deps.ids,
    operationRecordId: record.id,
    quota: credentialQuota({ clock: deps.clock, credential, rateLimits: deps.rateLimits }),
    secretQuota: secretCallQuota({ clock: deps.clock, credential, rateLimits: deps.rateLimits }),
    secrets: deps.secrets,
    tokenSupplier: deps.tokenSupplier,
    versionAsOf: await versionAsOf(deps, project, record, credential, descriptor),
  });
  if (!binding.ok) return binding;
  const routed = await modeRouting(credential, descriptor, binding.value.handlers.autoAllowed, input.value);
  if (!routed.ok) return routed;
  return ok({ binding: binding.value, credential, descriptor, input: input.value, obligations, project });
};

const captureState = async (
  deps: ExecutorDeps,
  context: ExecutionContext,
): Promise<Result<{ preState: OperationRecordPlaintext['preState']; preStateHash: string | null }, AppError>> => {
  const capture = context.binding.handlers.captureState;
  if (capture === undefined) return ok({ preState: null, preStateHash: null });
  const captured = await capture(context.input);
  if (!captured.ok) return captured;
  return ok({ preState: captured.value, preStateHash: deps.hasher.sha256Hex(canonicalize(captured.value)) });
};

const storeResultPreview = async (
  deps: ExecutorDeps,
  context: ExecutionContext,
  record: OperationRecordPlaintext,
  result: JsonValue,
): Promise<void> => {
  const render = context.binding.handlers.previewResult;
  if (render === undefined) return;
  const preview = await render(result);
  // why: the write is already done and audited; a failed render must not turn an executed operation into a failed one
  if (!preview.ok) return;
  // why: `preview` stays the render the owner approved, so the record keeps the evidence of what was signed off
  await deps.operationRecords.storeResultPreview({ operationRecordId: record.id, resultPreview: jsonValueSchema.parse(preview.value) });
};

const boundApproval = async (
  deps: ExecutorDeps,
  context: ExecutionContext,
  record: OperationRecordPlaintext,
  now: string,
): Promise<Result<Approval | null, { kind: 'project_expired' | 'approval_expired' | 'invalid'; error: AppError }>> => {
  if (isProjectExpiredAt(context.project.expiresAt, now)) {
    return err({ kind: 'project_expired', error: conflict('Project is expired') });
  }
  if (context.credential.executionMode === 'auto') return ok(null);
  const approval = await deps.approvals.findByOperationRecordId(record.id);
  if (approval === null) return err({ kind: 'invalid', error: approvalInvalid('Approval not found') });
  const valid = validateApproval({
    approval,
    credential: context.credential,
    descriptor: context.descriptor,
    hasher: deps.hasher,
    nowIso: now,
    record,
  });
  if (!valid.ok) {
    return err({
      kind: isApprovalExpired(valid.error) ? 'approval_expired' : 'invalid',
      error: valid.error,
    });
  }
  return ok(approval);
};

const staleOverride = (approval: Approval | null, preStateHash: string | null): JsonObject =>
  approval !== null && approval.allowStale && approval.boundPreStateHash !== null && approval.boundPreStateHash !== preStateHash
    ? { staleOverride: true, boundPreStateHash: approval.boundPreStateHash, capturedPreStateHash: preStateHash }
    : {};

const anchorHolds = (approval: Approval | null, preStateHash: string | null): boolean =>
  approval === null ||
  approval.boundPreStateHash === null ||
  approval.allowStale ||
  approval.boundPreStateHash === preStateHash;

const beforeSendError = (deps: ExecutorDeps, record: OperationRecordPlaintext, error: AppError): AppError => {
  const descriptor = deps.registry.get(record.operationId);
  if (descriptor === null || !isSecretsCustody(descriptor)) return error;
  const details = jsonObjectSchema.safeParse(error.details);
  return { ...error, details: { ...(details.success ? details.data : {}), requestSent: false } };
};

const failRecord = async (
  deps: ExecutorDeps,
  record: OperationRecordPlaintext,
  error: AppError,
  now: string,
  toStatus: OperationRecordPlaintext['status'] = 'failed',
): Promise<Result<void, AppError>> => {
  const transition =
    toStatus === 'expired'
      ? applyTransition(record.status, 'ttlElapsed', { ttlElapsed: true })
      : record.status === 'approved'
        ? applyTransition(record.status, 'executionDenied', { executionDeniedRecorded: true })
        : ok(toStatus);
  if (!transition.ok) return transition;
  const failed = await deps.operationRecords.failBeforeExecution({
    recordId: record.id,
    error: operationError(beforeSendError(deps, record, error)),
    finishedAt: now,
    fromStatus: record.status,
    toStatus: transition.value,
  });
  if (failed === null) return err(notFound('Operation not found'));
  await deps.auditEvents.append({
    id: deps.ids.nextId(),
    at: now,
    actor: { kind: 'system' },
    action: 'operation.failed',
    subject: {
      ...(record.projectId === null ? {} : { projectId: record.projectId }),
      operationRecordId: record.id,
    },
    callKind: null,
    payload: { operationRecordId: record.id, error: errorPayload(error) },
  });
  return ok(undefined);
};

const executeRecord = async (
  deps: ExecutorDeps,
  project: Project,
  record: OperationRecordPlaintext,
  containmentMemo: ContainmentMemo,
): Promise<Result<ExecuteRecordResult, AppError>> => {
  const now = deps.clock.nowIso();
  if (stopsAgentWrites(deps.killSwitch)) return ok('stop');
  const context = await executionContext(deps, project, record, now);
  if (!context.ok) {
    const failed = await failRecord(deps, record, context.error, now);
    return completedOrFailure(failed);
  }
  const approval = await boundApproval(deps, context.value, record, now);
  if (!approval.ok && record.status === 'failed' && approval.error.kind !== 'invalid') return err(approval.error.error);
  if (!approval.ok) {
    const status = approval.error.kind === 'project_expired' || approval.error.kind === 'approval_expired' ? 'expired' : 'failed';
    const failed = await failRecord(deps, record, approval.error.error, now, status);
    return completedOrFailure(failed);
  }
  const captured = await captureState(deps, context.value);
  if (!captured.ok) {
    const failed = await failRecord(deps, record, captured.error, now);
    return completedOrFailure(failed);
  }
  if (context.value.obligations.length > 0) {
    if (deps.containmentResolver === undefined) {
      const failed = await failRecord(deps, record, staleTarget('Containment changed', { reason: 'containment_changed' }), now);
      return completedOrFailure(failed);
    }
    const providerCtx = connectionContext(ok(context.value.binding));
    if (!providerCtx.ok) {
      const failed = await failRecord(deps, record, providerCtx.error, now);
      return completedOrFailure(failed);
    }
    const containment = await checkContainment(
      {
        clock: deps.clock,
        containmentMemoSeconds: deps.containmentMemoSeconds ?? 30,
        resolver: deps.containmentResolver,
      },
      {
        providerCtx: providerCtx.value,
        executionMode: context.value.credential.executionMode,
        readOnly: context.value.descriptor.meta.readOnly,
        preState: captured.value.preState,
      },
      context.value.obligations,
      'execution',
      containmentMemo,
    );
    if (!containment.ok) {
      const failed = await failRecord(deps, record, containment.error, now);
      return completedOrFailure(failed);
    }
  }
  if (!anchorHolds(approval.value, captured.value.preStateHash)) {
    const stale = isSecretsCustody(context.value.descriptor)
      ? staleTarget('Target changed since approval', { reason: 'secret_config_changed' })
      : staleTarget('Target changed since approval');
    const failed = await failRecord(deps, record, stale, now);
    return completedOrFailure(failed);
  }
  const startStatus =
    record.status === 'failed'
      ? applyTransition(record.status, 'retryRequested', { retryAllowed: true })
      : applyTransition(record.status, 'executionStarted', { executionStartAllowed: true });
  if (!startStatus.ok) return startStatus;
  const started = await deps.operationRecords.startExecution({
    recordId: record.id,
    approvalId: approval.value?.id ?? null,
    preState: captured.value.preState,
    preStateHash: captured.value.preStateHash,
    startedAt: now,
    maxAttempts: deps.maxAttempts,
    fromStatus: record.status,
    toStatus: startStatus.value,
  });
  if (!started.ok) {
    const failed = await failRecord(deps, record, conflict(`Execution could not start: ${started.reason}`), now);
    return completedOrFailure(failed);
  }
  await deps.auditEvents.append({
    id: deps.ids.nextId(),
    at: now,
    actor: { kind: 'system' },
    action: 'operation.executing',
    subject: { projectId: project.id, operationRecordId: record.id, credentialId: context.value.credential.id },
    callKind: null,
    payload: {
      operationRecordId: record.id,
      attempt: started.record.attempts,
      ...staleOverride(approval.value, captured.value.preStateHash),
    },
  });
  const outcome = await context.value.binding.handlers.execute(context.value.input, captured.value.preState);
  const finishStatus = applyTransition(
    startStatus.value,
    outcome.ok ? 'providerSucceeded' : 'providerFailed',
    outcome.ok ? { providerResultPersisted: true } : { providerErrorPersisted: true },
  );
  if (!finishStatus.ok) return finishStatus;
  const finishedAt = deps.clock.nowIso();
  const finished = await deps.operationRecords.finishExecution({
    recordId: record.id,
    outcome: outcome.ok ? { ok: true, result: outcome.value } : { ok: false, error: operationError(outcome.error) },
    finishedAt,
    fromStatus: startStatus.value,
    successStatus: outcome.ok ? finishStatus.value : 'executed',
    failureStatus: outcome.ok ? 'failed' : finishStatus.value,
    audit: {
      id: deps.ids.nextId(),
      at: finishedAt,
      actor: { kind: 'system' },
      action: outcome.ok ? 'operation.executed' : 'operation.failed',
      subject: { projectId: project.id, operationRecordId: record.id, credentialId: context.value.credential.id },
      callKind: null,
      payload: outcome.ok
        ? { operationRecordId: record.id, resultHash: deps.hasher.sha256Hex(canonicalize(outcome.value)) }
        : { operationRecordId: record.id, error: errorPayload(outcome.error) },
    },
  });
  if (finished === null) return err(notFound('Operation not found'));
  if (outcome.ok) await storeResultPreview(deps, context.value, finished, outcome.value);
  return ok('completed');
};

const failureStatuses: ReadonlySet<ProjectStatus> = new Set(['failed', 'partially_failed']);

const finalProjectStatus = (operations: readonly OperationRecordPlaintext[], project: Project): ProjectStatus =>
  deriveProjectStatus(operations, { submitted: project.submittedAt !== null });

const refreshProjectStatus = async (
  deps: ExecutorDeps,
  project: Project,
): Promise<Result<ProjectGetOutput, AppError>> => {
  const now = deps.clock.nowIso();
  const operations = await deps.operationRecords.listByProjectId(project.id);
  const status = finalProjectStatus(operations, project);
  const previousStatus = (await deps.projects.findById(project.id))?.status ?? project.status;
  const updated = await deps.projects.updateExecutionStatus({ projectId: project.id, status, nowIso: now });
  if (updated === null) return err(notFound('Project not found'));
  const failed = failureStatuses.has(previousStatus) ? null : executionFailedEvent(updated, operations);
  if (failed !== null) await deps.notifier?.enqueue(failed);
  return ok(detailView(updated, operations));
};

const executeUnlocked = async (deps: ExecutorDeps, projectId: string): Promise<Result<ProjectGetOutput, AppError>> => {
  const project = await deps.projects.findById(projectId);
  if (project === null) return err(notFound('Project not found'));
  const operations = await deps.operationRecords.listByProjectId(project.id);
  const queued = operations.filter(isSequencedApprovedWrite).sort((left, right) => left.sequence - right.sequence);
  const containmentMemo = createContainmentMemo(deps.containmentMemoSeconds ?? 30);
  for (const record of queued) {
    const current = await deps.operationRecords.findById(record.id);
    if (current === null || current.status !== 'approved') continue;
    if (stopsAgentWrites(deps.killSwitch)) {
      const failed = await failRecord(deps, current, forbidden('Agent writes are disabled'), deps.clock.nowIso());
      if (!failed.ok) return failed;
      continue;
    }
    const executed = await executeRecord(deps, project, current, containmentMemo);
    if (!executed.ok) return executed;
    if (executed.value === 'stop') break;
  }
  return refreshProjectStatus(deps, project);
};

export const executeProject = async (
  deps: ExecutorDeps,
  projectId: string,
): Promise<Result<ProjectGetOutput, AppError>> => {
  const locked = await deps.projects.withExecutionLock(projectId, () => executeUnlocked(deps, projectId));
  if (!locked.ok) return err(conflict('Project is already executing'));
  return locked.value;
};

export const retryOperation = async (
  deps: ExecutorDeps,
  ctx: UseCaseContext,
  operationRecordId: string,
  input: OperationRetryInput,
): Promise<Result<OperationRecordPlaintext, AppError>> => {
  const allowed = authorize(ctx, 'project:approve');
  if (!allowed.ok) return allowed;
  if (stopsAgentWrites(deps.killSwitch)) return err(forbidden('Agent writes are disabled by ZTAB_KILL_SWITCH'));
  const record = await deps.operationRecords.findById(operationRecordId);
  if (record === null || record.projectId === null) return err(notFound('Operation not found'));
  const descriptor = deps.registry.get(record.operationId);
  if (descriptor === null) return err(notFound('Operation not found'));
  if (descriptor.meta.readOnly) return err(conflict('Read operations must use /api/read'));
  if (record.status !== 'failed') return err(conflict('Operation is not failed'));
  if (!descriptor.meta.idempotent && input.confirmedOutcome !== true && !requestNotSent(record)) {
    return err(conflict('Retry requires confirmed outcome'));
  }
  const project = await deps.projects.findById(record.projectId);
  if (project === null) return err(notFound('Project not found'));
  const retried = await executeRecord(deps, project, record, createContainmentMemo(deps.containmentMemoSeconds ?? 30));
  if (!retried.ok) return retried;
  const refreshed = await deps.operationRecords.findById(record.id);
  if (refreshed === null) return err(notFound('Operation not found'));
  await refreshProjectStatus(deps, project);
  return ok(refreshed);
};

export const recoverInterruptedExecutions = async (
  deps: ExecutorDeps,
): Promise<Result<readonly OperationRecordPlaintext[], AppError>> => {
  const now = deps.clock.nowIso();
  const executingTarget = applyTransition('executing', 'interrupted', { executionInterruptedAtBoot: true });
  if (!executingTarget.ok) return executingTarget;
  const undoingTarget = applyTransition('undoing', 'interrupted', { executionInterruptedAtBoot: true });
  if (!undoingTarget.ok) return undoingTarget;
  const recovered = [
    ...(await deps.operationRecords.interruptExecuting({
      nowIso: now,
      error: operationError(interrupted()),
      fromStatus: 'executing',
      toStatus: executingTarget.value,
    })),
    ...(await deps.operationRecords.interruptExecuting({
      nowIso: now,
      error: operationError(interrupted()),
      fromStatus: 'undoing',
      toStatus: undoingTarget.value,
    })),
  ];
  for (const record of recovered) {
    await deps.auditEvents.append({
      id: deps.ids.nextId(),
      at: now,
      actor: { kind: 'system' },
      action: 'operation.interrupted',
      subject: {
        ...(record.projectId === null ? {} : { projectId: record.projectId }),
        operationRecordId: record.id,
      },
      callKind: null,
      payload: { operationRecordId: record.id },
    });
    if (record.projectId !== null) {
      const project = await deps.projects.findById(record.projectId);
      if (project !== null) await refreshProjectStatus(deps, project);
    }
  }
  return ok(recovered);
};
