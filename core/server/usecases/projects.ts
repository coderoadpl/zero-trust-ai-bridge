import { z } from 'zod';

import type {
  ProjectCancelOutput,
  ProjectApproveInput,
  ProjectApproveOutput,
  ProjectChangeKind,
  ProjectCreateInput,
  ProjectCreateOutput,
  ProjectGetOutput,
  OperationGetOutput,
  ProjectOperationItemInput,
  ProjectOperationProposeInput,
  ProjectOperationProposeOutput,
  ProjectPreviewOutput,
  ProjectRejectOutput,
  ProjectSecretCall,
  ProjectSubmitOutput,
  ProjectsListOutput,
} from '#core/contract/index.js';
import {
  applyTransition,
  approvalInvalid,
  approvalRequired,
  canonicalize,
  compileGrantConstraints,
  conflict,
  constraintViolation,
  credentialExpired,
  decideSecretCall,
  deriveProjectStatus,
  err,
  forbidden,
  jsonObjectSchema,
  jsonValueSchema,
  notFound,
  ok,
  operationPreviewSchema,
  secretCallRefusal,
  validation,
  isProjectExpiredAt,
  type Approval,
  type AppError,
  type AuditActor,
  type ContainmentObligation,
  type ConstraintPatternEngine,
  type Credential,
  type Grant,
  type JsonObject,
  type JsonValue,
  type OperationPreview,
  type PreviewBlock,
  type Project,
  type ProjectStatus,
  type Result,
} from '#core/domain/index.js';
import { evaluate as evaluateConstraints } from '#core/domain/index.js';

import { authorize, authorizeAgent, authorizeOwner, type UseCaseContext } from '../authorize.js';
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
  unmeteredQuota,
  type BoundOperationHandlers,
  type ProviderBinding,
} from '../provider-context.js';
import type {
  Clock,
  ConnectionRepository,
  ContainmentChain,
  ContainmentMemo,
  ContainmentResolverPort,
  ExecutorQueuePort,
  HasherPort,
  IdGenerator,
  LedgerRepositories,
  NotifierPort,
  OperationDescriptor,
  OperationRecordPlaintext,
  OperationRegistryPort,
  RateLimitPort,
  SecretMetadataPort,
  TokenSupplierPort,
} from '../ports.js';
import type { ScopeCoverage } from '../scopes.js';
import { credentialGrantBindingHash } from './credentials.js';
import { awaitingApprovalEvent } from './notifications.js';

interface ProjectDeps {
  approvalTtlMinutes: number;
  approvals: LedgerRepositories['approvals'];
  auditEvents: LedgerRepositories['auditEvents'];
  clock: Clock;
  connections: Pick<ConnectionRepository, 'findById'>;
  credentials: LedgerRepositories['credentials'];
  executorQueue: ExecutorQueuePort;
  hasher: HasherPort;
  ids: IdGenerator;
  killSwitch: KillSwitch;
  maxBatchItems: number;
  notifier?: NotifierPort | undefined;
  operationRecords: LedgerRepositories['operationRecords'];
  previewTtlMinutes: number;
  projectTtlHours: number;
  projects: LedgerRepositories['projects'];
  patternEngine: ConstraintPatternEngine;
  rateLimits: RateLimitPort;
  registry: OperationRegistryPort;
  scopeCoverage: ScopeCoverage;
  secrets: SecretMetadataPort;
  tokenSupplier: TokenSupplierPort;
  containmentResolver?: ContainmentResolverPort | undefined;
  containmentMemoSeconds?: number | undefined;
}

const connectionSubject = (connectionId: string | null): { connectionId?: string } =>
  connectionId === null ? {} : { connectionId };

const terminalProjectStatuses: ReadonlySet<ProjectStatus> = new Set([
  'undone',
  'cancelled',
  'expired',
  'rejected',
]);

const preExecutionStatuses: ReadonlySet<ProjectStatus> = new Set(['draft', 'submitted', 'approved', 'partially_approved']);

const proposalItems = (input: ProjectOperationProposeInput): readonly ProjectOperationItemInput[] =>
  'items' in input ? input.items : [input];

const actorForAudit = (credential: Credential): AuditActor => ({ kind: 'agent', credentialId: credential.id });

const auditActorOf = (actor: UseCaseContext['actor']): AuditActor => (actor.kind === 'agent' ? actorForAudit(actor.credential) : actor);

const appendProjectDecision = async (
  deps: ProjectDeps,
  ctx: UseCaseContext,
  project: Project,
  action: 'project.rejected' | 'project.cancelled',
  now: string,
): Promise<void> => {
  await deps.auditEvents.append({
    id: deps.ids.nextId(),
    at: now,
    actor: auditActorOf(ctx.actor),
    action,
    subject: { projectId: project.id, credentialId: project.credentialId },
    callKind: null,
    payload: { projectId: project.id, status: project.status },
  });
};

const addHours = (iso: string, hours: number): string => {
  const date = new Date(iso);
  date.setUTCHours(date.getUTCHours() + hours);
  return date.toISOString();
};

const addMinutes = (iso: string, minutes: number): string => {
  const date = new Date(iso);
  date.setUTCMinutes(date.getUTCMinutes() + minutes);
  return date.toISOString();
};

const projectStatusView = (
  project: Project,
  operations: readonly OperationRecordPlaintext[],
  nowIso: string,
): ProjectStatus => {
  if (terminalProjectStatuses.has(project.status)) return project.status;
  if (project.status === 'executing') return project.status;
  const derived = deriveProjectStatus(operations, { submitted: project.submittedAt !== null });
  return isProjectExpiredAt(project.expiresAt, nowIso) && preExecutionStatuses.has(derived) ? 'expired' : derived;
};

const operationsView = (
  project: Project,
  operations: readonly OperationRecordPlaintext[],
  nowIso: string,
  previewTtlMinutes: number,
): readonly OperationRecordPlaintext[] => {
  return operations.map((operation) => {
    const expiredOperation =
      isProjectExpiredAt(project.expiresAt, nowIso) &&
      operation.kind !== 'read' &&
      (operation.status === 'proposed' || operation.status === 'approved');
    const stalePreview =
      operation.previewedAt !== null && Date.parse(nowIso) > Date.parse(addMinutes(operation.previewedAt, previewTtlMinutes));
    return {
      ...operation,
      ...(expiredOperation ? { status: 'expired' as const } : {}),
      ...(stalePreview ? { preview: null, preStateHash: null } : {}),
    };
  });
};

const detailView = (
  project: Project,
  operations: readonly OperationRecordPlaintext[],
  nowIso: string,
  actor: UseCaseContext['actor'],
  deps: Pick<ProjectDeps, 'previewTtlMinutes' | 'registry'>,
): ProjectGetOutput => {
  const viewedOperations = operationsView(project, operations, nowIso, deps.previewTtlMinutes);
  return {
    project: { ...project, status: projectStatusView(project, viewedOperations, nowIso) },
    operations: actor.kind === 'agent' ? viewedOperations.map((record) => agentOperationView(deps, record)) : [...viewedOperations],
  };
};

const agentOwnsProject = (ctx: UseCaseContext, project: Project): boolean =>
  ctx.actor.kind !== 'agent' || ctx.actor.credential.id === project.credentialId;

const projectHashInput = (records: readonly OperationRecordPlaintext[]): JsonValue =>
  records.map((record) => ({
    operationRecordId: record.id,
    inputHash: record.inputHash,
    status: record.status,
    previewedAt: record.previewedAt,
    preStateHash: record.preStateHash,
  }));

const safeObject = (value: JsonValue | null): Record<string, JsonValue> | null => {
  const parsed = jsonObjectSchema.safeParse(value);
  return parsed.success ? parsed.data : null;
};

const pickJson = (source: Record<string, JsonValue>, keys: readonly string[]): Record<string, JsonValue> => {
  const picked: Record<string, JsonValue> = {};
  for (const key of keys) {
    const value = source[key];
    if (value !== undefined) picked[key] = value;
  }
  return picked;
};

const agentResultView = (deps: Pick<ProjectDeps, 'registry'>, record: OperationRecordPlaintext): JsonValue | null => {
  const { result } = record;
  const descriptor = deps.registry.get(record.operationId);
  // why: a secrets-custody result is the redacted request and the scrubbed response, recorded for the agent to read (§3.36)
  if (descriptor !== null && isSecretsCustody(descriptor)) return result;
  const object = safeObject(result);
  if (object === null) return result;
  const message = safeObject(object.message ?? null);
  const draft = message === null ? {} : { message: pickJson(message, ['id', 'threadId', 'labelIds', 'historyId']) };
  return { ...pickJson(object, ['id', 'threadId', 'labelIds', 'historyId', 'name']), ...draft };
};

const agentOperationView = (deps: Pick<ProjectDeps, 'registry'>, record: OperationRecordPlaintext): ProjectGetOutput['operations'][number] => {
  const output: ProjectGetOutput['operations'][number] = { ...record, result: agentResultView(deps, record) };
  delete output.preState;
  delete output.preview;
  delete output.resultPreview;
  return output;
};

const loadVisibleProject = async (
  deps: ProjectDeps,
  ctx: UseCaseContext,
  projectId: string,
): Promise<Result<Project, AppError>> => {
  const project = await deps.projects.findById(projectId);
  if (project === null || !agentOwnsProject(ctx, project)) return err(notFound('Project not found'));
  return ok(project);
};

const proposedRecord = (
  deps: ProjectDeps,
  project: Project,
  item: ProjectOperationItemInput,
  descriptor: OperationDescriptor,
  parsedInput: JsonObject,
  now: string,
): OperationRecordPlaintext => {
  const inputHash = deps.hasher.sha256Hex(canonicalize(parsedInput));
  return {
    id: deps.ids.nextId(),
    projectId: project.id,
    sequence: null,
    operationId: item.operationId,
    kind: descriptor.meta.readOnly ? 'read' : 'write',
    clientRef: item.clientRef ?? null,
    input: parsedInput,
    inputHash,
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
    boundRegistryVersion: descriptor.meta.version,
    proposedAt: now,
    decidedAt: null,
    startedAt: null,
    finishedAt: null,
  };
};

const operationDeniedPayload = (item: ProjectOperationItemInput, error: AppError): JsonValue => ({
  operationId: item.operationId,
  clientRef: item.clientRef ?? null,
  denied: true,
  error: { code: error.code, message: error.message },
});

type ProposalEvaluation =
  | {
      ok: true;
      index: number;
      item: ProjectOperationItemInput;
      existing: OperationRecordPlaintext;
    }
  | {
      ok: true;
      index: number;
      item: ProjectOperationItemInput;
      descriptor: OperationDescriptor;
      input: JsonObject;
      existing: null;
    }
  | {
      ok: false;
      index: number;
      item: ProjectOperationItemInput;
      error: AppError;
    };

const detailStrings = (details: unknown, keys: readonly string[]): JsonObject => {
  const parsed = jsonObjectSchema.safeParse(details);
  if (!parsed.success) return {};
  return Object.fromEntries(keys.flatMap((key) => {
    const value = parsed.data[key];
    return typeof value === 'string' ? [[key, value]] : [];
  }));
};

const batchItemError = (error: AppError): JsonObject => ({
  code: error.code,
  message: error.message,
  ...detailStrings(error.details, ['path', 'reason', 'kind']),
});

const proposalFailureDetails = (error: AppError, evaluations: readonly ProposalEvaluation[]): JsonValue => ({
  ...(typeof error.details === 'object' && error.details !== null && !Array.isArray(error.details)
    ? jsonObjectSchema.parse(error.details)
    : {}),
  items: evaluations.map((evaluation) => ({
    index: evaluation.index,
    clientRef: evaluation.item.clientRef ?? null,
    operationId: evaluation.item.operationId,
    ok: evaluation.ok,
    ...(evaluation.ok ? {} : { error: batchItemError(evaluation.error) }),
  })),
});

const auditProposalDenial = async (
  deps: ProjectDeps,
  credential: Credential,
  project: Project,
  item: ProjectOperationItemInput,
  error: AppError,
  now: string,
): Promise<void> => {
  await deps.auditEvents.append({
    id: deps.ids.nextId(),
    at: now,
    actor: actorForAudit(credential),
    action: 'operation.proposed',
    subject: { projectId: project.id, credentialId: credential.id, ...connectionSubject(project.connectionId) },
    callKind: null,
    payload: operationDeniedPayload(item, error),
  });
};

const auditProposalSuccess = async (
  deps: ProjectDeps,
  credential: Credential,
  project: Project,
  record: OperationRecordPlaintext,
  now: string,
): Promise<void> => {
  await deps.auditEvents.append({
    id: deps.ids.nextId(),
    at: now,
    actor: actorForAudit(credential),
    action: 'operation.proposed',
    subject: {
      projectId: project.id,
      operationRecordId: record.id,
      credentialId: credential.id,
      ...connectionSubject(project.connectionId),
    },
    callKind: null,
    payload: {
      operationRecordId: record.id,
      operationId: record.operationId,
      clientRef: record.clientRef,
      inputHash: record.inputHash,
    },
  });
};

const credentialActive = (credential: Credential, nowIso: string): Result<void, AppError> => {
  if (credential.revokedAt !== null) return err(credentialExpired('Credential expired or revoked'));
  if (credential.expiresAt !== null && Date.parse(credential.expiresAt) <= Date.parse(nowIso)) {
    return err(credentialExpired('Credential expired or revoked'));
  }
  return ok(undefined);
};

const grantFor = (credential: Credential, operationId: string): Grant | null =>
  credential.grants.find((grant) => grant.operationId === operationId) ?? null;

const parsedDescriptorInput = (
  descriptor: OperationDescriptor,
  input: ProjectOperationItemInput['input'],
): Result<JsonObject, AppError> => {
  const parsed = descriptor.meta.input.safeParse(input);
  if (!parsed.success) return err(validation('Invalid operation input', parsed.error.issues));
  const json = jsonObjectSchema.safeParse(parsed.data);
  if (!json.success) return err(validation('Operation input must be JSON-compatible', json.error.issues));
  return ok(json.data);
};

const authorizeProposal = async (
  deps: ProjectDeps,
  credential: Credential,
  project: Project,
  item: ProjectOperationItemInput,
  now: string,
  containmentMemo: ContainmentMemo,
): Promise<Result<{ descriptor: OperationDescriptor; input: JsonObject }, AppError>> => {
  if (stopsAgentWrites(deps.killSwitch)) {
    return err(forbidden('Agent writes are disabled'));
  }

  const active = credentialActive(credential, now);
  if (!active.ok) return active;

  const descriptor = deps.registry.get(item.operationId);
  if (descriptor === null) return err(notFound('Operation not found'));
  if (!custodyMatches(credential, descriptor)) return err(custodyMismatch());

  if (descriptor.meta.readOnly) return err(validation('Read-only operations must use /api/read'));

  const grant = grantFor(credential, item.operationId);
  if (grant === null) return err(forbidden('Operation is not granted to this credential'));

  const input = parsedDescriptorInput(descriptor, item.input);
  if (!input.ok) return input;

  const compiled = compileGrantConstraints(grant, { constrainable: [...descriptor.meta.constrainable] }, deps.patternEngine);
  if (!compiled.ok) return compiled;

  const constraintResult = evaluateConstraints(compiled.value.grant, { constrainable: [...descriptor.meta.constrainable] }, input.value);
  if (!constraintResult.ok) return err(constraintViolation('Constraint violation', constraintResult.error));
  const obligations = grantContainmentObligations(compiled.value.grant, descriptor.meta, input.value, credential.executionMode);

  const connection = await custodyConnection(deps, project.connectionId, descriptor);
  if (!connection.ok) return connection;
  const binding = providerContextFor(descriptor, {
    auditEvents: deps.auditEvents,
    clock: deps.clock,
    connection: connection.value,
    credentialId: credential.id,
    egress: null,
    executionMode: credential.executionMode,
    ids: deps.ids,
    operationRecordId: null,
    quota: credentialQuota({ clock: deps.clock, credential, rateLimits: deps.rateLimits }),
    secrets: deps.secrets,
    tokenSupplier: deps.tokenSupplier,
  });
  if (!binding.ok) return binding;
  const resource = await resourceAdmission(descriptor, binding.value.handlers, input.value);
  if (!resource.ok) return resource;
  if (obligations.length > 0) {
    if (deps.containmentResolver === undefined) return err(validation('Containment resolver is not configured'));
    const providerCtx = connectionContext(binding);
    if (!providerCtx.ok) return providerCtx;
    const containment = await checkContainment(
      {
        clock: deps.clock,
        containmentMemoSeconds: deps.containmentMemoSeconds ?? 30,
        resolver: deps.containmentResolver,
      },
      { providerCtx: providerCtx.value, executionMode: credential.executionMode, readOnly: descriptor.meta.readOnly },
      obligations,
      'proposal',
      containmentMemo,
    );
    if (!containment.ok) return containment;
  }

  const routed = await modeRouting(credential, descriptor, binding.value.handlers.autoAllowed, input.value);
  if (!routed.ok) return routed;

  return ok({ descriptor, input: input.value });
};

const sameStringArray = (left: readonly string[], right: readonly string[]): boolean =>
  left.length === right.length && left.every((value, index) => value === right[index]);

const previewFresh = (record: OperationRecordPlaintext, nowIso: string, ttlMinutes: number): boolean => {
  if (record.preview === null || record.previewedAt === null) return false;
  return Date.parse(nowIso) <= Date.parse(addMinutes(record.previewedAt, ttlMinutes));
};

const previewRenders = (preview: OperationRecordPlaintext['preview']): boolean => {
  const parsed = operationPreviewSchema.safeParse(preview);
  return parsed.success && parsed.data.block.kind !== 'unavailable';
};

const approvablePreview = (
  record: OperationRecordPlaintext,
  descriptor: OperationDescriptor,
  nowIso: string,
  ttlMinutes: number,
): Result<void, AppError> => {
  if (!previewFresh(record, nowIso, ttlMinutes)) return err(approvalInvalid('Preview required'));
  if (!previewRenders(record.preview)) return err(approvalInvalid('Preview is unavailable'));
  if (descriptor.handlers.captureState !== undefined && record.preStateHash === null) {
    return err(approvalInvalid('Preview required'));
  }
  return ok(undefined);
};

const reusablePreview = (
  record: OperationRecordPlaintext,
  descriptor: OperationDescriptor,
  nowIso: string,
  ttlMinutes: number,
): boolean =>
  previewFresh(record, nowIso, ttlMinutes) &&
  previewRenders(record.preview) &&
  (descriptor.handlers.captureState === undefined || record.preStateHash !== null);

interface RenderedPreview {
  preview: JsonValue;
  preStateHash: string | null;
}

interface ContainmentPreviewAnnotation {
  id: string;
  path: string;
  shared: boolean;
  sharedVia?: string | undefined;
}

const unavailablePreview = (): JsonValue => ({
  block: { kind: 'unavailable', reason: 'Preview is unavailable' },
  untrusted: [],
});

const annotateContainmentBlock = (block: PreviewBlock, annotations: readonly ContainmentPreviewAnnotation[]): PreviewBlock => {
  if (block.kind === 'group') return { ...block, blocks: block.blocks.map((child) => annotateContainmentBlock(child, annotations)) };
  if (block.kind !== 'resource') return block;
  const annotation = annotations.find((item) => item.id === block.id);
  if (annotation === undefined) return block;
  return {
    ...block,
    meta: {
      ...block.meta,
      path: annotation.path,
      ...(annotation.shared ? { shared: 'yes' } : {}),
      ...(annotation.sharedVia === undefined ? {} : { sharedVia: annotation.sharedVia }),
    },
  };
};

const annotateContainmentPreview = (preview: OperationPreview, annotations: readonly ContainmentPreviewAnnotation[]): OperationPreview =>
  annotations.length === 0 ? preview : { ...preview, block: annotateContainmentBlock(preview.block, annotations) };

const chainAnnotations = (chain: Extract<ContainmentChain, { kind: 'resolved' }>): readonly ContainmentPreviewAnnotation[] => {
  const names = chain.names ?? chain.ids;
  const hopIndex = chain.sharedHop === null ? -1 : chain.ids.indexOf(chain.sharedHop);
  return chain.ids.map((id, index) => ({
    id,
    path: names.slice(index).reverse().join('/'),
    shared: index === 0 && chain.sharedHop !== null,
    ...(index === 0 && hopIndex > 0 ? { sharedVia: names[hopIndex] } : {}),
  }));
};

const containmentAnnotations = (
  containment: readonly {
    obligation: { value: string };
    chain: ContainmentChain;
  }[],
): readonly ContainmentPreviewAnnotation[] => {
  const annotations = containment.flatMap((item) => (item.chain.kind === 'resolved' ? chainAnnotations(item.chain) : []));
  return [...annotations.filter((item) => item.shared), ...annotations.filter((item) => !item.shared)];
};

const renderPreview = async (
  deps: ProjectDeps,
  handlers: BoundOperationHandlers,
  input: JsonObject,
  annotations: readonly ContainmentPreviewAnnotation[] = [],
): Promise<RenderedPreview> => {
  if (handlers.captureState !== undefined) {
    const firstPreState = await handlers.captureState(input);
    if (!firstPreState.ok) return { preview: unavailablePreview(), preStateHash: null };
    const firstHash = deps.hasher.sha256Hex(canonicalize(firstPreState.value));
    const preview = await handlers.preview(input);
    if (!preview.ok) return { preview: unavailablePreview(), preStateHash: null };
    const secondPreState = await handlers.captureState(input);
    if (!secondPreState.ok) return { preview: unavailablePreview(), preStateHash: null };
    if (deps.hasher.sha256Hex(canonicalize(secondPreState.value)) !== firstHash) {
      return { preview: unavailablePreview(), preStateHash: null };
    }
    return { preview: jsonValueSchema.parse(annotateContainmentPreview(preview.value, annotations)), preStateHash: firstHash };
  }
  const preview = await handlers.preview(input);
  if (!preview.ok) return { preview: unavailablePreview(), preStateHash: null };
  return { preview: jsonValueSchema.parse(annotateContainmentPreview(preview.value, annotations)), preStateHash: null };
};

const previewContainment = async (
  deps: ProjectDeps,
  binding: ProviderBinding,
  obligations: readonly ContainmentObligation[],
  mode: { executionMode: Credential['executionMode']; readOnly: boolean },
  memo: ContainmentMemo,
): Promise<Result<readonly ContainmentPreviewAnnotation[], AppError>> => {
  if (obligations.length === 0) return ok([]);
  if (deps.containmentResolver === undefined) return err(validation('Containment resolver is not configured'));
  const providerCtx = connectionContext(ok(binding));
  if (!providerCtx.ok) return providerCtx;
  const containment = await checkContainment(
    {
      clock: deps.clock,
      containmentMemoSeconds: deps.containmentMemoSeconds ?? 30,
      resolver: deps.containmentResolver,
    },
    { providerCtx: providerCtx.value, ...mode },
    obligations,
    'preview',
    memo,
  );
  return containment.ok ? ok(containmentAnnotations(containment.value)) : containment;
};

const activeProjectRecords = (records: readonly OperationRecordPlaintext[]): readonly OperationRecordPlaintext[] =>
  records.filter((record) => record.kind !== 'read' && (record.status === 'proposed' || record.status === 'approved'));

type SequencedWrite = OperationRecordPlaintext & { kind: 'write'; sequence: number };

const isSequencedWrite = (record: OperationRecordPlaintext): record is SequencedWrite =>
  record.kind === 'write' && record.sequence !== null;

const resourceAdmission = async (
  descriptor: OperationDescriptor,
  handlers: BoundOperationHandlers,
  input: JsonObject,
): Promise<Result<void, AppError>> => {
  if (!isSecretsCustody(descriptor) || handlers.captureState === undefined) return ok(undefined);
  const anchored = await handlers.captureState(input);
  return anchored.ok ? ok(undefined) : anchored;
};

const resourceAutoRouting = async (
  credential: Credential,
  descriptor: OperationDescriptor,
  autoAllowed: BoundOperationHandlers['autoAllowed'],
  input: JsonObject,
): Promise<Result<void, AppError>> => {
  if (descriptor.meta.readOnly || descriptor.meta.reversible || descriptor.meta.resourceAutoPolicy !== true || autoAllowed === undefined) {
    return err(approvalRequired('Operation requires owner approval'));
  }
  const beforeLookup = decideSecretCall(credential, 'auto');
  if (beforeLookup.effectiveApproval === 'refused') return err(secretCallRefusal(beforeLookup));
  const allowed = await autoAllowed(input);
  if (!allowed.ok) return allowed;
  const decision = decideSecretCall(credential, allowed.value ? 'auto' : 'batch');
  return decision.effectiveApproval === 'refused' ? err(secretCallRefusal(decision)) : ok(undefined);
};

export const modeRouting = async (
  credential: Credential,
  descriptor: OperationDescriptor,
  autoAllowed: BoundOperationHandlers['autoAllowed'],
  input: JsonObject,
): Promise<Result<void, AppError>> => {
  if (credential.executionMode !== 'auto') return ok(undefined);
  if (descriptor.meta.readOnly) return ok(undefined);
  if (!descriptor.meta.reversible) return resourceAutoRouting(credential, descriptor, autoAllowed, input);
  if (descriptor.meta.riskClass === 'high' && !credential.allowHighRiskAuto) {
    return err(forbidden('High-risk auto execution is not allowed'));
  }
  return ok(undefined);
};

const secretsAutoAllowed = (
  deps: ProjectDeps,
  credential: Credential,
  descriptor: OperationDescriptor,
): Result<BoundOperationHandlers['autoAllowed'], AppError> => {
  if (!isSecretsCustody(descriptor)) return ok(undefined);
  const binding = providerContextFor(descriptor, {
    auditEvents: deps.auditEvents,
    clock: deps.clock,
    connection: null,
    credentialId: credential.id,
    egress: null,
    executionMode: credential.executionMode,
    ids: deps.ids,
    operationRecordId: null,
    quota: unmeteredQuota,
    secrets: deps.secrets,
    tokenSupplier: deps.tokenSupplier,
  });
  return binding.ok ? ok(binding.value.handlers.autoAllowed) : binding;
};

const approvalExpiresAt = (decidedAt: string, minutes: number): string => addMinutes(decidedAt, minutes);

const approvalFor = (
  deps: ProjectDeps,
  project: Project,
  credential: Credential,
  record: OperationRecordPlaintext,
  descriptor: OperationDescriptor,
  constraintsHash: string,
  decidedAt: string,
  allowStale: boolean,
): Approval => ({
  id: deps.ids.nextId(),
  projectId: project.id,
  operationRecordId: record.id,
  decision: 'approve',
  boundCredentialId: credential.id,
  boundOperationId: record.operationId,
  boundInputHash: record.inputHash,
  boundResourceIds: [...descriptor.handlers.resourceSelector(jsonObjectSchema.parse(record.input))],
  boundConstraintsHash: constraintsHash,
  boundRegistryVersion: descriptor.meta.version,
  boundPreStateHash: record.preStateHash,
  allowStale,
  nonce: deps.ids.nextId(),
  expiresAt: approvalExpiresAt(decidedAt, deps.approvalTtlMinutes),
  consumedAt: null,
  decidedAt,
});

const transitionRecord = (
  record: OperationRecordPlaintext,
  event: Parameters<typeof applyTransition>[1],
  guards: Parameters<typeof applyTransition>[2],
): Result<{ operationRecordId: string; fromStatus: OperationRecordPlaintext['status']; toStatus: OperationRecordPlaintext['status'] }, AppError> => {
  const next = applyTransition(record.status, event, guards);
  if (!next.ok) return next;
  return ok({ operationRecordId: record.id, fromStatus: record.status, toStatus: next.value });
};

interface ValidateApprovalInput {
  approval: Approval;
  credential: Credential;
  descriptor: OperationDescriptor;
  hasher: HasherPort;
  nowIso: string;
  record: OperationRecordPlaintext;
}

export const validateApproval = (input: ValidateApprovalInput): Result<void, AppError> => {
  if (input.approval.boundInputHash !== input.record.inputHash) return err(approvalInvalid('Approval binding mismatch'));
  if (input.approval.boundOperationId !== input.record.operationId) return err(approvalInvalid('Approval binding mismatch'));
  if (input.approval.boundCredentialId !== input.credential.id) return err(approvalInvalid('Approval binding mismatch'));
  const resourceIds = input.descriptor.handlers.resourceSelector(jsonObjectSchema.parse(input.record.input));
  if (!sameStringArray(input.approval.boundResourceIds, resourceIds)) return err(approvalInvalid('Approval binding mismatch'));
  const constraintsHash = credentialGrantBindingHash(input.credential, input.record.operationId, input.hasher);
  if (!constraintsHash.ok) return err(approvalInvalid('Approval binding mismatch'));
  if (input.approval.boundConstraintsHash !== constraintsHash.value) return err(approvalInvalid('Approval binding mismatch'));
  if (input.approval.boundRegistryVersion !== input.descriptor.meta.version) {
    return err(approvalInvalid('Approval binding mismatch'));
  }
  if (input.approval.operationRecordId !== input.record.id) return err(approvalInvalid('Approval binding mismatch'));
  if (Date.parse(input.nowIso) >= Date.parse(input.approval.expiresAt)) {
    return err(approvalInvalid('Approval expired', { reason: 'approval_expired' }));
  }
  return ok(undefined);
};

export const createProject = async (
  deps: ProjectDeps,
  ctx: UseCaseContext,
  input: ProjectCreateInput,
): Promise<Result<ProjectCreateOutput, AppError>> => {
  const actor = authorizeAgent(ctx, 'project:create');
  if (!actor.ok) return actor;
  const now = deps.clock.nowIso();
  const project = await deps.projects.create({
    id: deps.ids.nextId(),
    name: input.name,
    credentialId: actor.value.credential.id,
    connectionId: actor.value.credential.connectionId,
    status: 'draft',
    note: input.note ?? null,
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
  });
  await deps.auditEvents.append({
    id: deps.ids.nextId(),
    at: now,
    actor: actorForAudit(actor.value.credential),
    action: 'project.created',
    subject: { projectId: project.id, credentialId: project.credentialId, ...connectionSubject(project.connectionId) },
    callKind: null,
    payload: { projectId: project.id, name: project.name, note: project.note },
  });
  return ok(detailView(project, [], now, ctx.actor, deps));
};

export const proposeOperation = async (
  deps: ProjectDeps,
  ctx: UseCaseContext,
  projectId: string,
  input: ProjectOperationProposeInput,
): Promise<Result<ProjectOperationProposeOutput, AppError>> => {
  const actor = authorizeAgent(ctx, 'project:propose');
  if (!actor.ok) return actor;
  const projectResult = await loadVisibleProject(deps, ctx, projectId);
  if (!projectResult.ok) return projectResult;
  const project = projectResult.value;
  const items = proposalItems(input);
  if (items.length > deps.maxBatchItems) {
    return err(validation('Batch exceeds ZTAB_MAX_BATCH_ITEMS', { max: deps.maxBatchItems }));
  }
  const evaluations: ProposalEvaluation[] = [];
  const containmentMemo = createContainmentMemo(deps.containmentMemoSeconds ?? 30);
  for (const [index, item] of items.entries()) {
    const now = deps.clock.nowIso();
    const existing =
      item.clientRef === undefined
        ? null
        : await deps.operationRecords.findByProjectIdAndClientRef(project.id, item.clientRef);
    if (existing !== null) {
      evaluations.push({ ok: true, index, item, existing });
      continue;
    }
    if (project.status !== 'draft') return err(conflict('Project is not draft'));
    const authorization = await authorizeProposal(deps, actor.value.credential, project, item, now, containmentMemo);
    if (authorization.ok) {
      evaluations.push({ ok: true, index, item, descriptor: authorization.value.descriptor, input: authorization.value.input, existing: null });
    } else {
      evaluations.push({ ok: false, index, item, error: authorization.error });
    }
  }
  const failed = evaluations.find((evaluation) => !evaluation.ok);
  if (failed !== undefined) {
    const now = deps.clock.nowIso();
    for (const evaluation of evaluations) {
      if (!evaluation.ok) {
        await auditProposalDenial(deps, actor.value.credential, project, evaluation.item, evaluation.error, now);
      }
    }
    return err({ ...failed.error, details: proposalFailureDetails(failed.error, evaluations) });
  }
  const records: OperationRecordPlaintext[] = [];
  let allCreated = true;
  const outputItems: ProjectOperationProposeOutput['items'] = [];
  for (const evaluation of evaluations) {
    if (!evaluation.ok) continue;
    if (evaluation.existing !== null) {
      records.push(evaluation.existing);
      allCreated = false;
      outputItems.push({
        index: evaluation.index,
        clientRef: evaluation.item.clientRef ?? null,
        created: false,
        recordId: evaluation.existing.id,
      });
      continue;
    }
    const now = deps.clock.nowIso();
    const stored = await deps.operationRecords.createProposed(
      proposedRecord(deps, project, evaluation.item, evaluation.descriptor, evaluation.input, now),
    );
    records.push(stored.record);
    allCreated = allCreated && stored.created;
    outputItems.push({
      index: evaluation.index,
      clientRef: evaluation.item.clientRef ?? null,
      created: stored.created,
      recordId: stored.record.id,
    });
    if (stored.created) await auditProposalSuccess(deps, actor.value.credential, project, stored.record, now);
  }
  return ok({ records, created: allCreated, items: outputItems });
};

export const submitProject = async (
  deps: ProjectDeps,
  ctx: UseCaseContext,
  projectId: string,
): Promise<Result<ProjectSubmitOutput, AppError>> => {
  const actor = authorizeAgent(ctx, 'project:submit');
  if (!actor.ok) return actor;
  if (stopsAgentWrites(deps.killSwitch)) {
    return err(forbidden('Agent writes are disabled'));
  }
  const projectResult = await loadVisibleProject(deps, ctx, projectId);
  if (!projectResult.ok) return projectResult;
  const project = projectResult.value;
  const now = deps.clock.nowIso();
  if (isProjectExpiredAt(project.expiresAt, now)) return err(conflict('Project is expired'));
  const operations = await deps.operationRecords.listByProjectId(project.id);
  const writes = operations.filter((operation) => operation.kind === 'write');
  for (const record of writes) {
    const descriptor = deps.registry.get(record.operationId);
    if (descriptor === null) return err(notFound('Operation not found'));
    const autoAllowed = secretsAutoAllowed(deps, actor.value.credential, descriptor);
    if (!autoAllowed.ok) return autoAllowed;
    const routed = await modeRouting(actor.value.credential, descriptor, autoAllowed.value, jsonObjectSchema.parse(record.input));
    if (!routed.ok) return routed;
  }
  const sortedWrites = [...writes].sort((left, right) => left.proposedAt?.localeCompare(right.proposedAt ?? '') ?? 0);
  const autoMode = actor.value.credential.executionMode === 'auto';
  const sequences = sortedWrites.map((record, index) => {
    const status = autoMode ? applyTransition(record.status, 'autoAuthorized', { autoAuthorizationAllowed: true }) : ok(record.status);
    if (!status.ok) return status;
    return ok({ operationRecordId: record.id, sequence: index + 1, fromStatus: record.status, status: status.value });
  });
  const failedSequence = sequences.find((sequence) => !sequence.ok);
  if (failedSequence !== undefined) return failedSequence;
  const sequenceValues = sequences.filter((sequence) => sequence.ok).map((sequence) => sequence.value);
  const hashRecords = sortedWrites.map((record) => {
    const sequenced = sequenceValues.find((sequence) => sequence.operationRecordId === record.id);
    return sequenced === undefined ? record : { ...record, status: sequenced.status };
  });
  const submittedAt = now;
  const expiresAt = addHours(submittedAt, deps.projectTtlHours);
  const allAuto = autoMode;
  const projectStatus: ProjectStatus = allAuto ? 'executing' : 'submitted';
  const frozen = await deps.projects.freezeAndSubmit({
    projectId: project.id,
    sequences: sequenceValues,
    submittedAt,
    expiresAt,
    projectHash: deps.hasher.sha256Hex(canonicalize(projectHashInput(hashRecords))),
    projectStatus,
    startedAt: allAuto ? submittedAt : null,
    boundExecutionMode: actor.value.credential.executionMode,
    boundAllowHighRiskAuto: actor.value.credential.allowHighRiskAuto,
  });
  if (!frozen.ok) return err(frozen.reason === 'conflict' ? conflict('Project is not draft') : notFound('Project not found'));
  await deps.auditEvents.append({
    id: deps.ids.nextId(),
    at: now,
    actor: actorForAudit(actor.value.credential),
    action: 'project.submitted',
    subject: { projectId: project.id, credentialId: project.credentialId, ...connectionSubject(project.connectionId) },
    callKind: null,
    payload: { projectId: project.id, projectHash: frozen.project.projectHash, operationCount: writes.length },
  });
  const executorEnqueued = allAuto;
  if (executorEnqueued) {
    const enqueued = await deps.executorQueue.enqueueProject(project.id);
    if (!enqueued.ok) return enqueued;
  }
  const refreshedOperations = await deps.operationRecords.listByProjectId(project.id);
  const awaitingApproval = awaitingApprovalEvent(frozen.project, refreshedOperations);
  if (awaitingApproval !== null) await deps.notifier?.enqueue(awaitingApproval);
  return ok({
    ...detailView(frozen.project, refreshedOperations, now, ctx.actor, deps),
    ...(executorEnqueued ? {} : { awaiting: 'owner' }),
    executorEnqueued,
  });
};

export const previewProject = async (
  deps: ProjectDeps,
  ctx: UseCaseContext,
  projectId: string,
): Promise<Result<ProjectPreviewOutput, AppError>> => {
  const allowed = authorize(ctx, 'project:preview');
  if (!allowed.ok) return allowed;
  const projectResult = await loadVisibleProject(deps, ctx, projectId);
  if (!projectResult.ok) return projectResult;
  const project = projectResult.value;
  const now = deps.clock.nowIso();
  if (isProjectExpiredAt(project.expiresAt, now)) return err(conflict('Project is expired'));
  const connection = project.connectionId === null ? null : await deps.connections.findById(project.connectionId);
  if (project.connectionId !== null && connection === null) return err(notFound('Connection not found'));
  const credential = await deps.credentials.findById(project.credentialId);
  if (credential === null) return err(notFound('Credential not found'));
  const operations = await deps.operationRecords.listByProjectId(project.id);
  const containmentMemo = createContainmentMemo(deps.containmentMemoSeconds ?? 30);
  for (const record of activeProjectRecords(operations)) {
    const descriptor = deps.registry.get(record.operationId);
    if (descriptor === null) return err(notFound('Operation not found'));
    if (reusablePreview(record, descriptor, now, deps.previewTtlMinutes)) continue;
    const input = jsonObjectSchema.parse(record.input);
    const grant = grantFor(credential, record.operationId);
    if (grant === null) return err(notFound('Credential grant not found'));
    const compiled = compileGrantConstraints(grant, { constrainable: [...descriptor.meta.constrainable] }, deps.patternEngine);
    if (!compiled.ok) return compiled;
    const obligations = grantContainmentObligations(compiled.value.grant, descriptor.meta, input, credential.executionMode);
    const binding = providerContextFor(descriptor, {
      auditEvents: deps.auditEvents,
      clock: deps.clock,
      connection,
      credentialId: credential.id,
      egress: null,
      executionMode: null,
      ids: deps.ids,
      operationRecordId: record.id,
      quota: unmeteredQuota,
      secrets: deps.secrets,
      tokenSupplier: deps.tokenSupplier,
    });
    const annotations = binding.ok
      ? await previewContainment(
          deps,
          binding.value,
          obligations,
          { executionMode: credential.executionMode, readOnly: descriptor.meta.readOnly },
          containmentMemo,
        )
      : binding;
    const rendered =
      binding.ok && annotations.ok
        ? await renderPreview(deps, binding.value.handlers, input, annotations.value)
        : { preview: unavailablePreview(), preStateHash: null };
    const stored = await deps.operationRecords.storePreview({
      operationRecordId: record.id,
      preview: rendered.preview,
      previewedAt: now,
      preStateHash: rendered.preStateHash,
    });
    if (stored === null) return err(notFound('Operation not found'));
  }
  const refreshedProject = await deps.projects.findById(project.id);
  if (refreshedProject === null) return err(notFound('Project not found'));
  const refreshedOperations = await deps.operationRecords.listByProjectId(project.id);
  const writes = refreshedOperations.filter(isSequencedWrite).sort((left, right) => left.sequence - right.sequence);
  const updated = await deps.projects.updateProjectHash?.({
    projectId: project.id,
    projectHash: deps.hasher.sha256Hex(canonicalize(projectHashInput(writes))),
    previewedAt: now,
  }) ?? refreshedProject;
  return ok(detailView(updated, refreshedOperations, now, ctx.actor, deps));
};

export const approveProject = async (
  deps: ProjectDeps,
  ctx: UseCaseContext,
  projectId: string,
  input: ProjectApproveInput,
): Promise<Result<ProjectApproveOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'project:approve');
  if (!owner.ok) return owner;
  const projectResult = await loadVisibleProject(deps, ctx, projectId);
  if (!projectResult.ok) return projectResult;
  const project = projectResult.value;
  if (project.projectHash === null || project.projectHash !== input.expectedProjectHash) {
    return err(approvalInvalid('Project changed since preview'));
  }
  const credential = await deps.credentials.findById(project.credentialId);
  if (credential === null) return err(notFound('Credential not found'));
  const now = deps.clock.nowIso();
  if (isProjectExpiredAt(project.expiresAt, now)) return err(approvalInvalid('Project is expired'));
  const operations = await deps.operationRecords.listByProjectId(project.id);
  const activeRecords = activeProjectRecords(operations);
  if (activeRecords.length === 0) return err(conflict('Project has no items awaiting approval'));
  const expectedItems = new Map((input.expectedItems ?? []).map((item) => [item.operationRecordId, item.preStateHash]));
  for (const [operationRecordId, preStateHash] of expectedItems) {
    const record = activeRecords.find((item) => item.id === operationRecordId);
    if (record === undefined || record.preStateHash !== preStateHash) return err(approvalInvalid('Preview changed since review'));
  }
  const rejectItemIds = input.rejectItemIds ?? [];
  const activeIds = new Set(activeRecords.map((record) => record.id));
  if (!rejectItemIds.every((id) => activeIds.has(id))) return err(approvalInvalid('Reject item is not approvable'));
  const rejected = new Set(rejectItemIds);
  const approvals: Approval[] = [];
  const approvedTransitions = [];
  const rejectedTransitions = [];
  for (const record of activeRecords) {
    if (rejected.has(record.id)) {
      const rejectedTransition = transitionRecord(record, 'ownerRejected', { ownerRejectionRecorded: true });
      if (!rejectedTransition.ok) return rejectedTransition;
      rejectedTransitions.push(rejectedTransition.value);
      continue;
    }
    const descriptor = deps.registry.get(record.operationId);
    if (descriptor === null) return err(notFound('Operation not found'));
    const approvable = approvablePreview(record, descriptor, now, deps.previewTtlMinutes);
    if (!approvable.ok) return approvable;
    const constraintsHash = credentialGrantBindingHash(credential, record.operationId, deps.hasher);
    if (!constraintsHash.ok) return constraintsHash;
    const approvedTransition = transitionRecord(record, 'ownerApproved', { approvalRecordValidAndBound: true });
    if (!approvedTransition.ok) return approvedTransition;
    approvedTransitions.push(approvedTransition.value);
    approvals.push(approvalFor(deps, project, credential, record, descriptor, constraintsHash.value, now, input.allowStale ?? false));
  }
  const approved = await deps.projects.approveItems({
    projectId: project.id,
    approvals,
    approvedTransitions,
    rejectedTransitions,
    rejectItemIds,
    decidedAt: now,
    projectStatus: approvals.length === 0 ? 'rejected' : 'executing',
    startedAt: now,
  });
  if (!approved.ok) return err(approved.reason === 'conflict' ? conflict('Project is not awaiting approval') : notFound('Project not found'));
  for (const approval of approvals) {
    await deps.auditEvents.append({
      id: deps.ids.nextId(),
      at: now,
      actor: owner.value,
      action: 'approval.granted',
      subject: { projectId: project.id, operationRecordId: approval.operationRecordId, credentialId: credential.id },
      callKind: null,
      payload: {
        approvalId: approval.id,
        operationRecordId: approval.operationRecordId,
        expiresAt: approval.expiresAt,
        allowStale: approval.allowStale,
      },
    });
  }
  for (const rejectedId of rejectItemIds) {
    await deps.auditEvents.append({
      id: deps.ids.nextId(),
      at: now,
      actor: owner.value,
      action: 'approval.rejected',
      subject: { projectId: project.id, operationRecordId: rejectedId, credentialId: credential.id },
      callKind: null,
      payload: { operationRecordId: rejectedId },
    });
  }
  const enqueued = await deps.executorQueue.enqueueProject(project.id);
  if (!enqueued.ok) return enqueued;
  const refreshedOperations = await deps.operationRecords.listByProjectId(project.id);
  return ok({ ...detailView(approved.project, refreshedOperations, now, ctx.actor, deps), executorEnqueued: true });
};

export const rejectProject = async (
  deps: ProjectDeps,
  ctx: UseCaseContext,
  projectId: string,
): Promise<Result<ProjectRejectOutput, AppError>> => {
  const allowed = authorize(ctx, 'project:reject');
  if (!allowed.ok) return allowed;
  const projectResult = await loadVisibleProject(deps, ctx, projectId);
  if (!projectResult.ok) return projectResult;
  const now = deps.clock.nowIso();
  const rejected = await deps.projects.reject(projectResult.value.id, now);
  if (!rejected.ok) return err(rejected.reason === 'conflict' ? conflict('Project cannot be rejected') : notFound('Project not found'));
  await appendProjectDecision(deps, ctx, rejected.project, 'project.rejected', now);
  const operations = await deps.operationRecords.listByProjectId(rejected.project.id);
  return ok(detailView(rejected.project, operations, now, ctx.actor, deps));
};

export const cancelProject = async (
  deps: ProjectDeps,
  ctx: UseCaseContext,
  projectId: string,
): Promise<Result<ProjectCancelOutput, AppError>> => {
  const allowed = authorize(ctx, 'project:cancel');
  if (!allowed.ok) return allowed;
  const projectResult = await loadVisibleProject(deps, ctx, projectId);
  if (!projectResult.ok) return projectResult;
  const now = deps.clock.nowIso();
  const cancelled = await deps.projects.cancel(projectResult.value.id, now);
  if (!cancelled.ok) return err(cancelled.reason === 'conflict' ? conflict('Project cannot be cancelled') : notFound('Project not found'));
  await appendProjectDecision(deps, ctx, cancelled.project, 'project.cancelled', now);
  const operations = await deps.operationRecords.listByProjectId(cancelled.project.id);
  return ok(detailView(cancelled.project, operations, now, ctx.actor, deps));
};

const secretCallInputSchema = z.looseObject({
  pool: z.string().min(1),
  secret: z.string().min(1),
  method: z.string().min(1).optional(),
  host: z.string().min(1).optional(),
  path: z.string().min(1).optional(),
});

const upstreamStatusSchema = z.looseObject({ response: z.looseObject({ status: z.number().int() }) });

const secretCallOf = (deps: Pick<ProjectDeps, 'registry'>, operations: ProjectGetOutput['operations']): ProjectSecretCall | null => {
  const writes = operations.filter((operation) => operation.kind === 'write' && operation.undoesOperationId === null);
  const [only] = writes;
  if (writes.length !== 1 || only === undefined) return null;
  const descriptor = deps.registry.get(only.operationId);
  if (descriptor === null || !isSecretsCustody(descriptor)) return null;
  const input = secretCallInputSchema.safeParse(only.input);
  if (!input.success) return null;
  return {
    pool: input.data.pool,
    secret: input.data.secret,
    method: input.data.method ?? null,
    host: input.data.host ?? null,
    path: input.data.path ?? null,
    upstreamStatus: upstreamStatusSchema.safeParse(only.result).data?.response.status ?? null,
  };
};

const changeKindsOf = (deps: Pick<ProjectDeps, 'registry'>, operations: ProjectGetOutput['operations']): ProjectChangeKind[] => {
  const kinds = new Map<string, ProjectChangeKind>();
  for (const operation of operations) {
    if (operation.kind !== 'write' || operation.undoesOperationId !== null) continue;
    const known = kinds.get(operation.operationId);
    if (known !== undefined) {
      known.count += 1;
      continue;
    }
    const meta = deps.registry.get(operation.operationId)?.meta;
    kinds.set(operation.operationId, {
      operationId: operation.operationId,
      provider: meta?.provider ?? operation.operationId.split('.')[0] ?? operation.operationId,
      title: meta?.title ?? operation.operationId,
      count: 1,
      reversible: meta !== undefined && !meta.readOnly && meta.reversible,
    });
  }
  return [...kinds.values()];
};

export const listProjects = async (
  deps: ProjectDeps,
  ctx: UseCaseContext,
): Promise<Result<ProjectsListOutput, AppError>> => {
  const allowed = authorize(ctx, 'project:read');
  if (!allowed.ok) return allowed;
  const now = deps.clock.nowIso();
  const projects =
    ctx.actor.kind === 'agent' ? await deps.projects.listByCredentialId(ctx.actor.credential.id) : await deps.projects.list();
  const viewed: ProjectsListOutput = [];
  for (const project of projects) {
    const operations = await deps.operationRecords.listByProjectId(project.id);
    const view = detailView(project, operations, now, ctx.actor, deps);
    viewed.push({ ...view.project, secretCall: secretCallOf(deps, view.operations), changes: changeKindsOf(deps, view.operations) });
  }
  return ok(viewed);
};

export const getProject = async (
  deps: ProjectDeps,
  ctx: UseCaseContext,
  projectId: string,
): Promise<Result<ProjectGetOutput, AppError>> => {
  const allowed = authorize(ctx, 'project:read');
  if (!allowed.ok) return allowed;
  const projectResult = await loadVisibleProject(deps, ctx, projectId);
  if (!projectResult.ok) return projectResult;
  const now = deps.clock.nowIso();
  const operations = await deps.operationRecords.listByProjectId(projectResult.value.id);
  return ok(detailView(projectResult.value, operations, now, ctx.actor, deps));
};

export const getOperation = async (
  deps: ProjectDeps,
  ctx: UseCaseContext,
  operationRecordId: string,
): Promise<Result<OperationGetOutput, AppError>> => {
  const allowed = authorize(ctx, 'project:read');
  if (!allowed.ok) return allowed;
  const record = await deps.operationRecords.findById(operationRecordId);
  if (record === null) return err(notFound('Operation not found'));
  if (record.projectId === null) {
    if (ctx.actor.kind === 'agent') return err(notFound('Operation not found'));
    return ok(agentOperationView(deps, record));
  }
  const project = await loadVisibleProject(deps, ctx, record.projectId);
  if (!project.ok) return err(notFound('Operation not found'));
  return ok(ctx.actor.kind === 'agent' ? agentOperationView(deps, record) : record);
};
