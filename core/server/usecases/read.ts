import type { ReadOperationInput, ReadOperationOutput } from '#core/contract/index.js';
import {
  canonicalize,
  compileGrantConstraints,
  constraintViolation,
  credentialExpired,
  err,
  forbidden,
  internal,
  jsonObjectSchema,
  notFound,
  ok,
  reauthRequired,
  scopeMissing,
  validation,
  type AppError,
  type ConstraintPatternEngine,
  type Credential,
  type Grant,
  type JsonObject,
  type Result,
} from '#core/domain/index.js';
import { evaluate as evaluateConstraints } from '#core/domain/index.js';

import { authorizeAgent, type UseCaseContext } from '../authorize.js';
import { checkContainment, createContainmentMemo, grantContainmentObligations } from '../containment.js';
import { createProviderContext, credentialQuota, custodyMismatch, isSecretsDescriptor } from '../provider-context.js';
import type {
  Clock,
  ConnectionRepository,
  ContainmentResolverPort,
  HasherPort,
  IdGenerator,
  LedgerRepositories,
  OperationDescriptor,
  OperationRecordPlaintext,
  OperationRegistryPort,
  RateLimitPort,
  TokenSupplierPort,
} from '../ports.js';
import { scopesSatisfied, type ScopeCoverage } from '../scopes.js';

interface ReadDeps {
  auditEvents: LedgerRepositories['auditEvents'];
  clock: Clock;
  connections: Pick<ConnectionRepository, 'findById'>;
  hasher: HasherPort;
  ids: IdGenerator;
  operationRecords: Pick<LedgerRepositories['operationRecords'], 'create' | 'finishExecution'>;
  patternEngine: ConstraintPatternEngine;
  projects: Pick<LedgerRepositories['projects'], 'findById'>;
  rateLimits: RateLimitPort;
  registry: OperationRegistryPort;
  scopeCoverage: ScopeCoverage;
  tokenSupplier: TokenSupplierPort;
  containmentResolver?: ContainmentResolverPort | undefined;
  containmentMemoSeconds?: number | undefined;
}

const operationError = (error: AppError): NonNullable<OperationRecordPlaintext['error']> => ({
  code: error.code,
  message: error.message,
  ...(error.details === undefined ? {} : { details: error.details }),
});

const readRecord = (
  deps: ReadDeps,
  descriptor: OperationDescriptor,
  input: ReadOperationInput,
  parsedInput: JsonObject,
  now: string,
): OperationRecordPlaintext => ({
  id: deps.ids.nextId(),
  projectId: input.projectId ?? null,
  sequence: null,
  operationId: input.operationId,
  kind: 'read',
  clientRef: null,
  input: parsedInput,
  inputHash: deps.hasher.sha256Hex(canonicalize(parsedInput)),
  status: 'executing',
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
  boundRegistryVersion: descriptor.meta.version,
  proposedAt: now,
  decidedAt: null,
  startedAt: now,
  finishedAt: null,
});

const credentialActive = (credential: Credential, nowIso: string): Result<void, AppError> => {
  if (credential.revokedAt !== null) return err(credentialExpired('Credential expired or revoked'));
  if (credential.expiresAt !== null && Date.parse(credential.expiresAt) <= Date.parse(nowIso)) {
    return err(credentialExpired('Credential expired or revoked'));
  }
  return ok(undefined);
};

const grantFor = (credential: Credential, operationId: string): Grant | null =>
  credential.grants.find((grant) => grant.operationId === operationId) ?? null;

const parsedInput = (descriptor: OperationDescriptor, input: ReadOperationInput['input']): Result<JsonObject, AppError> => {
  const parsed = descriptor.meta.input.safeParse(input);
  if (!parsed.success) return err(validation('Invalid read input', parsed.error.issues));
  const json = jsonObjectSchema.safeParse(parsed.data);
  if (!json.success) return err(validation('Read input must be JSON-compatible', json.error.issues));
  return ok(json.data);
};

export const executeRead = async (
  deps: ReadDeps,
  ctx: UseCaseContext,
  input: ReadOperationInput,
): Promise<Result<ReadOperationOutput, AppError>> => {
  const actor = authorizeAgent(ctx, 'read:execute');
  if (!actor.ok) return actor;
  const now = deps.clock.nowIso();
  const active = credentialActive(actor.value.credential, now);
  if (!active.ok) return active;
  const descriptor = deps.registry.get(input.operationId);
  if (descriptor === null) return err(notFound('Operation not found'));
  const connectionId = actor.value.credential.connectionId;
  if (isSecretsDescriptor(descriptor) || connectionId === null) return err(custodyMismatch());
  if (!descriptor.meta.readOnly) return err(validation('Write operations must use project proposals'));
  const grant = grantFor(actor.value.credential, input.operationId);
  if (grant === null) return err(forbidden('Operation is not granted to this credential'));
  const parsed = parsedInput(descriptor, input.input);
  if (!parsed.ok) return parsed;
  const compiled = compileGrantConstraints(grant, { constrainable: [...descriptor.meta.constrainable] }, deps.patternEngine);
  if (!compiled.ok) return compiled;
  const constraints = evaluateConstraints(compiled.value.grant, { constrainable: [...descriptor.meta.constrainable] }, parsed.value);
  if (!constraints.ok) return err(constraintViolation('Constraint violation', constraints.error));
  const obligations = grantContainmentObligations(compiled.value.grant, descriptor.meta, parsed.value, actor.value.credential.executionMode);
  const connection = await deps.connections.findById(connectionId);
  if (connection === null) return err(notFound('Connection not found'));
  if (connection.status !== 'active') return err(reauthRequired('Connection requires reauthentication'));
  if (!scopesSatisfied(connection.grantedScopes, descriptor.meta.scopes, deps.scopeCoverage)) {
    return err(scopeMissing('Required scope is missing'));
  }
  if (obligations.length > 0) {
    if (deps.containmentResolver === undefined) return err(validation('Containment resolver is not configured'));
    const providerCtx = createProviderContext({
      auditEvents: deps.auditEvents,
      clock: deps.clock,
      connection,
      ids: deps.ids,
      operationRecordId: null,
      quota: credentialQuota({ clock: deps.clock, credential: actor.value.credential, rateLimits: deps.rateLimits }),
      tokenSupplier: deps.tokenSupplier,
    });
    const containment = await checkContainment(
      {
        clock: deps.clock,
        containmentMemoSeconds: deps.containmentMemoSeconds ?? 30,
        resolver: deps.containmentResolver,
      },
      { providerCtx, executionMode: actor.value.credential.executionMode, readOnly: descriptor.meta.readOnly },
      obligations,
      'read',
      createContainmentMemo(deps.containmentMemoSeconds ?? 30),
    );
    if (!containment.ok) return containment;
  }
  if (input.projectId !== undefined) {
    const project = await deps.projects.findById(input.projectId);
    if (project === null || project.credentialId !== actor.value.credential.id) return err(notFound('Project not found'));
  }
  const record = await deps.operationRecords.create(
    readRecord(deps, descriptor, input, parsed.value, now),
  );
  const providerCtx = createProviderContext({
    auditEvents: deps.auditEvents,
    clock: deps.clock,
    connection,
    ids: deps.ids,
    operationRecordId: record.id,
    quota: credentialQuota({ clock: deps.clock, credential: actor.value.credential, rateLimits: deps.rateLimits }),
    tokenSupplier: deps.tokenSupplier,
  });
  const result = await descriptor.handlers.execute(providerCtx, parsed.value, null);
  const finishedAt = deps.clock.nowIso();
  const subject = {
    operationRecordId: record.id,
    credentialId: actor.value.credential.id,
    connectionId: connection.id,
    ...(input.projectId === undefined ? {} : { projectId: input.projectId }),
  };
  const finished = await deps.operationRecords.finishExecution({
    recordId: record.id,
    outcome: result.ok ? { ok: true, result: result.value } : { ok: false, error: operationError(result.error) },
    finishedAt,
    fromStatus: 'executing',
    successStatus: 'executed',
    failureStatus: 'failed',
    audit: {
      id: deps.ids.nextId(),
      at: finishedAt,
      actor: { kind: 'agent', credentialId: actor.value.credential.id },
      action: result.ok ? 'read.served' : 'operation.failed',
      subject,
      callKind: null,
      payload: result.ok
        ? {
            operationId: input.operationId,
            inputHash: record.inputHash,
            resultHash: deps.hasher.sha256Hex(canonicalize(result.value)),
          }
        : {
            operationId: input.operationId,
            inputHash: record.inputHash,
            error: { code: result.error.code, message: result.error.message },
          },
    },
  });
  if (finished === null) return err(internal('Read record could not be finished'));
  if (!result.ok) return result;
  return ok({ operationId: input.operationId, operationRecordId: record.id, result: result.value });
};
