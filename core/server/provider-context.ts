import {
  err,
  forbidden,
  internal,
  jsonValueSchema,
  notFound,
  ok,
  reauthRequired,
  scopeMissing,
  validation,
  type AppError,
  type Credential,
  type JsonObject,
  type JsonValue,
  type OperationPreview,
  type Result,
} from '#core/domain/index.js';

import type {
  AuditAppendInput,
  AuditSink,
  Clock,
  ConnectionRepository,
  EgressCall,
  EgressPort,
  GoogleCallKind,
  GoogleConnectionPlaintext,
  IdGenerator,
  OperationCtx,
  OperationDescriptor,
  OperationHandlers,
  OperationRecordPlaintext,
  ProviderCtx,
  ProviderQuota,
  RateLimitPort,
  SecretMetadataPort,
  SecretsOperationDescriptor,
  SecretsProviderCtx,
  SecretsQuota,
  SecretUsePort,
  TokenSupplierPort,
} from './ports.js';
import { scopesSatisfied, type ScopeCoverage } from './scopes.js';

interface AuditSinkInput {
  auditEvents: {
    append: (event: AuditAppendInput) => Promise<unknown>;
  };
  clock: Clock;
  connectionId: string;
  ids: IdGenerator;
  operationRecordId: OperationRecordPlaintext['id'] | null;
}

interface ProviderContextInput extends Omit<AuditSinkInput, 'connectionId'> {
  connection: GoogleConnectionPlaintext;
  quota: ProviderQuota;
  tokenSupplier: TokenSupplierPort;
}

interface ProviderContextForInput extends Omit<AuditSinkInput, 'connectionId'> {
  connection: GoogleConnectionPlaintext | null;
  credentialId: Credential['id'] | null;
  egress: EgressPort | null;
  executionMode: Credential['executionMode'] | null;
  quota: ProviderQuota;
  secretQuota?: SecretsQuota['consumeSecretCall'] | undefined;
  secrets: SecretMetadataPort;
  tokenSupplier: TokenSupplierPort;
  versionAsOf?: string | null | undefined;
}

interface EgressAuditInput extends Omit<AuditSinkInput, 'connectionId'> {
  callKind: 'execute' | 'probe';
  credentialId: Credential['id'] | null;
  executionMode: Credential['executionMode'] | null;
}

export interface BoundOperationHandlers {
  execute: (input: JsonObject, pre: JsonValue | null) => Promise<Result<JsonValue, AppError>>;
  captureState: ((input: JsonObject) => Promise<Result<JsonValue, AppError>>) | undefined;
  preview: (input: JsonObject) => Promise<Result<OperationPreview, AppError>>;
  previewResult: ((result: JsonValue) => Promise<Result<OperationPreview, AppError>>) | undefined;
  autoAllowed: ((input: JsonObject) => Promise<Result<boolean, AppError>>) | undefined;
}

export interface ProviderBinding {
  handlers: BoundOperationHandlers;
  connectionCtx: ProviderCtx | null;
}

const OUTBOUND_SECRET_CALL_KINDS: ReadonlySet<GoogleCallKind> = new Set(['execute', 'probe']);

export const custodyMismatch = (): AppError =>
  forbidden('Operation custody does not match the credential', { reason: 'custody_mismatch' });

export const isSecretsCustody = (descriptor: Pick<OperationDescriptor, 'meta'>): boolean => descriptor.meta.custody === 'secrets';

const secretsCustodyHandlerSets = new WeakSet<object>();

export const hasSecretsCustodyHandlers = (descriptor: { handlers: object }): boolean =>
  secretsCustodyHandlerSets.has(descriptor.handlers);

export const isSecretsDescriptor = (descriptor: OperationDescriptor): descriptor is SecretsOperationDescriptor =>
  descriptor.meta.custody === 'secrets';

export const custodyMatches = (credential: Pick<Credential, 'connectionId'>, descriptor: Pick<OperationDescriptor, 'meta'>): boolean =>
  isSecretsCustody(descriptor) === (credential.connectionId === null);

const isSecretsProviderCtx = (ctx: OperationCtx): ctx is SecretsProviderCtx => 'secrets' in ctx;

const refusedContext = <Output>(): Promise<Result<Output, AppError>> => Promise.resolve(err(custodyMismatch()));

export const secretsCustodyHandlers = (
  handlers: OperationHandlers<SecretsProviderCtx>,
): OperationHandlers<OperationCtx> => {
  const { captureState, previewResult, autoAllowed } = handlers;
  const guarded: OperationHandlers<OperationCtx> = {
    resourceSelector: handlers.resourceSelector,
    execute: (ctx, input, pre) => (isSecretsProviderCtx(ctx) ? handlers.execute(ctx, input, pre) : refusedContext()),
    preview: (ctx, input) => (isSecretsProviderCtx(ctx) ? handlers.preview(ctx, input) : refusedContext()),
    ...(captureState === undefined
      ? {}
      : { captureState: (ctx, input) => (isSecretsProviderCtx(ctx) ? captureState(ctx, input) : refusedContext()) }),
    ...(previewResult === undefined
      ? {}
      : { previewResult: (ctx, result) => (isSecretsProviderCtx(ctx) ? previewResult(ctx, result) : refusedContext()) }),
    ...(autoAllowed === undefined
      ? {}
      : { autoAllowed: (ctx, input) => (isSecretsProviderCtx(ctx) ? autoAllowed(ctx, input) : refusedContext()) }),
  };
  secretsCustodyHandlerSets.add(guarded);
  return guarded;
};

export const credentialQuota = (input: {
  clock: Clock;
  credential: Pick<Credential, 'id' | 'rateLimit'>;
  rateLimits: Pick<RateLimitPort, 'checkOutboundCall'>;
}): ProviderQuota => ({
  consumeOutboundCall: () =>
    input.rateLimits.checkOutboundCall(input.credential.id, input.credential.rateLimit, input.clock.nowIso()),
});

export const secretCallQuota =
  (input: {
    clock: Clock;
    credential: Pick<Credential, 'id' | 'rateLimit'>;
    rateLimits: Pick<RateLimitPort, 'consumeSecretCall'>;
  }): SecretsQuota['consumeSecretCall'] =>
  (secret) =>
    input.rateLimits.consumeSecretCall === undefined
      ? Promise.resolve(err(internal('Secret rate limits are not available')))
      : input.rateLimits.consumeSecretCall({
          credentialId: input.credential.id,
          credentialLimit: input.credential.rateLimit,
          secretId: secret.id,
          secretLimit: secret.rateLimit,
          nowIso: input.clock.nowIso(),
        });

const unavailableSecretQuota: SecretsQuota['consumeSecretCall'] = () =>
  Promise.resolve(err(internal('Secret rate limits are not available in this context')));

export const unmeteredQuota: ProviderQuota = {
  consumeOutboundCall: () => Promise.resolve({ ok: true, value: undefined }),
};

export const createAuditSink = (input: AuditSinkInput): AuditSink => ({
  providerCall: async (event: { callKind: GoogleCallKind; request: JsonValue; response: JsonValue }) => {
    await input.auditEvents.append({
      id: input.ids.nextId(),
      at: input.clock.nowIso(),
      actor: { kind: 'system' },
      action: 'google.call',
      subject: {
        connectionId: input.connectionId,
        ...(input.operationRecordId === null ? {} : { operationRecordId: input.operationRecordId }),
      },
      callKind: event.callKind,
      payload: { request: event.request, response: event.response },
    });
    return { ok: true, value: undefined };
  },
});

const createSecretsAuditSink = (input: Omit<AuditSinkInput, 'connectionId'>): AuditSink => ({
  providerCall: async (event) => {
    if (!OUTBOUND_SECRET_CALL_KINDS.has(event.callKind)) {
      return err(validation('Call kind is not an outbound secret call', { callKind: event.callKind }));
    }
    await input.auditEvents.append({
      id: input.ids.nextId(),
      at: input.clock.nowIso(),
      actor: { kind: 'system' },
      action: 'http.call',
      subject: input.operationRecordId === null ? {} : { operationRecordId: input.operationRecordId },
      callKind: event.callKind,
      payload: { request: event.request, response: event.response },
    });
    return ok(undefined);
  },
});

export const createProviderContext = (input: ProviderContextInput): ProviderCtx => ({
  connection: {
    id: input.connection.id,
    label: input.connection.label,
    accountEmail: input.connection.accountEmail,
    providers: [...input.connection.providers],
    grantedScopes: input.connection.grantedScopes,
    accessTokenExpiresAt: input.connection.accessTokenExpiresAt,
    status: input.connection.status,
    createdAt: input.connection.createdAt,
    lastRefreshedAt: input.connection.lastRefreshedAt,
    lastUsedAt: input.connection.lastUsedAt,
  },
  tokenSupplier: {
    withProviderClient: (provider, useClient) =>
      input.tokenSupplier.withProviderClient(provider, input.connection.id, useClient),
  },
  quota: input.quota,
  audit: createAuditSink({
    auditEvents: input.auditEvents,
    clock: input.clock,
    connectionId: input.connection.id,
    ids: input.ids,
    operationRecordId: input.operationRecordId,
  }),
});

const errorEvidence = (error: AppError): JsonValue => {
  const details = jsonValueSchema.safeParse(error.details);
  return details.success ? { code: error.code, details: details.data } : { code: error.code };
};

const httpCallPayload = (call: EgressCall, executionMode: Credential['executionMode'] | null): JsonValue => {
  const { secret, request, response, egress, requestSent } = call.record;
  return {
    secretId: call.record.secretId,
    secretVersion: secret?.version ?? null,
    configVersion: secret?.configVersion ?? null,
    approvalPolicy: secret?.approvalPolicy ?? null,
    executionMode,
    request: request === null ? null : { method: request.method, url: request.url, headers: { ...request.headers } },
    response:
      response === null
        ? null
        : {
            status: response.status,
            headers: { ...response.headers },
            body: response.body === null ? null : { ...response.body },
            bodyOmitted: response.bodyOmitted === null ? null : { ...response.bodyOmitted },
            scrubbed: response.scrubbed,
          },
    egress: egress === null ? null : { ...egress },
    requestSent,
    ...(call.outcome.ok ? {} : { error: errorEvidence(call.outcome.error) }),
  };
};

const unrecordedCall = (secretId: string): EgressCall => ({
  outcome: err(internal('Outbound call failed')),
  record: { secretId, secret: null, request: null, response: null, egress: null, requestSent: true },
});

const appendHttpCall = async (audit: EgressAuditInput, call: EgressCall): Promise<void> => {
  await audit.auditEvents.append({
    id: audit.ids.nextId(),
    at: audit.clock.nowIso(),
    actor: { kind: 'system' },
    action: 'http.call',
    subject: {
      secretId: call.record.secretId,
      ...(audit.operationRecordId === null ? {} : { operationRecordId: audit.operationRecordId }),
      ...(audit.credentialId === null ? {} : { credentialId: audit.credentialId }),
    },
    callKind: audit.callKind,
    payload: httpCallPayload(call, audit.executionMode),
  });
};

export const auditedEgress = (egress: EgressPort, audit: EgressAuditInput): EgressPort => ({
  send: async (prepared, target) => {
    // why: a rejected send may have written bytes, so the attempt is recorded as sent before the rejection propagates
    const call = await egress.send(prepared, target).catch(async (cause: unknown) => {
      await appendHttpCall(audit, unrecordedCall(target.secretId));
      throw cause;
    });
    await appendHttpCall(audit, call);
    return call;
  },
});

export const usageMarkedEgress = (egress: EgressPort, secretUse: SecretUsePort, clock: Clock): EgressPort => ({
  send: async (prepared, target) => {
    // why: lastUsedAt is bookkeeping, so a failed write must not replace the call the audit and the operation record need, or the cause of a failed send
    const markUsed = () => secretUse.markUsed({ secretId: target.secretId, usedAt: clock.nowIso() }).catch(() => undefined);
    // why: a rejected send may have written bytes, so it counts as a use as it counts as sent in the audit
    const call = await egress.send(prepared, target).catch(async (cause: unknown) => {
      await markUsed();
      throw cause;
    });
    if (call.record.requestSent) await markUsed();
    return call;
  },
});

const unavailableEgress: EgressPort = {
  send: (_prepared, target) =>
    Promise.resolve({
      outcome: err(internal('Outbound calls are not available in this context')),
      record: { secretId: target.secretId, secret: null, request: null, response: null, egress: null, requestSent: false },
    }),
};

const pinnedVersion = (egress: EgressPort, clock: Clock, approvedAt: string | null | undefined): EgressPort =>
  approvedAt === null || approvedAt === undefined
    ? egress
    : { send: (prepared, target) => egress.send(prepared, { ...target, versionAsOf: { approvedAt, nowIso: clock.nowIso() } }) };

const metadataOnly = (port: SecretMetadataPort): SecretMetadataPort => ({
  findPoolByName: (name) => port.findPoolByName(name),
  findByName: (query) => port.findByName(query),
  findById: (id) => port.findById(id),
});

const bindHandlers = <Ctx>(handlers: OperationHandlers<Ctx>, ctx: Ctx): BoundOperationHandlers => {
  const { captureState, previewResult, autoAllowed } = handlers;
  return {
    execute: (input, pre) => handlers.execute(ctx, input, pre),
    captureState: captureState === undefined ? undefined : (input) => captureState(ctx, input),
    preview: (input) => handlers.preview(ctx, input),
    previewResult: previewResult === undefined ? undefined : (result) => previewResult(ctx, result),
    autoAllowed: autoAllowed === undefined ? undefined : (input) => autoAllowed(ctx, input),
  };
};

export const providerContextFor = (
  descriptor: OperationDescriptor,
  input: ProviderContextForInput,
): Result<ProviderBinding, AppError> => {
  if (isSecretsDescriptor(descriptor)) {
    if (!hasSecretsCustodyHandlers(descriptor) || input.connection !== null) return err(custodyMismatch());
    const ctx: SecretsProviderCtx = {
      secrets: metadataOnly(input.secrets),
      egress: pinnedVersion(auditedEgress(input.egress ?? unavailableEgress, { ...input, callKind: 'execute' }), input.clock, input.versionAsOf),
      audit: createSecretsAuditSink(input),
      quota: { consumeOutboundCall: input.quota.consumeOutboundCall, consumeSecretCall: input.secretQuota ?? unavailableSecretQuota },
      executionMode: input.executionMode,
    };
    return ok({ handlers: bindHandlers(descriptor.handlers, ctx), connectionCtx: null });
  }
  if (input.connection === null) return err(custodyMismatch());
  const ctx = createProviderContext({ ...input, connection: input.connection });
  return ok({ handlers: bindHandlers(descriptor.handlers, ctx), connectionCtx: ctx });
};

export const connectionContext = (binding: Result<ProviderBinding, AppError>): Result<ProviderCtx, AppError> => {
  if (!binding.ok) return binding;
  return binding.value.connectionCtx === null ? err(custodyMismatch()) : ok(binding.value.connectionCtx);
};

export const custodyConnection = async (
  deps: { connections: Pick<ConnectionRepository, 'findById'>; scopeCoverage: ScopeCoverage },
  connectionId: string | null,
  descriptor: Pick<OperationDescriptor, 'meta'>,
): Promise<Result<GoogleConnectionPlaintext | null, AppError>> => {
  if (isSecretsCustody(descriptor)) return ok(null);
  const connection = connectionId === null ? null : await deps.connections.findById(connectionId);
  if (connection === null) return err(notFound('Connection not found'));
  if (connection.status !== 'active') return err(reauthRequired('Connection requires reauthentication'));
  if (!scopesSatisfied(connection.grantedScopes, descriptor.meta.scopes, deps.scopeCoverage)) {
    return err(scopeMissing('Required scope is missing'));
  }
  return ok(connection);
};
