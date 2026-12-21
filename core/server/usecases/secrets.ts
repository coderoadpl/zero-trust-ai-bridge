import { z } from 'zod';

import type {
  SecretCreateInput,
  SecretCreateOutput,
  SecretPoolCreateInput,
  SecretPoolPublic,
  SecretPoolsListOutput,
  SecretProbeInput,
  SecretProbeOutput,
  SecretPublic,
  SecretRotateInput,
  SecretsAvailableOutput,
  SecretUpdateInput,
  SecretUsageInput,
  SecretUsageOutput,
} from '#core/contract/index.js';
import {
  DEFAULT_HA_WEBSOCKET_PATH,
  HOME_ASSISTANT_WEBSOCKET_OPERATION,
  compileGrantConstraints,
  conflict,
  decideSecretCall,
  err,
  evaluate,
  forbidden,
  hostRulePort,
  jsonValueSchema,
  notFound,
  ok,
  releaseModeField,
  schemeDefaultPort,
  secretBindingWarnings,
  secretHealthCounts,
  secretReleaseMode,
  secretValueLength,
  validateSecretBinding,
  validateSecretValue,
  validation,
  websocketOriginOf,
  type Actor,
  type AppError,
  type ConstrainableArg,
  type ConstraintPatternEngine,
  type Credential,
  type Grant,
  type JsonValue,
  type Result,
  type Secret,
  type SecretHealthCounts,
  type SecretHostRule,
  type SecretPool,
  type SecretReleaseMode,
  type SecretValue,
} from '#core/domain/index.js';

import { authorizeAgent, authorizeOwner, type UseCaseContext } from '../authorize.js';
import { stopsOwnerUndo, type KillSwitch } from '../kill-switch.js';
import type {
  AuditAppendInput,
  Clock,
  IdGenerator,
  LedgerRepositories,
  ReleaseAuditFactory,
  OperationRegistryPort,
  RateLimitPort,
  SecretProbePort,
  SecretState,
} from '../ports.js';

type OwnerActor = Extract<Actor, { kind: 'owner' }>;

interface SecretPoolDeleted {
  pool: SecretPoolPublic;
}

interface SecretOnly {
  secret: SecretPublic;
}

interface SecretStoreDeps {
  secrets: LedgerRepositories['secrets'];
  ids: IdGenerator;
  clock: Clock;
}

interface SecretAccessDeps {
  credentials: Pick<LedgerRepositories['credentials'], 'list'>;
  registry: Pick<OperationRegistryPort, 'list'>;
  patternEngine: ConstraintPatternEngine;
}

interface SecretPolicyDeps {
  secretMaxGraceSeconds: number;
  secretDefaultRateLimit: Secret['rateLimit'];
}

type SecretWriteDeps = SecretStoreDeps & SecretAccessDeps & SecretPolicyDeps;

interface SecretUsageDeps extends SecretAccessDeps {
  secrets: Pick<LedgerRepositories['secrets'], 'findById'>;
  operationRecords: Pick<LedgerRepositories['operationRecords'], 'findById'>;
  auditEvents: Pick<LedgerRepositories['auditEvents'], 'list'>;
  rateLimits: Pick<RateLimitPort, 'secretBucketUsage'>;
  clock: Clock;
}

interface AccessTarget {
  pool: string;
  name: string;
  hosts: readonly SecretHostRule[];
}

const SCOPED_PATHS: ReadonlySet<string> = new Set(['pool', 'secret', 'host', 'port', 'origin']);

const secretNotFound = (): AppError => notFound('Secret not found');

const poolNotFound = (): AppError => notFound('Secret pool not found');

const toJson = (value: unknown): JsonValue => jsonValueSchema.parse(JSON.parse(JSON.stringify(value)));

const secretValueFrom = (value: SecretCreateInput['value']): SecretValue =>
  typeof value === 'string' ? { kind: 'token', value } : { kind: 'basic', username: value.username, password: value.password };

const toSecretPublic = (state: SecretState, poolName: string, releaseMode: SecretReleaseMode = secretReleaseMode(state.secret)): SecretPublic => ({
  id: state.secret.id,
  pool: poolName,
  name: state.secret.name,
  description: state.secret.description,
  placement: state.secret.placement,
  hosts: state.secret.hosts,
  extraRequestHeaders: [...state.secret.extraRequestHeaders],
  approvalPolicy: state.secret.approvalPolicy,
  rateLimit: state.secret.rateLimit,
  graceSeconds: state.secret.graceSeconds,
  configVersion: state.secret.configVersion,
  currentVersion: state.secret.currentVersion,
  ...releaseModeField(releaseMode),
  versions: state.versions.map((version) => ({
    version: version.version,
    valueLength: version.valueLength,
    createdAt: version.createdAt,
    supersededAt: version.supersededAt,
    usableUntil: version.usableUntil,
    destroyedAt: version.destroyedAt,
  })),
  createdAt: state.secret.createdAt,
  updatedAt: state.secret.updatedAt,
  lastUsedAt: state.secret.lastUsedAt,
  revokedAt: state.secret.revokedAt,
});

const poolName = async (deps: { secrets: Pick<LedgerRepositories['secrets'], 'findPoolById'> }, poolId: string): Promise<string> =>
  (await deps.secrets.findPoolById(poolId))?.name ?? poolId;

const publicWithPool = async (
  deps: { secrets: Pick<LedgerRepositories['secrets'], 'findPoolById'> },
  state: SecretState,
): Promise<SecretPublic> => toSecretPublic(state, await poolName(deps, state.secret.poolId));

export const secretPublicWithReleaseMode = async (
  deps: { secrets: Pick<LedgerRepositories['secrets'], 'findPoolById'> },
  state: SecretState,
  releaseMode: SecretReleaseMode,
): Promise<SecretPublic> => toSecretPublic(state, await poolName(deps, state.secret.poolId), releaseMode);

const checkGrace = (deps: SecretPolicyDeps, graceSeconds: number | undefined): Result<void, AppError> =>
  graceSeconds === undefined || graceSeconds <= deps.secretMaxGraceSeconds
    ? ok(undefined)
    : err(
        validation(`Grace must be at most ${String(deps.secretMaxGraceSeconds)} seconds`, {
          reason: 'grace_too_long',
          maxGraceSeconds: deps.secretMaxGraceSeconds,
        }),
      );

const leaseEndAudit =
  (deps: { ids: IdGenerator }, owner: OwnerActor, at: string): ReleaseAuditFactory =>
  (event) => ({ id: deps.ids.nextId(), at, actor: owner, callKind: null, ...event });

const ownerEvent = (
  deps: { ids: IdGenerator },
  owner: OwnerActor,
  at: string,
  action: AuditAppendInput['action'],
  secretId: string | null,
  payload: JsonValue,
): AuditAppendInput => ({
  id: deps.ids.nextId(),
  at,
  actor: owner,
  action,
  subject: secretId === null ? {} : { secretId },
  callKind: null,
  payload,
});

const scopedArgs = (constrainable: readonly ConstrainableArg[]): ConstrainableArg[] =>
  constrainable.filter((item) => SCOPED_PATHS.has(item.path));

// why: a proposal reaches a rule on its scheme's default port with the port left out or named, as prepareRequest matchingRule does
const proposablePorts = (rule: SecretHostRule): readonly (number | undefined)[] => {
  const port = hostRulePort(rule);
  return port === schemeDefaultPort(rule.scheme) ? [undefined, port] : [port];
};

const grantAdmits = (
  patternEngine: ConstraintPatternEngine,
  grant: Grant,
  constrainable: readonly ConstrainableArg[],
  target: AccessTarget,
): boolean => {
  const meta = { constrainable: scopedArgs(constrainable) };
  const scopedGrant = {
    operationId: grant.operationId,
    constraints: Object.fromEntries(Object.entries(grant.constraints).filter(([path]) => SCOPED_PATHS.has(path))),
  };
  const compiled = compileGrantConstraints(scopedGrant, meta, patternEngine);
  if (!compiled.ok) return false;
  return target.hosts.some((rule) =>
    proposablePorts(rule).some(
      (port) =>
        evaluate(compiled.value.grant, meta, {
          pool: target.pool,
          secret: target.name,
          host: rule.host,
          origin: websocketOriginOf(rule),
          ...(port === undefined ? {} : { port }),
        }).ok,
    ),
  );
};

const credentialUsable = (credential: Credential, nowIso: string): boolean =>
  credential.revokedAt === null && (credential.expiresAt === null || Date.parse(credential.expiresAt) > Date.parse(nowIso));

const credentialsAdmitting = async (deps: SecretAccessDeps, target: AccessTarget, nowIso: string): Promise<readonly Credential[]> => {
  const secretsArgs = new Map(
    deps.registry
      .list()
      .filter((descriptor) => descriptor.meta.custody === 'secrets')
      .map((descriptor) => [descriptor.meta.id, descriptor.meta.constrainable]),
  );
  return (await deps.credentials.list()).filter(
    (credential) =>
      credentialUsable(credential, nowIso) &&
      credential.grants.some((grant) => {
        const constrainable = secretsArgs.get(grant.operationId);
        return constrainable !== undefined && grantAdmits(deps.patternEngine, grant, constrainable, target);
      }),
  );
};

const credentialIds = (credentials: readonly Credential[]): string[] => credentials.map((credential) => credential.id);

type SecretWarning = SecretCreateOutput['warnings'][number];

const credentialList = (credentials: readonly Credential[]): string => credentials.map((credential) => `${credential.name} (${credential.id})`).join(', ');

const accessWarning = (reason: 'credential_gains_secret' | 'credential_loses_secret' | 'credential_gains_host', credentials: readonly Credential[], subject: string): readonly SecretWarning[] =>
  credentials.length === 0 ? [] : [{ reason, message: `${reason}: ${subject}: ${credentialList(credentials)}` }];

const hostKey = (rule: SecretHostRule): string => `${rule.scheme}://${rule.host}:${String(hostRulePort(rule))}`;

const addedHosts = (before: readonly SecretHostRule[], after: readonly SecretHostRule[]): readonly SecretHostRule[] => {
  const known = new Set(before.map(hostKey));
  return after.filter((rule) => !known.has(hostKey(rule)));
};

const without = (left: readonly Credential[], right: readonly Credential[]): readonly Credential[] => {
  const excluded = new Set(credentialIds(right));
  return left.filter((credential) => !excluded.has(credential.id));
};

export const admittedSecretPairs = async (
  deps: { secrets: Pick<LedgerRepositories['secrets'], 'list' | 'listPools'>; patternEngine: ConstraintPatternEngine },
  grant: Grant,
  constrainable: readonly ConstrainableArg[],
): Promise<string[]> => {
  const [pools, states] = await Promise.all([deps.secrets.listPools(), deps.secrets.list()]);
  const names = new Map(pools.map((pool) => [pool.id, pool.name]));
  return states
    .flatMap((state) => {
      const target = { pool: names.get(state.secret.poolId) ?? state.secret.poolId, name: state.secret.name, hosts: state.secret.hosts };
      return state.secret.revokedAt === null && grantAdmits(deps.patternEngine, grant, constrainable, target) ? [`${target.pool}/${target.name}`] : [];
    })
    .sort();
};

export interface SecretHealthFacts extends SecretHealthCounts {
  autoPolicyUsable: readonly string[];
}

export const secretHealthFacts = async (
  deps: SecretAccessDeps & { secrets: Pick<LedgerRepositories['secrets'], 'list' | 'listPools'>; clock: Clock },
): Promise<SecretHealthFacts> => {
  const nowIso = deps.clock.nowIso();
  const [pools, states, credentials] = await Promise.all([deps.secrets.listPools(), deps.secrets.list(), deps.credentials.list()]);
  const autoCredentials = credentials.filter((credential) => credential.executionMode === 'auto');
  const autoAccess = { ...deps, credentials: { list: () => Promise.resolve(autoCredentials) } };
  const names = new Map(pools.map((pool) => [pool.id, pool.name]));
  const autoPolicyUsable: string[] = [];
  for (const { secret } of states) {
    if (secret.revokedAt !== null || secret.approvalPolicy !== 'auto') continue;
    const target = { pool: names.get(secret.poolId) ?? secret.poolId, name: secret.name, hosts: secret.hosts };
    if ((await credentialsAdmitting(autoAccess, target, nowIso)).length > 0) autoPolicyUsable.push(`${target.pool}/${target.name}`);
  }
  return { ...secretHealthCounts(states, nowIso), autoPolicyUsable: autoPolicyUsable.sort() };
};

export const availableSecrets = async (
  deps: {
    secrets: Pick<LedgerRepositories['secrets'], 'list' | 'listPools'>;
    registry: Pick<OperationRegistryPort, 'list'>;
    patternEngine: ConstraintPatternEngine;
  },
  ctx: UseCaseContext,
): Promise<Result<SecretsAvailableOutput, AppError>> => {
  const agent = authorizeAgent(ctx, 'secret:discover');
  if (!agent.ok) return agent;
  const secretsArgs = new Map(
    deps.registry
      .list()
      .filter((descriptor) => descriptor.meta.custody === 'secrets')
      .map((descriptor) => [descriptor.meta.id, descriptor.meta.constrainable]),
  );
  const grants = agent.value.credential.grants.flatMap((grant) => {
    const constrainable = secretsArgs.get(grant.operationId);
    return constrainable === undefined ? [] : [{ grant, constrainable }];
  });
  if (grants.length === 0) return ok([]);
  const websocketGrant = grants.find(({ grant }) => grant.operationId === HOME_ASSISTANT_WEBSOCKET_OPERATION);
  const [pools, states] = await Promise.all([deps.secrets.listPools(), deps.secrets.list()]);
  const names = new Map(pools.map((pool) => [pool.id, pool.name]));
  return ok(
    states
      .flatMap((state) => {
        const target = { pool: names.get(state.secret.poolId) ?? state.secret.poolId, name: state.secret.name, hosts: state.secret.hosts };
        const admitted = state.secret.revokedAt === null && grants.some(({ grant, constrainable }) => grantAdmits(deps.patternEngine, grant, constrainable, target));
        const websocketTargets = !admitted || websocketGrant === undefined || state.secret.placement.kind === 'basic' ||
          !state.versions.some((version) => version.version === state.secret.currentVersion && version.destroyedAt === null)
          ? []
          : target.hosts.flatMap((rule) => grantAdmits(deps.patternEngine, websocketGrant.grant, websocketGrant.constrainable, { ...target, hosts: [rule] })
            ? [{ origin: websocketOriginOf(rule), path: rule.websocketPath ?? DEFAULT_HA_WEBSOCKET_PATH }]
            : []);
        return admitted
          ? [
              {
                pool: target.pool,
                name: target.name,
                placement: state.secret.placement,
                hosts: state.secret.hosts,
                ...(websocketTargets.length === 0 ? {} : { websocketTargets }),
                approvalPolicy: state.secret.approvalPolicy,
                ...releaseModeField(secretReleaseMode(state.secret)),
                effectiveApproval: decideSecretCall(agent.value.credential, state.secret.approvalPolicy).effectiveApproval,
              },
            ]
          : [];
      })
      .sort((left, right) => `${left.pool}/${left.name}`.localeCompare(`${right.pool}/${right.name}`)),
  );
};

export const listSecretPools = async (
  deps: { secrets: Pick<LedgerRepositories['secrets'], 'listPools' | 'list'> },
  ctx: UseCaseContext,
): Promise<Result<SecretPoolsListOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'secret:read');
  if (!owner.ok) return owner;
  const [pools, secrets] = await Promise.all([deps.secrets.listPools(), deps.secrets.list()]);
  return ok(
    pools.map((pool) => ({
      ...pool,
      secretCount: secrets.filter((state) => state.secret.poolId === pool.id).length,
    })),
  );
};

export const createSecretPool = async (
  deps: SecretStoreDeps,
  ctx: UseCaseContext,
  input: SecretPoolCreateInput,
): Promise<Result<SecretPoolPublic, AppError>> => {
  const owner = authorizeOwner(ctx, 'secret:manage');
  if (!owner.ok) return owner;
  const now = deps.clock.nowIso();
  const pool: SecretPool = { id: deps.ids.nextId(), name: input.name, description: input.description ?? '', createdAt: now, updatedAt: now };
  return deps.secrets.createPool({
    pool,
    auditEvent: ownerEvent(deps, owner.value, now, 'secret.pool_created', null, { poolId: pool.id, name: pool.name }),
  });
};

export const deleteSecretPool = async (
  deps: SecretStoreDeps,
  ctx: UseCaseContext,
  poolId: string,
): Promise<Result<SecretPoolDeleted, AppError>> => {
  const owner = authorizeOwner(ctx, 'secret:manage');
  if (!owner.ok) return owner;
  const pool = await deps.secrets.findPoolById(poolId);
  if (pool === null) return err(poolNotFound());
  const deleted = await deps.secrets.deletePool({
    poolId,
    auditEvent: ownerEvent(deps, owner.value, deps.clock.nowIso(), 'secret.pool_deleted', null, { poolId, name: pool.name }),
  });
  return deleted.ok ? ok({ pool: deleted.value }) : deleted;
};

export const listSecrets = async (
  deps: { secrets: Pick<LedgerRepositories['secrets'], 'listPools' | 'list'> },
  ctx: UseCaseContext,
): Promise<Result<SecretPublic[], AppError>> => {
  const owner = authorizeOwner(ctx, 'secret:read');
  if (!owner.ok) return owner;
  const [pools, secrets] = await Promise.all([deps.secrets.listPools(), deps.secrets.list()]);
  const names = new Map(pools.map((pool) => [pool.id, pool.name]));
  return ok(secrets.map((state) => toSecretPublic(state, names.get(state.secret.poolId) ?? state.secret.poolId)));
};

export const getSecret = async (
  deps: { secrets: Pick<LedgerRepositories['secrets'], 'findById' | 'findPoolById'> },
  ctx: UseCaseContext,
  secretId: string,
): Promise<Result<SecretPublic, AppError>> => {
  const owner = authorizeOwner(ctx, 'secret:read');
  if (!owner.ok) return owner;
  const state = await deps.secrets.findById(secretId);
  if (state === null) return err(secretNotFound());
  return ok(await publicWithPool(deps, state));
};

export const createSecret = async (
  deps: SecretWriteDeps,
  ctx: UseCaseContext,
  input: SecretCreateInput,
): Promise<Result<SecretCreateOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'secret:manage');
  if (!owner.ok) return owner;
  const pool = await deps.secrets.findPoolById(input.poolId);
  if (pool === null) return err(poolNotFound());
  const grace = checkGrace(deps, input.graceSeconds);
  if (!grace.ok) return grace;
  const binding = {
    placement: input.placement,
    hosts: input.hosts,
    extraRequestHeaders: input.extraRequestHeaders ?? [],
    approvalPolicy: input.approvalPolicy ?? 'batch',
  };
  const bindingValid = validateSecretBinding(binding);
  if (!bindingValid.ok) return bindingValid;
  const value = secretValueFrom(input.value);
  const valueValid = validateSecretValue(binding.placement, value);
  if (!valueValid.ok) return valueValid;
  const now = deps.clock.nowIso();
  const secretId = deps.ids.nextId();
  const rateLimit = input.rateLimit ?? deps.secretDefaultRateLimit;
  const graceSeconds = input.graceSeconds ?? 0;
  const gaining = await credentialsAdmitting(deps, { pool: pool.name, name: input.name, hosts: binding.hosts }, now);
  const created = await deps.secrets.create({
    secret: {
      id: secretId,
      poolId: pool.id,
      name: input.name,
      description: input.description ?? '',
      ...binding,
      rateLimit,
      graceSeconds,
      createdAt: now,
    },
    value,
    auditEvent: ownerEvent(
      deps,
      owner.value,
      now,
      'secret.created',
      secretId,
      toJson({
        secretId,
        pool: pool.name,
        name: input.name,
        placement: binding.placement,
        hosts: binding.hosts,
        extraRequestHeaders: binding.extraRequestHeaders,
        approvalPolicy: binding.approvalPolicy,
        rateLimit,
        graceSeconds,
        valueLength: secretValueLength(value),
        credentials: credentialIds(gaining),
      }),
    ),
  });
  if (!created.ok) return created;
  return ok({
    secret: toSecretPublic(created.value, pool.name),
    warnings: [
      ...secretBindingWarnings(created.value.secret),
      ...accessWarning('credential_gains_secret', gaining, `these credentials can use ${pool.name}/${input.name} now`),
    ],
  });
};

const definedPatch = (input: SecretUpdateInput) => ({
  ...(input.description === undefined ? {} : { description: input.description }),
  ...(input.placement === undefined ? {} : { placement: input.placement }),
  ...(input.hosts === undefined ? {} : { hosts: input.hosts }),
  ...(input.extraRequestHeaders === undefined ? {} : { extraRequestHeaders: input.extraRequestHeaders }),
  ...(input.approvalPolicy === undefined ? {} : { approvalPolicy: input.approvalPolicy }),
  ...(input.rateLimit === undefined ? {} : { rateLimit: input.rateLimit }),
  ...(input.graceSeconds === undefined ? {} : { graceSeconds: input.graceSeconds }),
  ...(input.poolId === undefined ? {} : { poolId: input.poolId }),
});

export const updateSecret = async (
  deps: SecretWriteDeps,
  ctx: UseCaseContext,
  secretId: string,
  input: SecretUpdateInput,
): Promise<Result<SecretCreateOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'secret:manage');
  if (!owner.ok) return owner;
  const current = await deps.secrets.findById(secretId);
  if (current === null) return err(secretNotFound());
  if (current.secret.revokedAt !== null) return err(conflict('Secret is revoked', { reason: 'secret_revoked' }));
  const grace = checkGrace(deps, input.graceSeconds);
  if (!grace.ok) return grace;
  const patch = definedPatch(input);
  const next = { ...current.secret, ...patch };
  const bindingValid = validateSecretBinding(next);
  if (!bindingValid.ok) return bindingValid;
  const nextPool = await deps.secrets.findPoolById(next.poolId);
  if (nextPool === null) return err(poolNotFound());
  const now = deps.clock.nowIso();
  const before = await credentialsAdmitting(
    deps,
    { pool: await poolName(deps, current.secret.poolId), name: current.secret.name, hosts: current.secret.hosts },
    now,
  );
  const after = await credentialsAdmitting(deps, { pool: nextPool.name, name: next.name, hosts: next.hosts }, now);
  const newHosts = addedHosts(current.secret.hosts, next.hosts);
  const gainingHost = newHosts.length === 0 ? [] : await credentialsAdmitting(deps, { pool: nextPool.name, name: next.name, hosts: newHosts }, now);
  const secretName = `${nextPool.name}/${next.name}`;
  const accessWarnings = [
    ...accessWarning('credential_gains_secret', without(after, before), `these credentials can use ${secretName} now`),
    ...accessWarning('credential_loses_secret', without(before, after), `these credentials can no longer use ${secretName}`),
    ...accessWarning('credential_gains_host', gainingHost, `these credentials can call ${newHosts.map(hostKey).join(', ')} with ${secretName} now`),
  ];
  const updated = await deps.secrets.updateConfig({
    secretId,
    patch,
    updatedAt: now,
    dryRun: input.dryRun === true,
    auditEvent: (facts) =>
      ownerEvent(
        deps,
        owner.value,
        now,
        'secret.config_changed',
        secretId,
        toJson({
          ...facts,
          credentialsGained: credentialIds(without(after, before)),
          credentialsLost: credentialIds(without(before, after)),
          ...(gainingHost.length === 0 ? {} : { credentialsGainingHost: credentialIds(gainingHost) }),
        }),
      ),
  });
  if (!updated.ok) return updated;
  if (input.dryRun === true) return ok({ secret: await publicWithPool(deps, updated.value), warnings: [...secretBindingWarnings(next), ...accessWarnings] });
  return ok({
    secret: toSecretPublic(updated.value, nextPool.name),
    warnings: [...secretBindingWarnings(updated.value.secret), ...accessWarnings],
  });
};

export const rotateSecret = async (
  deps: SecretStoreDeps & SecretPolicyDeps,
  ctx: UseCaseContext,
  secretId: string,
  input: SecretRotateInput,
): Promise<Result<SecretOnly, AppError>> => {
  const owner = authorizeOwner(ctx, 'secret:manage');
  if (!owner.ok) return owner;
  const grace = checkGrace(deps, input.graceSeconds);
  if (!grace.ok) return grace;
  const now = deps.clock.nowIso();
  const rotated = await deps.secrets.rotate({
    secretId,
    value: secretValueFrom(input.value),
    ...(input.graceSeconds === undefined ? {} : { graceSeconds: input.graceSeconds }),
    nowIso: now,
    auditEvent: (facts) => ownerEvent(deps, owner.value, now, 'secret.rotated', secretId, toJson(facts)),
    leaseAudit: leaseEndAudit(deps, owner.value, now),
  });
  return rotated.ok ? ok({ secret: await publicWithPool(deps, rotated.value) }) : rotated;
};

export const rollbackSecret = async (
  deps: SecretStoreDeps,
  ctx: UseCaseContext,
  secretId: string,
): Promise<Result<SecretOnly, AppError>> => {
  const owner = authorizeOwner(ctx, 'secret:manage');
  if (!owner.ok) return owner;
  const now = deps.clock.nowIso();
  const rolledBack = await deps.secrets.rollback({
    secretId,
    nowIso: now,
    auditEvent: (facts) => ownerEvent(deps, owner.value, now, 'secret.rolled_back', secretId, toJson(facts)),
    leaseAudit: leaseEndAudit(deps, owner.value, now),
  });
  return rolledBack.ok ? ok({ secret: await publicWithPool(deps, rolledBack.value) }) : rolledBack;
};

const secretAddressSchema = z.looseObject({ pool: z.string(), secret: z.string() });

const queuedItemsOf = async (
  deps: { registry: Pick<OperationRegistryPort, 'list'>; operationRecords: Pick<LedgerRepositories['operationRecords'], 'listPending'> },
  target: { pool: string; name: string },
): Promise<string[]> => {
  const operationIds = deps.registry
    .list()
    .filter((descriptor) => descriptor.meta.custody === 'secrets')
    .map((descriptor) => descriptor.meta.id);
  const pending = operationIds.length === 0 ? [] : await deps.operationRecords.listPending(operationIds);
  return pending
    .filter((record) => {
      const address = secretAddressSchema.safeParse(record.input);
      return address.success && address.data.pool === target.pool && address.data.secret === target.name;
    })
    .map((record) => record.id)
    .sort();
};

export const revokeSecret = async (
  deps: SecretStoreDeps & {
    registry: Pick<OperationRegistryPort, 'list'>;
    operationRecords: Pick<LedgerRepositories['operationRecords'], 'listPending'>;
  },
  ctx: UseCaseContext,
  secretId: string,
): Promise<Result<SecretOnly, AppError>> => {
  const owner = authorizeOwner(ctx, 'secret:manage');
  if (!owner.ok) return owner;
  const current = await deps.secrets.findById(secretId);
  if (current === null) return err(secretNotFound());
  const itemsThatWillFail = await queuedItemsOf(deps, { pool: await poolName(deps, current.secret.poolId), name: current.secret.name });
  const now = deps.clock.nowIso();
  const revoked = await deps.secrets.revoke({
    secretId,
    nowIso: now,
    auditEvent: (facts) => ownerEvent(deps, owner.value, now, 'secret.revoked', secretId, toJson({ ...facts, itemsThatWillFail })),
    leaseAudit: leaseEndAudit(deps, owner.value, now),
  });
  return revoked.ok ? ok({ secret: await publicWithPool(deps, revoked.value) }) : revoked;
};

const usageInputSchema = z.looseObject({ host: z.string().min(1) });
const usageResultSchema = z.looseObject({ response: z.looseObject({ status: z.number().int() }) });

type UsageOutcome = 'ok' | 'refused' | 'failed' | 'waiting';

const usageOutcome = (status: string, upstreamStatus: number | null): UsageOutcome => {
  if (status === 'failed' || status === 'cancelled' || status === 'expired' || status === 'rejected') return 'failed';
  if (upstreamStatus !== null) return upstreamStatus >= 400 ? 'refused' : 'ok';
  return status === 'executed' ? 'ok' : 'waiting';
};

const callFacts = async (
  deps: Pick<SecretUsageDeps, 'operationRecords'>,
  operationRecordId: string | null,
): Promise<{ projectId: string | null; host: string | null; outcome: UsageOutcome | null; upstreamStatus: number | null }> => {
  const record = operationRecordId === null ? null : await deps.operationRecords.findById(operationRecordId);
  if (record === null) return { projectId: null, host: null, outcome: null, upstreamStatus: null };
  const upstreamStatus = usageResultSchema.safeParse(record.result).data?.response.status ?? null;
  return {
    projectId: record.projectId,
    host: usageInputSchema.safeParse(record.input).data?.host ?? null,
    outcome: usageOutcome(record.status, upstreamStatus),
    upstreamStatus,
  };
};

export const secretUsage = async (
  deps: SecretUsageDeps & { secrets: Pick<LedgerRepositories['secrets'], 'findById' | 'findPoolById'> },
  ctx: UseCaseContext,
  secretId: string,
  input: SecretUsageInput,
): Promise<Result<SecretUsageOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'secret:read');
  if (!owner.ok) return owner;
  const state = await deps.secrets.findById(secretId);
  if (state === null) return err(secretNotFound());
  const now = deps.clock.nowIso();
  const cursor = input.cursor ?? 0;
  const candidates = await deps.auditEvents.list({ afterSeq: cursor, callsForSecretId: secretId, limit: input.limit + 1, omitPayloads: true });
  const calls = candidates.filter(
    (event) => event.seq > cursor && event.callKind !== null && event.subject.secretId === secretId,
  );
  const page = calls.slice(0, input.limit);
  const credentials = state.secret.revokedAt === null
    ? await credentialsAdmitting(deps, { pool: await poolName(deps, state.secret.poolId), name: state.secret.name, hosts: state.secret.hosts }, now)
    : [];
  const used = (await deps.rateLimits.secretBucketUsage?.(secretId, now)) ?? { callsPerMinute: 0, callsPerDay: 0 };
  const records = await Promise.all(
    page.map(async (event) => ({
      seq: event.seq,
      at: event.at,
      callKind: event.callKind,
      operationRecordId: event.subject.operationRecordId ?? null,
      credentialId: event.subject.credentialId ?? null,
      ...(await callFacts(deps, event.subject.operationRecordId ?? null)),
    })),
  );
  return ok({
    secretId,
    records,
    nextCursor: calls.length > input.limit ? (page.at(-1)?.seq ?? null) : null,
    credentials: credentials.map((credential) => ({ id: credential.id, name: credential.name, executionMode: credential.executionMode })),
    buckets: {
      callsPerMinute: { limit: state.secret.rateLimit.callsPerMinute, used: used.callsPerMinute },
      callsPerDay: { limit: state.secret.rateLimit.callsPerDay, used: used.callsPerDay },
    },
  });
};

export const probeSecret = async (
  deps: {
    secrets: Pick<LedgerRepositories['secrets'], 'findById' | 'findPoolById'>;
    secretProbe: SecretProbePort;
    killSwitch: KillSwitch;
  },
  ctx: UseCaseContext,
  secretId: string,
  input: SecretProbeInput,
): Promise<Result<SecretProbeOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'secret:manage');
  if (!owner.ok) return owner;
  if (stopsOwnerUndo(deps.killSwitch)) return err(forbidden('Probes are disabled by ZTAB_KILL_SWITCH'));
  const state = await deps.secrets.findById(secretId);
  if (state === null) return err(secretNotFound());
  if (state.secret.revokedAt !== null) return err(forbidden('Secret is revoked', { reason: 'secret_revoked' }));
  const probed = await deps.secretProbe.probe({ pool: await poolName(deps, state.secret.poolId), secret: state.secret, request: input });
  if (!probed.ok) return probed;
  const { secret, request, response, egress } = probed.value;
  return ok({
    secret: { ...secret },
    request: { method: request.method, url: request.url, headers: { ...request.headers } },
    response: {
      status: response.status,
      headers: { ...response.headers },
      body: response.body === null ? null : { ...response.body },
      bodyOmitted: response.bodyOmitted === null ? null : { ...response.bodyOmitted },
      scrubbed: response.scrubbed,
    },
    egress: { ...egress },
  });
};

export const destroyExpiredSecretVersions = async (
  deps: { secrets: Pick<LedgerRepositories['secrets'], 'destroyExpiredVersions'>; ids: IdGenerator },
  nowIso: string,
): Promise<readonly { secretId: string; version: number }[]> =>
  deps.secrets.destroyExpiredVersions({
    nowIso,
    auditEvent: (ref) => ({
      id: deps.ids.nextId(),
      at: nowIso,
      actor: { kind: 'system' },
      action: 'secret.version_destroyed',
      subject: { secretId: ref.secretId },
      callKind: null,
      payload: { secretId: ref.secretId, version: ref.version },
    }),
  });
