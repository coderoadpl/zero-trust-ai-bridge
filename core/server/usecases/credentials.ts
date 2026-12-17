import { z } from 'zod';

import {
  CONTAINMENT_WAIVER_AUTO_WARNING,
  DEFAULT_CREDENTIAL_RATE_LIMIT,
  type CredentialIssueInput,
  type CredentialIssueOutput,
  type CredentialRevokeOutput,
  type CredentialsListOutput,
} from '#core/contract/index.js';
import {
  canonicalize,
  CredentialSchema,
  CredentialRateLimitSchema,
  err,
  notFound,
  notReversible,
  ok,
  validation,
  type AppError,
  type Constraint,
  type ConstraintPatternEngine,
  type Credential,
  type Grant,
  type JsonValue,
  type Result,
} from '#core/domain/index.js';
import { CONTAINMENT_WAIVER_KEY, compileGrantConstraints, grantWaiverFields } from '#core/domain/index.js';

import { authorize, authorizeOwner, type UseCaseContext } from '../authorize.js';
import { createContainmentMemo, ownerProviderCtx } from '../containment.js';
import { isSecretsCustody } from '../provider-context.js';
import { admittedSecretPairs } from './secrets.js';
import type {
  Clock,
  ConnectionRepository,
  ContainmentMemo,
  ContainmentResolverPort,
  HasherPort,
  IdGenerator,
  LedgerRepositories,
  OperationRegistryPort,
  ProviderCtx,
  SecretHasherPort,
  TokenSupplierPort,
} from '../ports.js';

interface CredentialDeps {
  auditEvents: LedgerRepositories['auditEvents'];
  clock: Clock;
  connections: Pick<ConnectionRepository, 'findById'>;
  credentials: LedgerRepositories['credentials'];
  hasher: HasherPort;
  ids: IdGenerator;
  patternEngine: ConstraintPatternEngine;
  registry: OperationRegistryPort;
  secretHasher: SecretHasherPort;
  secrets?: Pick<LedgerRepositories['secrets'], 'list' | 'listPools'> | undefined;
  releases?: (Pick<LedgerRepositories['releases'], 'credentialGrants'> & Partial<Pick<LedgerRepositories['releases'], 'endCredentialLeases'>>) | undefined;
  containmentResolver?: ContainmentResolverPort | undefined;
  tokenSupplier?: TokenSupplierPort | undefined;
}

interface RevokeCredentialInput {
  id: string;
}

type CredentialWarning = CredentialIssueOutput['warnings'][number];

type JsonScalar = string | number | boolean | null;
type ConnectionPlaintext = NonNullable<Awaited<ReturnType<ConnectionRepository['findById']>>>;
type GrantCustody = 'connection' | 'secrets';

const connectionSubject = (connectionId: string | null): { connectionId?: string } =>
  connectionId === null ? {} : { connectionId };

const custodyMismatchAtIssuance = (message: string): AppError => validation(message, { reason: 'custody_mismatch' });

const grantCustody = (registry: OperationRegistryPort, grants: readonly Grant[]): Result<GrantCustody, AppError> => {
  const custodies = new Set<GrantCustody>();
  for (const grant of grants) {
    const descriptor = registry.get(grant.operationId);
    if (descriptor === null) return err(validation('Grant references an unknown operation', { operationId: grant.operationId }));
    custodies.add(isSecretsCustody(descriptor) ? 'secrets' : 'connection');
  }
  if (custodies.size > 1) {
    return err(validation('A credential cannot mix connection grants and secret-pool grants', { reason: 'mixed_custody' }));
  }
  return ok(custodies.has('connection') ? 'connection' : 'secrets');
};

const issuanceConnection = async (
  deps: CredentialDeps,
  custody: GrantCustody,
  connectionId: string | undefined,
): Promise<Result<ConnectionPlaintext | null, AppError>> => {
  if (custody === 'secrets') {
    return connectionId === undefined
      ? ok(null)
      : err(custodyMismatchAtIssuance('A credential holding only secret-pool grants must not name a connection'));
  }
  if (connectionId === undefined) return err(custodyMismatchAtIssuance('These grants require a connection'));
  const connection = await deps.connections.findById(connectionId);
  return connection === null ? err(notFound('Connection not found')) : ok(connection);
};

interface ConstraintValueSchema {
  safeParse: (value: unknown) => { success: boolean };
}

const constraintValueSchema = z.custom<ConstraintValueSchema>(
  (value) => typeof value === 'object' && value !== null && 'safeParse' in value,
);

const inputShapeSchema = z.record(z.string(), constraintValueSchema);

const scalarCandidates = (value: JsonScalar): readonly JsonScalar[] => {
  if (typeof value !== 'string') return [value];
  if (value === 'true') return [value, true];
  if (value === 'false') return [value, false];
  if (value === 'null') return [value, null];
  const numeric = Number(value);
  return value.trim() === '' || !Number.isFinite(numeric) ? [value] : [value, numeric];
};

const parseConstraintScalar = (schema: ConstraintValueSchema, value: JsonScalar): Result<JsonScalar, AppError> => {
  const accepted = scalarCandidates(value).find(
    (candidate) => schema.safeParse(candidate).success || schema.safeParse([candidate]).success,
  );
  return accepted === undefined
    ? err(validation('Constraint value does not match the operation input schema', { value }))
    : ok(accepted);
};

const publicCredential = (credential: Credential): CredentialIssueOutput['credential'] => ({
  id: credential.id,
  name: credential.name,
  connectionId: credential.connectionId,
  executionMode: credential.executionMode,
  grants: credential.grants,
  expiresAt: credential.expiresAt,
  rateLimit: credential.rateLimit,
  allowHighRiskAuto: credential.allowHighRiskAuto,
  revokedAt: credential.revokedAt,
  createdAt: credential.createdAt,
  lastUsedAt: credential.lastUsedAt,
});

const normalizedRateLimit = (input: CredentialIssueInput['rateLimit']): Credential['rateLimit'] =>
  CredentialRateLimitSchema.parse({ ...DEFAULT_CREDENTIAL_RATE_LIMIT, ...input });

const normalizeConstraint = (schema: ConstraintValueSchema, constraint: Constraint): Result<Constraint, AppError> => {
  if (constraint.kind === 'exact') {
    const scalar = parseConstraintScalar(schema, constraint.value);
    return scalar.ok ? ok({ ...constraint, value: scalar.value }) : scalar;
  }
  if (constraint.kind === 'one_of') {
    const values: JsonScalar[] = [];
    for (const value of constraint.values) {
      const scalar = parseConstraintScalar(schema, value);
      if (!scalar.ok) return scalar;
      values.push(scalar.value);
    }
    return ok({ ...constraint, values });
  }
  return ok(constraint);
};

const normalizedGrant = (registry: OperationRegistryPort, grant: Grant): Result<Grant, AppError> => {
  const descriptor = registry.get(grant.operationId);
  if (descriptor === null) return err(validation('Grant references an unknown operation', { operationId: grant.operationId }));
  const shape = inputShapeSchema.parse(descriptor.meta.input.shape);
  const constraints: Grant['constraints'] = {};
  for (const [path, constraint] of Object.entries(grant.constraints)) {
    const pathSchema = shape[path];
    if (pathSchema === undefined) {
      return err(validation('Constraint path is absent from the operation input schema', { path }));
    }
    const normalized = normalizeConstraint(pathSchema, constraint);
    if (!normalized.ok) return normalized;
    constraints[path] = normalized.value;
  }
  return ok({
    operationId: grant.operationId,
    constraints,
    ...grantWaiverFields(grant),
    ...(grant.messageTypes === undefined ? {} : { messageTypes: grant.messageTypes }),
  });
};

const validateGrant = (
  connection: ConnectionPlaintext | null,
  registry: OperationRegistryPort,
  patternEngine: ConstraintPatternEngine,
  mode: CredentialIssueInput['executionMode'],
  allowHighRiskAuto: boolean,
  grant: Grant,
): Result<readonly CredentialWarning[], AppError> => {
  const descriptor = registry.get(grant.operationId);
  if (descriptor === null) return err(validation('Grant references an unknown operation', { operationId: grant.operationId }));
  if (connection !== null && !connection.providers.includes(descriptor.meta.provider)) {
    return err(
      validation('Grant operation provider is not in the connection provider set', {
        operationId: grant.operationId,
        provider: descriptor.meta.provider,
        providers: [...connection.providers],
      }),
    );
  }
  if (mode === 'auto' && !descriptor.meta.readOnly && !descriptor.meta.reversible) {
    if (descriptor.meta.resourceAutoPolicy !== true) {
      return err(notReversible('Auto credentials cannot grant non-reversible operations', { operationId: grant.operationId }));
    }
    if (!allowHighRiskAuto) {
      return err(validation('Auto credentials granting this operation require allowHighRiskAuto', { operationId: grant.operationId }));
    }
  }
  if (mode === 'auto' && !descriptor.meta.readOnly && descriptor.meta.riskClass === 'high' && !allowHighRiskAuto) {
    return err(validation('Auto credentials granting high-risk operations require allowHighRiskAuto', { operationId: grant.operationId }));
  }
  const compiled = compileGrantConstraints(grant, { constrainable: [...descriptor.meta.constrainable] }, patternEngine);
  if (!compiled.ok) return compiled;
  return ok(
    compiled.value.warnings.map((warning) => ({
      operationId: grant.operationId,
      path: warning.path,
      reason: warning.reason,
      message: warning.message,
    })),
  );
};

const enumeratedValues = (constraint: Constraint | undefined): readonly string[] | null => {
  if (constraint?.kind === 'exact') return [String(constraint.value)];
  if (constraint?.kind === 'one_of') return constraint.values.map(String);
  return null;
};

const crossProductWarnings = (registry: OperationRegistryPort, grant: Grant): readonly CredentialWarning[] => {
  const descriptor = registry.get(grant.operationId);
  if (descriptor === null || !isSecretsCustody(descriptor)) return [];
  const scoped = descriptor.meta.constrainable.filter((item) => item.mustConstrain === true).map((item) => item.path);
  const named = scoped.map((path) => enumeratedValues(grant.constraints[path])).filter((values): values is readonly string[] => values !== null && values.length > 1);
  if (scoped.length < 2 || named.length !== scoped.length) return [];
  const pairs = named.reduce<readonly string[]>(
    (combinations, values) => combinations.flatMap((prefix) => values.map((value) => (prefix === '' ? value : `${prefix}/${value}`))),
    [''],
  );
  return [
    {
      operationId: grant.operationId,
      path: scoped.join('/'),
      reason: 'secret_cross_product',
      message: `secret_cross_product: constraints apply per argument, so this grant admits every combination: ${pairs.join(', ')}`,
    },
  ];
};

const sharedRootWarning = (operationId: string, path: string): CredentialWarning => ({
  operationId,
  path,
  reason: 'shared_root',
  message:
    'shared_root: anything placed under this folder is visible to its collaborators; auto writes are refused there unless allowShared',
});

const sharedAncestorWarning = (operationId: string, path: string): CredentialWarning => ({
  operationId,
  path,
  reason: 'shared_ancestor',
  message:
    'shared_ancestor: a folder above this root is shared, so anything placed under it is visible to its collaborators; auto writes are refused there unless allowShared',
});

const waiverAutoWarning = (operationId: string, path: string): CredentialWarning => ({
  operationId,
  path,
  reason: 'containment_waiver_auto',
  message: CONTAINMENT_WAIVER_AUTO_WARNING,
});

const waivedSharedRuleWarnings = (
  registry: OperationRegistryPort,
  mode: CredentialIssueInput['executionMode'],
  grant: Grant,
): readonly CredentialWarning[] => {
  const descriptor = registry.get(grant.operationId);
  if (descriptor === null || mode !== 'auto' || descriptor.meta.readOnly) return [];
  if (grant[CONTAINMENT_WAIVER_KEY] !== true || grant.allowShared === true) return [];
  return descriptor.meta.constrainable
    .filter((item) => item.containment !== undefined && grant.constraints[item.path]?.kind !== 'within')
    .map((item) => waiverAutoWarning(grant.operationId, item.path));
};

const nonCanonicalRoot = (canonicalId: string): AppError =>
  validation('Containment root must use its canonical id', { reason: 'non_canonical_root', canonicalId });

const refusedRoot = (message: string): AppError =>
  validation(message, { reason: 'containment_refused' });

const unresolvedRoot = (root: string): AppError =>
  validation('Containment root could not be resolved', { reason: 'containment_unresolved', root });

const missingCanonicalRoot: NonNullable<ContainmentResolverPort['canonicalRoot']> = () =>
  Promise.resolve(err(validation('Containment resolver is not configured', { reason: 'containment_unresolved' })));

const hasSharedAncestor = async (
  deps: CredentialDeps,
  ownerCtx: ProviderCtx,
  relation: string,
  root: string,
  memo: { entries: ContainmentMemo; nowIso: string },
): Promise<Result<boolean, AppError>> => {
  const chain = await deps.containmentResolver?.chain(ownerCtx, relation, root, memo.entries, memo.nowIso);
  if (chain === undefined) return ok(false);
  if (!chain.ok) return chain.error.code === 'not_found' ? err(unresolvedRoot(root)) : chain;
  return ok(chain.value.kind === 'resolved' && chain.value.sharedHop !== null && chain.value.sharedHop !== root);
};

const canonicalizeGrantRoots = async (
  deps: CredentialDeps,
  connection: ConnectionPlaintext,
  grant: Grant,
): Promise<Result<{ grant: Grant; warnings: readonly CredentialWarning[] }, AppError>> => {
  const descriptor = deps.registry.get(grant.operationId);
  if (descriptor === null) return err(validation('Grant references an unknown operation', { operationId: grant.operationId }));
  const metaByPath = new Map(descriptor.meta.constrainable.map((item) => [item.path, item]));
  const constraints: Grant['constraints'] = {};
  const warnings: CredentialWarning[] = [];
  const needsOwnerContext = Object.values(grant.constraints).some((constraint) => constraint.kind === 'within');
  const canonicalRoot = deps.containmentResolver?.canonicalRoot ?? missingCanonicalRoot;
  const memo = { entries: createContainmentMemo(0), nowIso: deps.clock.nowIso() };
  const ownerCtx =
    needsOwnerContext && deps.tokenSupplier !== undefined
      ? ownerProviderCtx({
          auditEvents: deps.auditEvents,
          clock: deps.clock,
          connection,
          ids: deps.ids,
          operationRecordId: null,
          tokenSupplier: deps.tokenSupplier,
        })
      : null;
  for (const [path, constraint] of Object.entries(grant.constraints)) {
    if (constraint.kind !== 'within') {
      constraints[path] = constraint;
      continue;
    }
    const relation = z.string().parse(metaByPath.get(path)?.containment?.relation);
    if (ownerCtx === null) return err(validation('Containment resolver is not configured'));
    const roots: string[] = [];
    for (const root of constraint.roots) {
      const resolved = await canonicalRoot(ownerCtx, relation, root);
      if (!resolved.ok && resolved.error.code === 'not_found') return err(unresolvedRoot(root));
      if (!resolved.ok) return resolved;
      if (!resolved.value.container) return err(refusedRoot('Containment root must be a folder'));
      if (resolved.value.canonicalId !== root) return err(nonCanonicalRoot(resolved.value.canonicalId));
      if (resolved.value.shared) warnings.push(sharedRootWarning(grant.operationId, path));
      const ancestorShared = await hasSharedAncestor(deps, ownerCtx, relation, root, memo);
      if (!ancestorShared.ok) return ancestorShared;
      if (ancestorShared.value) warnings.push(sharedAncestorWarning(grant.operationId, path));
      roots.push(resolved.value.canonicalId);
    }
    constraints[path] = { ...constraint, roots };
  }
  return ok({
    grant: {
      operationId: grant.operationId,
      constraints,
      ...grantWaiverFields(grant),
      ...(grant.messageTypes === undefined ? {} : { messageTypes: grant.messageTypes }),
    },
    warnings,
  });
};

const credentialIssuedPayload = (
  input: CredentialIssueInput,
  credential: Credential,
  warnings: readonly CredentialWarning[],
  secretPairs: Readonly<Record<string, readonly string[]>>,
): JsonValue => ({
  id: credential.id,
  name: input.name,
  connectionId: credential.connectionId,
  executionMode: input.executionMode,
  grants: input.grants.map(grantJson),
  expiresAt: credential.expiresAt,
  rateLimit: credential.rateLimit,
  allowHighRiskAuto: credential.allowHighRiskAuto,
  warnings: warnings.map(warningJson),
  ...(Object.keys(secretPairs).length === 0 ? {} : { secretPairs: Object.fromEntries(Object.entries(secretPairs).map(([id, pairs]) => [id, [...pairs]])) }),
});

const secretPairsAtIssuance = async (deps: CredentialDeps, grants: readonly Grant[]): Promise<Record<string, readonly string[]>> => {
  const pairs: Record<string, readonly string[]> = {};
  for (const grant of grants) {
    const descriptor = deps.registry.get(grant.operationId);
    if (deps.secrets === undefined || descriptor === null || !isSecretsCustody(descriptor)) continue;
    pairs[grant.operationId] = await admittedSecretPairs({ secrets: deps.secrets, patternEngine: deps.patternEngine }, grant, descriptor.meta.constrainable);
  }
  return pairs;
};

const constraintJson = (constraint: Constraint): JsonValue => {
  const required = constraint.required === undefined ? {} : { required: constraint.required };
  if (constraint.kind === 'exact') return { ...required, kind: constraint.kind, value: constraint.value };
  if (constraint.kind === 'one_of') return { ...required, kind: constraint.kind, values: constraint.values };
  if (constraint.kind === 'pattern') {
    return {
      ...required,
      kind: constraint.kind,
      regex: constraint.regex,
      ...(constraint.flags === undefined ? {} : { flags: constraint.flags }),
    };
  }
  if (constraint.kind === 'within') {
    return {
      ...required,
      kind: constraint.kind,
      roots: [...constraint.roots],
      allowShared: constraint.allowShared,
    };
  }
  return {
    ...required,
    kind: constraint.kind,
    ...(constraint.min === undefined ? {} : { min: constraint.min }),
    ...(constraint.max === undefined ? {} : { max: constraint.max }),
  };
};

const grantJson = (grant: Grant): JsonValue => {
  const constraints: Record<string, JsonValue> = {};
  for (const [path, constraint] of Object.entries(grant.constraints)) {
    constraints[path] = constraintJson(constraint);
  }
  return {
    operationId: grant.operationId,
    constraints,
    ...grantWaiverFields(grant),
    ...(grant.messageTypes === undefined ? {} : { messageTypes: grant.messageTypes }),
  };
};

const warningJson = (warning: CredentialWarning): JsonValue => ({
  operationId: warning.operationId,
  path: warning.path,
  reason: warning.reason,
  message: warning.message,
});

export const credentialGrantBindingHash = (
  credential: Credential,
  operationId: string,
  hasher: HasherPort,
): Result<string, AppError> => {
  const grant = credential.grants.find((item) => item.operationId === operationId);
  if (grant === undefined) return err(notFound('Credential grant not found'));
  return ok(
    hasher.sha256Hex(
      canonicalize({
        credentialId: credential.id,
        operationId,
        grant: grantJson(grant),
        revokedAt: credential.revokedAt,
      }),
    ),
  );
};

export const issueCredential = async (
  deps: CredentialDeps,
  ctx: UseCaseContext,
  input: CredentialIssueInput,
): Promise<Result<CredentialIssueOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'credential:issue');
  if (!owner.ok) return owner;
  const custody = grantCustody(deps.registry, input.grants);
  if (!custody.ok) return custody;
  const issuance = await issuanceConnection(deps, custody.value, input.connectionId);
  if (!issuance.ok) return issuance;
  const connection = issuance.value;
  const allowHighRiskAuto = input.allowHighRiskAuto ?? false;
  const warnings: CredentialWarning[] = [];
  const grants: Grant[] = [];
  for (const rawGrant of input.grants) {
    const normalized = normalizedGrant(deps.registry, rawGrant);
    if (!normalized.ok) return normalized;
    const cheapValidation = validateGrant(
      connection,
      deps.registry,
      deps.patternEngine,
      input.executionMode,
      allowHighRiskAuto,
      normalized.value,
    );
    if (!cheapValidation.ok) return cheapValidation;
    const canonicalized =
      connection === null
        ? ok({ grant: normalized.value, warnings: [] })
        : await canonicalizeGrantRoots(deps, connection, normalized.value);
    if (!canonicalized.ok) return canonicalized;
    const grant = canonicalized.value.grant;
    const grantValidation = validateGrant(
      connection,
      deps.registry,
      deps.patternEngine,
      input.executionMode,
      allowHighRiskAuto,
      grant,
    );
    if (!grantValidation.ok) return grantValidation;
    warnings.push(...canonicalized.value.warnings);
    warnings.push(...waivedSharedRuleWarnings(deps.registry, input.executionMode, grant));
    warnings.push(...grantValidation.value);
    warnings.push(...crossProductWarnings(deps.registry, grant));
    grants.push(grant);
  }
  const secret = deps.secretHasher.generateSecret();
  const now = deps.clock.nowIso();
  const credential = CredentialSchema.parse({
    id: deps.ids.nextId(),
    name: input.name,
    connectionId: connection?.id ?? null,
    secretHash: deps.secretHasher.hashSecret(secret),
    executionMode: input.executionMode,
    grants,
    expiresAt: input.expiresAt ?? null,
    rateLimit: normalizedRateLimit(input.rateLimit),
    allowHighRiskAuto,
    revokedAt: null,
    createdAt: now,
    lastUsedAt: now,
  });
  const stored = await deps.credentials.create(credential);
  await deps.auditEvents.append({
    id: deps.ids.nextId(),
    at: now,
    actor: owner.value,
    action: 'credential.issued',
    subject: { credentialId: stored.id, ...connectionSubject(stored.connectionId) },
    callKind: null,
    payload: credentialIssuedPayload({ ...input, grants }, stored, warnings, await secretPairsAtIssuance(deps, grants)),
  });
  return ok({
    credential: publicCredential(stored),
    token: `ztab_${stored.id}_${secret}`,
    warnings,
  });
};

export const listCredentials = async (
  deps: CredentialDeps,
  ctx: UseCaseContext,
): Promise<Result<CredentialsListOutput, AppError>> => {
  const allowed = authorize(ctx, 'credential:read');
  if (!allowed.ok) return allowed;
  const credentials = await deps.credentials.list();
  const releaseGrants = deps.releases === undefined ? [] : await deps.releases.credentialGrants();
  return ok(
    credentials.map((credential) => {
      const granted = releaseGrants
        .filter((grant) => grant.credentialId === credential.id)
        .map(({ profileId, profile, mode, releasesPerDay, leaseUntil }) => ({ profileId, profile, mode, releasesPerDay, leaseUntil }));
      return granted.length === 0 ? publicCredential(credential) : { ...publicCredential(credential), releaseGrants: granted };
    }),
  );
};

export const revokeCredential = async (
  deps: CredentialDeps,
  ctx: UseCaseContext,
  input: RevokeCredentialInput,
): Promise<Result<CredentialRevokeOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'credential:revoke');
  if (!owner.ok) return owner;
  const now = deps.clock.nowIso();
  const credential = await deps.credentials.revoke(input.id, now);
  if (credential === null) return err(notFound('Credential not found'));
  await deps.auditEvents.append({
    id: deps.ids.nextId(),
    at: now,
    actor: owner.value,
    action: 'credential.revoked',
    subject: { credentialId: credential.id, ...connectionSubject(credential.connectionId) },
    callKind: null,
    payload: { id: credential.id, revokedAt: credential.revokedAt },
  });
  await deps.releases?.endCredentialLeases?.({
    credentialId: credential.id,
    nowIso: now,
    audit: (event) => ({ id: deps.ids.nextId(), at: now, actor: owner.value, callKind: null, ...event }),
  });
  return ok({ credential: publicCredential(credential) });
};
