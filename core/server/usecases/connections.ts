import {
  CONNECT_FLOW_TTL_MINUTES,
  type ConnectionCompleteInput,
  type ConnectionCompleteOutput,
  type ConnectionPublic,
  type ConnectionStartInput,
  type ConnectionStartOutput,
  type ConnectionsListOutput,
} from '#core/contract/index.js';
import {
  conflict,
  err,
  notFound,
  ok,
  reauthRequired,
  validation,
  type AppError,
  type Result,
} from '#core/domain/index.js';

import { authorize, authorizeOwner, type UseCaseContext } from '../authorize.js';
import { createAuditSink } from '../provider-context.js';
import type {
  Clock,
  ConnectionAuthPort,
  ConnectionRepository,
  IdGenerator,
  LedgerRepositories,
  NotifierPort,
  OperationRegistryPort,
  PendingConnectionStorePort,
} from '../ports.js';
import { DENIED_SCOPES, minimalCoveringScopes, type ScopeCoverage } from '../scopes.js';

const ACCESS_TOKEN_REFRESH_SKEW_MS = 60_000;

const REFRESH_METHOD = 'oauth2.token.refresh';

const REVOKE_METHOD = 'oauth2.token.revoke';

export interface ConnectionAccess {
  accessToken: string;
}

interface ConnectionDeps {
  auditEvents: Pick<LedgerRepositories['auditEvents'], 'append'>;
  clock: Clock;
  connectionAuth: ConnectionAuthPort;
  connections: ConnectionRepository;
  ids: IdGenerator;
  notifier?: NotifierPort | undefined;
  pendingConnections: PendingConnectionStorePort;
  registry: OperationRegistryPort;
  scopeCoverage: ScopeCoverage;
}

type StoredConnection = Awaited<ReturnType<ConnectionRepository['create']>>;

const publicConnection = (connection: StoredConnection): ConnectionPublic => ({
  id: connection.id,
  label: connection.label,
  accountEmail: connection.accountEmail,
  providers: [...connection.providers],
  grantedScopes: [...connection.grantedScopes],
  status: connection.status,
  createdAt: connection.createdAt,
  lastRefreshedAt: connection.lastRefreshedAt,
  lastUsedAt: connection.lastUsedAt,
});

const sameAccount = (left: string, right: string): boolean => left.toLowerCase() === right.toLowerCase();

const expiresAtFrom = (nowIso: string, minutes: number): string =>
  new Date(Date.parse(nowIso) + minutes * 60_000).toISOString();

const beginAuthorization = async (
  deps: ConnectionDeps,
  pending: { label: string; providers: readonly string[]; connectionId: string | null },
): Promise<Result<ConnectionStartOutput, AppError>> => {
  const providerSet = new Set(pending.providers);
  const requested = deps.registry.listMeta().flatMap((meta) => (providerSet.has(meta.provider) ? [...meta.scopes] : []));
  const scopes = minimalCoveringScopes(requested, deps.scopeCoverage);
  if (!scopes.ok) return scopes;
  const authorization = deps.connectionAuth.createAuthorization({ scopes: scopes.value });
  if (!authorization.ok) return authorization;
  const pendingId = deps.ids.nextId();
  const now = deps.clock.nowIso();
  await deps.pendingConnections.put(
    {
      id: pendingId,
      label: pending.label,
      providers: [...pending.providers],
      connectionId: pending.connectionId,
      state: authorization.value.state,
      codeVerifier: authorization.value.codeVerifier,
      redirectPort: authorization.value.redirectPort,
      expiresAt: expiresAtFrom(now, CONNECT_FLOW_TTL_MINUTES),
    },
    now,
  );
  return ok({ pendingId, authUrl: authorization.value.authUrl, port: authorization.value.redirectPort });
};

export const startConnection = async (
  deps: ConnectionDeps,
  ctx: UseCaseContext,
  input: ConnectionStartInput,
): Promise<Result<ConnectionStartOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'connection:manage');
  if (!owner.ok) return owner;
  const existing = await deps.connections.findByLabel(input.label);
  if (existing !== null && existing.status !== 'revoked') {
    return err(conflict('A connection with this label already exists'));
  }
  return beginAuthorization(deps, { label: input.label, providers: input.providers, connectionId: null });
};

export const reconnectConnection = async (
  deps: ConnectionDeps,
  ctx: UseCaseContext,
  connectionId: string,
): Promise<Result<ConnectionStartOutput, AppError>> => {
  const allowed = authorize(ctx, 'connection:manage');
  if (!allowed.ok) return allowed;
  const connection = await deps.connections.findById(connectionId);
  if (connection === null) return err(notFound('Connection not found'));
  return beginAuthorization(deps, { label: connection.label, providers: connection.providers, connectionId: connection.id });
};

const missingProviderScopes = (
  deps: Pick<ConnectionDeps, 'registry' | 'scopeCoverage'>,
  providers: readonly string[],
  grantedScopes: readonly string[],
): readonly { provider: string; scope: string }[] => {
  const missing: { provider: string; scope: string }[] = [];
  for (const provider of providers) {
    const required = deps.registry.listMeta().flatMap((meta) => (meta.provider === provider ? [...meta.scopes] : []));
    const minimal = minimalCoveringScopes(required, deps.scopeCoverage);
    if (!minimal.ok) continue;
    for (const scope of minimal.value) {
      if (!grantedScopes.some((granted) => granted === scope || (deps.scopeCoverage[granted] ?? []).includes(scope))) {
        missing.push({ provider, scope });
      }
    }
  }
  return missing;
};

export const listConnections = async (
  deps: Pick<ConnectionDeps, 'connections'>,
  ctx: UseCaseContext,
): Promise<Result<ConnectionsListOutput, AppError>> => {
  const allowed = authorize(ctx, 'connection:read');
  if (!allowed.ok) return allowed;
  return ok((await deps.connections.list()).map(publicConnection));
};

export const revokeConnection = async (
  deps: Pick<ConnectionDeps, 'auditEvents' | 'clock' | 'connectionAuth' | 'connections' | 'ids'>,
  ctx: UseCaseContext,
  connectionId: string,
): Promise<Result<ConnectionCompleteOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'connection:manage');
  if (!owner.ok) return owner;
  const connection = await deps.connections.findById(connectionId);
  if (connection === null) return err(notFound('Connection not found'));
  if (connection.status !== 'revoked') {
    const revoked = await deps.connectionAuth.revokeRefreshToken({ refreshToken: connection.refreshToken });
    await createAuditSink({
      auditEvents: deps.auditEvents,
      clock: deps.clock,
      connectionId,
      ids: deps.ids,
      operationRecordId: null,
    }).providerCall({
      callKind: 'revoke',
      request: { method: REVOKE_METHOD },
      response: revoked.ok ? { revoked: true } : { error: { code: revoked.error.code, message: revoked.error.message } },
    });
    if (!revoked.ok) return revoked;
  }
  const now = deps.clock.nowIso();
  const stored = await deps.connections.revoke(connectionId, now);
  if (stored === null) return err(notFound('Connection not found'));
  await deps.auditEvents.append({
    id: deps.ids.nextId(),
    at: now,
    actor: owner.value,
    action: 'connection.revoked',
    subject: { connectionId },
    callKind: null,
    payload: { connectionId, label: stored.label, alreadyRevoked: connection.status === 'revoked' },
  });
  return ok({ connection: publicConnection(stored) });
};

export const completeConnection = async (
  deps: ConnectionDeps,
  ctx: UseCaseContext,
  pendingId: string,
  input: ConnectionCompleteInput,
): Promise<Result<ConnectionCompleteOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'connection:manage');
  if (!owner.ok) return owner;
  const now = deps.clock.nowIso();
  const pending = await deps.pendingConnections.take(pendingId, now);
  if (pending === null) return err(validation('Authorization request is unknown or expired'));
  if (pending.state !== input.state) return err(validation('Authorization state does not match'));
  const grant = await deps.connectionAuth.exchangeCode({
    code: input.code,
    codeVerifier: pending.codeVerifier,
    redirectPort: pending.redirectPort,
  });
  if (!grant.ok) return grant;
  const denied = grant.value.grantedScopes.filter((scope) => DENIED_SCOPES.has(scope));
  if (denied.length > 0) {
    return err(validation('Granted scopes include a denied scope; remove bridge access in the provider account settings and re-consent', { denied }));
  }
  const missing = missingProviderScopes(deps, pending.providers, grant.value.grantedScopes);
  if (missing.length > 0) {
    return err(validation('Granted scopes do not cover the requested providers', { reason: 'scopes_not_granted', missing }));
  }
  const reconnectedId = pending.connectionId;
  if (reconnectedId !== null) {
    const reconnected = await deps.connections.findById(reconnectedId);
    if (reconnected === null) return err(notFound('Connection not found'));
    if (reconnected.status === 'revoked') return err(conflict('Connection is revoked; connect a new one'));
    if (!sameAccount(reconnected.accountEmail, grant.value.accountEmail)) {
      return err(validation('Reconnect must use the same account'));
    }
  }
  const stored =
    reconnectedId === null
      ? await deps.connections.create({
          id: deps.ids.nextId(),
          label: pending.label,
          accountEmail: grant.value.accountEmail,
          providers: [...pending.providers],
          grantedScopes: [...grant.value.grantedScopes],
          refreshToken: grant.value.refreshToken,
          accessToken: grant.value.accessToken,
          accessTokenExpiresAt: grant.value.accessTokenExpiresAt,
          status: 'active',
          refreshTokenIssuedAt: now,
          createdAt: now,
          lastRefreshedAt: now,
          lastUsedAt: now,
        })
      : await deps.connections.replaceGrant({
          id: reconnectedId,
          accountEmail: grant.value.accountEmail,
          grantedScopes: grant.value.grantedScopes,
          refreshToken: grant.value.refreshToken,
          accessToken: grant.value.accessToken,
          accessTokenExpiresAt: grant.value.accessTokenExpiresAt,
          reconnectedAt: now,
        });
  if (stored === null) return err(notFound('Connection not found'));
  await deps.auditEvents.append({
    id: deps.ids.nextId(),
    at: now,
    actor: owner.value,
    action: reconnectedId === null ? 'connection.created' : 'connection.reconnected',
    subject: { connectionId: stored.id },
    callKind: null,
    payload: {
      label: stored.label,
      accountEmail: stored.accountEmail,
      grantedScopes: [...stored.grantedScopes],
      providers: [...stored.providers],
    },
  });
  return ok({ connection: publicConnection(stored) });
};

const usableAccessToken = (connection: StoredConnection, nowIso: string): string | null =>
  connection.accessToken !== null &&
  (connection.accessTokenExpiresAt === null ||
    Date.parse(connection.accessTokenExpiresAt) - ACCESS_TOKEN_REFRESH_SKEW_MS > Date.parse(nowIso))
    ? connection.accessToken
    : null;

type AccessDeps = Pick<ConnectionDeps, 'auditEvents' | 'clock' | 'connectionAuth' | 'connections' | 'ids' | 'notifier'>;

const markNeedsReconnect = async (deps: AccessDeps, connectionId: string, nowIso: string): Promise<void> => {
  const marked = await deps.connections.markNeedsReconnect(connectionId, nowIso);
  if (marked !== null) await deps.notifier?.enqueue({ event: 'connection.needs_reconnect', connectionId });
};

export const ensureConnectionAccess = async (
  deps: AccessDeps,
  connectionId: string,
): Promise<Result<ConnectionAccess, AppError>> => {
  const connection = await deps.connections.findById(connectionId);
  if (connection === null) return err(notFound('Connection not found'));
  if (connection.status !== 'active') return err(reauthRequired('Connection requires reauthentication'));
  const now = deps.clock.nowIso();
  const current = usableAccessToken(connection, now);
  if (current !== null) return ok({ accessToken: current });
  const refreshed = await deps.connectionAuth.refreshAccessToken({ refreshToken: connection.refreshToken });
  const audit = createAuditSink({
    auditEvents: deps.auditEvents,
    clock: deps.clock,
    connectionId,
    ids: deps.ids,
    operationRecordId: null,
  });
  await audit.providerCall({
    callKind: 'refresh',
    request: { method: REFRESH_METHOD },
    response: refreshed.ok
      ? { expiresAt: refreshed.value.accessTokenExpiresAt }
      : { error: { code: refreshed.error.code, message: refreshed.error.message } },
  });
  if (!refreshed.ok) {
    if (refreshed.error.code === 'reauth_required') await markNeedsReconnect(deps, connectionId, now);
    return refreshed;
  }
  await deps.connections.storeAccessToken({
    id: connectionId,
    accessToken: refreshed.value.accessToken,
    accessTokenExpiresAt: refreshed.value.accessTokenExpiresAt,
    refreshedAt: now,
  });
  return ok({ accessToken: refreshed.value.accessToken });
};
