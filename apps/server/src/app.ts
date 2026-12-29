import { Hono, type Context, type Handler, type MiddlewareHandler } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { secureHeaders } from 'hono/secure-headers';
import { timingSafeEqual } from 'node:crypto';
import { unlink } from 'node:fs/promises';
import { z } from 'zod';

import type { WebsocketUpgrade } from '#adapters/http/websocket-egress.js';

import {
  API_ROUTE_DOCS,
  API_ROUTES,
  canonicalAgentRequest,
  websocketUpgradeSchema,
  apiRouteListeners,
  CLI_BUNDLE_FILE,
  EVENT_STREAM_RESPONSE_HEADERS,
  backupCreateOutputSchema,
  backupListOutputSchema,
  auditListInputSchema,
  auditListOutputSchema,
  auditVerifyInputSchema,
  auditVerifyOutputSchema,
  connectionCompleteOutputSchema,
  connectionCompleteInputSchema,
  connectionProbeOutputSchema,
  connectionProbeInputSchema,
  connectionRevokeOutputSchema,
  connectionStartOutputSchema,
  connectionStartInputSchema,
  connectionsListOutputSchema,
  credentialIssueOutputSchema,
  credentialIssueInputSchema,
  credentialRevokeOutputSchema,
  doctorOutputSchema,
  credentialsListOutputSchema,
  healthLiveOutputSchema,
  healthOutputSchema,
  ownerHealthOutputSchema,
  cliBundleManifestSchema,
  checkpointExportInputSchema,
  checkpointSchema,
  drillControlInputSchema,
  drillControlOutputSchema,
  healthReadyOutputSchema,
  keysRotateInputSchema,
  keysRotateOutputSchema,
  notificationTestOutputSchema,
  operationGetOutputSchema,
  operationUndoOutputSchema,
  operationRetryInputSchema,
  operationsCatalogOutputSchema,
  ownerInitInputSchema,
  ownerInitOutputSchema,
  ownerSessionCreateInputSchema,
  ownerSessionCreateOutputSchema,
  ownerSessionDeleteOutputSchema,
  ownerSessionsListOutputSchema,
  ownerSessionsRevokeAllOutputSchema,
  ownerTokenRotateOutputSchema,
  ownerWhoamiOutputSchema,
  mountPrefixFromBasePath,
  projectApproveOutputSchema,
  projectApproveInputSchema,
  projectCancelOutputSchema,
  projectCreateInputSchema,
  projectCreateOutputSchema,
  projectGetOutputSchema,
  projectOperationProposeInputSchema,
  projectOperationProposeOutputSchema,
  projectPreviewOutputSchema,
  projectRejectOutputSchema,
  projectsListOutputSchema,
  projectSubmitInputSchema,
  projectSubmitOutputSchema,
  projectUndoOutputSchema,
  readOperationInputSchema,
  readOperationOutputSchema,
  secretCreateInputSchema,
  secretCreateOutputSchema,
  secretPoolCreateInputSchema,
  secretPoolDeleteOutputSchema,
  secretPoolPublicSchema,
  secretPoolsListOutputSchema,
  secretProbeInputSchema,
  secretProbeOutputSchema,
  secretPublicSchema,
  secretRevokeOutputSchema,
  secretRollbackOutputSchema,
  secretRotateInputSchema,
  secretRotateOutputSchema,
  secretsListOutputSchema,
  secretUpdateInputSchema,
  secretUpdateOutputSchema,
  secretUsageInputSchema,
  secretUsageOutputSchema,
  releaseGrantOutputSchema,
  releaseGrantPutInputSchema,
  releaseProfileChangeOutputSchema,
  releaseProfileCreateInputSchema,
  releaseProfileGetOutputSchema,
  releaseProfileUpdateInputSchema,
  releaseProfilesListOutputSchema,
  registryReleasesOutputSchema,
  releaseApproveInputSchema,
  releaseCollectOutputSchema,
  releaseDetailOutputSchema,
  releaseGetOutputSchema,
  releasePublicSchema,
  releaseReportInputSchema,
  releaseRequestInputSchema,
  releasesListInputSchema,
  releasesListOutputSchema,
  secretsAvailableOutputSchema,
} from '#core/contract/index.js';
import {
  appError,
  credentialExpired,
  err,
  forbidden,
  internal,
  notFound,
  ok,
  rateLimited,
  unauthorized,
  validation,
  type Actor,
  type AppError,
  type OwnerSession,
  type OwnerToken,
  type Result,
  ownerTokenValueSchema,
  OWNER_TOKEN_PREFIX,
  splitPrefixedToken,
  uuidSchema,
} from '#core/domain/index.js';
import {
  healthReport,
  ownerHealthReport,
  checkDrillControl,
  exportCheckpoint,
  verifyCheckpoint,
  approveProject,
  availableSecrets,
  createBackup,
  createSecret,
  createSecretPool,
  deleteSecretPool,
  getSecret,
  listSecretPools,
  listSecrets,
  probeSecret,
  revokeSecret,
  rollbackSecret,
  rotateSecret,
  secretUsage,
  setSecretReleaseMode,
  createReleaseProfile,
  deleteReleaseProfile,
  endReleaseLease,
  getReleaseProfile,
  listReleaseProfiles,
  putReleaseGrant,
  releaseLimitsFrom,
  releaseLifecycleLimitsFrom,
  approveRelease,
  cancelRelease,
  collectRelease,
  getRelease,
  grantedReleaseProfiles,
  listReleases,
  rejectRelease,
  reportRelease,
  requestRelease,
  removeReleaseGrant,
  updateReleaseProfile,
  updateSecret,
  completeConnection,
  doctor,
  listBackups,
  sendTestNotification,
  listAuditEvents,
  issueCredential,
  listConnections,
  probeOperation,
  reconnectConnection,
  revokeConnection,
  startConnection,
  listCredentials,
  listProjects,
  liveness,
  rotateKeys,
  auditOwnerAuthFailure,
  createOwnerSession,
  initialiseOwner,
  listOwnerSessions,
  operationsCatalog,
  cancelProject,
  createProject,
  getOperation,
  getProject,
  retryOperation,
  previewProject,
  proposeOperation,
  readiness,
  revokeAllOwnerSessions,
  revokeCurrentOwnerSession,
  rotateOwnerToken,
  executeRead,
  rejectProject,
  revokeCredential,
  submitProject,
  undoOperation,
  undoProject,
  verifyAuditChain,
  admitEventStream,
  openEventStream,
  type GlobalRateLimitBucket,
} from '#core/server/index.js';

import type { AppDeps } from './composition.js';
import { eventStreamBody } from './event-stream.js';
import { logError, logWarn } from './logger.js';
import { respond, respondWith } from './respond.js';

type AgentActor = Extract<Actor, { kind: 'agent' }>;
type ListenerRole = 'combined' | 'agent' | 'owner';
type ServerBindings = { Bindings?: { websocket?: WebsocketUpgrade }; Variables: { agentActor: AgentActor; listenerRole: ListenerRole } };
type OwnerActor = Extract<Actor, { kind: 'owner' }>;
type ActiveSession = { actor: OwnerActor; sessionExpiresAt: string };

const credentialTokenSchema = z
  .string()
  .regex(/^ztab_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}_[A-Za-z0-9_-]{43}$/u);

type BearerToken =
  | { kind: 'agent'; id: string; secret: string }
  | { kind: 'owner'; id: string; secret: string };

const constantTimeEqual = (left: string, right: string): boolean => {
  const leftBuffer = Buffer.from(left, 'utf8');
  const rightBuffer = Buffer.from(right, 'utf8');
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
};

const bearerToken = (authorization: string | undefined): Result<BearerToken | null, AppError> => {
  if (authorization === undefined) return ok(null);
  if (!authorization.startsWith('Bearer ')) return err(unauthorized());
  const raw = authorization.slice('Bearer '.length);
  const credential = credentialTokenSchema.safeParse(raw);
  if (credential.success) return ok({ kind: 'agent', ...splitPrefixedToken(credential.data, 'ztab_') });
  const owner = ownerTokenValueSchema.safeParse(raw);
  if (owner.success) return ok({ kind: 'owner', ...splitPrefixedToken(owner.data, OWNER_TOKEN_PREFIX) });
  return err(unauthorized());
};

const requiredBearerCredential = (authorization: string | undefined): Result<{ id: string; secret: string }, AppError> => {
  const token = bearerToken(authorization);
  if (!token.ok) return token;
  if (token.value === null || token.value.kind !== 'agent') return err(unauthorized());
  return ok({ id: token.value.id, secret: token.value.secret });
};

const isExpired = (expiresAt: string | null, nowIso: string): boolean =>
  expiresAt !== null && Date.parse(expiresAt) <= Date.parse(nowIso);

const loopbackPeers: ReadonlySet<string> = new Set([
  '127.0.0.1',
  '::1',
  '::ffff:127.0.0.1',
  'localhost',
]);

const isLoopbackPeer = (peer: string | null): boolean => peer !== null && loopbackPeers.has(peer);

const ipv4Number = (value: string): number | null => {
  const parts = value.split('.');
  if (parts.length !== 4) return null;
  let output = 0;
  for (const part of parts) {
    const parsed = Number(part);
    if (!Number.isInteger(parsed) || parsed < 0 || parsed > 255) return null;
    output = output * 256 + parsed;
  }
  return output >>> 0;
};

const ipv4InCidr = (peer: string, cidr: string): boolean => {
  const [base, prefixText] = cidr.split('/');
  if (base === undefined || prefixText === undefined) return false;
  const peerValue = ipv4Number(peer);
  const baseValue = ipv4Number(base);
  const prefix = Number(prefixText);
  if (peerValue === null || baseValue === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (peerValue & mask) === (baseValue & mask);
};

const peerAllowed = (peer: string | null, allowlist: readonly string[]): boolean => {
  if (peer === null) return false;
  if (loopbackPeers.has(peer)) return true;
  return allowlist.some((cidr) => ipv4InCidr(peer, cidr));
};

const pathId = (c: Context, name: string): Result<string, AppError> => {
  const parsed = uuidSchema.safeParse(c.req.param(name));
  return parsed.success ? ok(parsed.data) : err(notFound('Not found'));
};

const resolveCredentialActor = async (
  deps: AppDeps,
  token: { id: string; secret: string },
  dummySecretHash: string,
  peerKey: string,
): Promise<Result<Extract<Actor, { kind: 'agent' }>, AppError>> => {
  const credential = await deps.credentials.findById(token.id);
  const failedAuthAllowed = await (deps.rateLimits.peekFailedAuthentication?.({
    peerKey,
    credentialId: token.id,
    includePeer: credential === null,
    limit: deps.failedAuthPerMinute,
    nowIso: deps.clock.nowIso(),
  }) ?? Promise.resolve(ok(undefined)));
  if (!failedAuthAllowed.ok) return failedAuthAllowed;
  const verified = await deps.secretHasher.verifySecret(token.secret, credential?.secretHash ?? dummySecretHash);
  if (credential === null || !verified) {
    await deps.rateLimits.consumeFailedAuthentication?.({
      peerKey,
      credentialId: token.id,
      includePeer: true,
      limit: deps.failedAuthPerMinute,
      nowIso: deps.clock.nowIso(),
    });
    return err(unauthorized());
  }
  const now = deps.clock.nowIso();
  if (credential.revokedAt !== null || isExpired(credential.expiresAt, now)) {
    return err(credentialExpired('Credential expired or revoked'));
  }
  const allowed = await deps.rateLimits.consumeInboundRequest(
    credential.id,
    { requestsPerMinute: credential.rateLimit.requestsPerMinute },
    now,
  );
  if (!allowed.ok) return allowed;
  return ok({ kind: 'agent', credential });
};

const verifiedOwnerToken = async (deps: AppDeps, token: { id: string; secret: string }): Promise<OwnerToken | null> => {
  const ownerToken = await deps.ownerAuth.findActiveTokenById(token.id);
  return ownerToken !== null && constantTimeEqual(ownerToken.tokenHash, deps.hasher.sha256Hex(token.secret)) ? ownerToken : null;
};

const resolveOwnerTokenActor = async (
  deps: AppDeps,
  token: { id: string; secret: string },
  peerKey: string,
): Promise<Result<Extract<Actor, { kind: 'owner' }>, AppError>> => {
  const ownerToken = await verifiedOwnerToken(deps, token);
  if (ownerToken !== null) return ok({ kind: 'owner', authId: ownerToken.id });
  const counted = await countOwnerAuthFailure(deps, peerKey, 'invalid_owner_token');
  if (!counted.ok) return counted;
  return err(
    unauthorized('Authentication required', {
      reason: 'invalid_owner_token',
      remedy: 'the owner token was revoked or rotated; use the current owner token file',
    }),
  );
};

const sessionExpired = () => unauthorized('Owner session expired', { reason: 'session_expired' });

const earliest = (left: string, right: string): string =>
  Date.parse(left) <= Date.parse(right) ? left : right;

type SessionRevokeReason = 'session_expired' | 'legacy_cookie_name';

const ownerSessionRevokeInput = (
  deps: AppDeps,
  sessionId: string,
  peerKey: string,
  now: string,
  reason: SessionRevokeReason,
): Parameters<AppDeps['ownerAuth']['revokeSession']>[0] => ({
  id: sessionId,
  revokedAt: now,
  auditEvent: {
    id: deps.ids.nextId(),
    at: now,
    actor: { kind: 'system' },
    action: 'owner.session_revoked',
    subject: {},
    callKind: null,
    payload: { sessionId, peer: peerKey, reason },
  },
});

type SessionStanding = 'active' | 'expired' | 'peer_mismatch';

const sessionStanding = (session: OwnerSession, peerKey: string, now: string): SessionStanding => {
  if (session.revokedAt !== null) return 'expired';
  if (session.peer !== peerKey) return 'peer_mismatch';
  const idleElapsed = Date.parse(session.idleExpiresAt) <= Date.parse(now);
  const absoluteElapsed = Date.parse(session.absoluteExpiresAt) <= Date.parse(now);
  return idleElapsed || absoluteElapsed ? 'expired' : 'active';
};

const ownerSessionVerified = async (deps: AppDeps, sessionIds: readonly string[], peerKey: string): Promise<boolean> => {
  const now = deps.clock.nowIso();
  for (const sessionId of sessionIds) {
    const session = await deps.ownerAuth.findSessionByHash(deps.hasher.sha256Hex(sessionId));
    if (session !== null && sessionStanding(session, peerKey, now) === 'active') return true;
  }
  return false;
};

type SessionUse = 'touch' | 'read_only';

const activeSession = async (
  deps: AppDeps,
  sessionIds: readonly string[],
  peerKey: string,
  use: SessionUse = 'touch',
): Promise<Result<ActiveSession, AppError>> => {
  const now = deps.clock.nowIso();
  let knownExpiredSession = false;
  for (const sessionId of sessionIds) {
    const session = await deps.ownerAuth.findSessionByHash(deps.hasher.sha256Hex(sessionId));
    if (session === null) continue;
    const standing = sessionStanding(session, peerKey, now);
    if (standing === 'peer_mismatch') {
      await deps.ownerAuth.revokeSession(ownerSessionRevokeInput(deps, session.id, peerKey, now, 'session_expired'));
      await countOwnerAuthFailure(deps, peerKey, 'owner_session_peer_mismatch');
      return err(sessionExpired());
    }
    if (standing === 'expired') {
      knownExpiredSession = true;
      continue;
    }
    let idleExpiresAt = session.idleExpiresAt;
    if (use === 'touch' && Date.parse(now) - Date.parse(session.lastSeenAt) >= 60_000) {
      idleExpiresAt = new Date(Date.parse(now) + deps.sessionIdleMinutes * 60_000).toISOString();
      await deps.ownerAuth.touchSession({ id: session.id, lastSeenAt: now, idleExpiresAt });
    }
    return ok({ actor: { kind: 'owner', authId: session.id }, sessionExpiresAt: earliest(idleExpiresAt, session.absoluteExpiresAt) });
  }
  const counted = await countOwnerAuthFailure(deps, peerKey, 'invalid_owner_session');
  if (!counted.ok && !knownExpiredSession) return counted;
  return err(sessionExpired());
};

const secureSessionCookie = (deps: AppDeps): boolean =>
  deps.publicOrigin !== undefined && new URL(deps.publicOrigin).protocol === 'https:';

const plainSessionCookie = 'ztab_session';
const hostSessionCookie = '__Host-ztab_session';
const securePathSessionCookie = '__Secure-ztab_session';

const sessionCookiePath = (deps: AppDeps): string => mountPrefixFromBasePath(deps.publicBasePath);

const sessionCookieName = (deps: AppDeps): string => {
  if (!secureSessionCookie(deps)) return plainSessionCookie;
  // why: "__Host-" demands Path=/, which on an origin shared with other apps would hand the owner session to every one of them
  return deps.publicBasePath === '' ? hostSessionCookie : securePathSessionCookie;
};

const sessionCookieHeader = (deps: AppDeps, sessionId: string, expiresAt: string): string =>
  [
    `${sessionCookieName(deps)}=${sessionId}`,
    `Path=${sessionCookiePath(deps)}`,
    `Expires=${new Date(expiresAt).toUTCString()}`,
    'HttpOnly',
    'SameSite=Strict',
    ...(secureSessionCookie(deps) ? ['Secure'] : []),
  ].join('; ');

const clearCookieHeader = (name: string, secure: boolean, path = '/'): string =>
  [
    `${name}=`,
    `Path=${path}`,
    'Expires=Thu, 01 Jan 1970 00:00:00 GMT',
    'HttpOnly',
    'SameSite=Strict',
    ...(secure ? ['Secure'] : []),
  ].join('; ');

const securePathCookieInUse = (deps: AppDeps): boolean => sessionCookieName(deps) === securePathSessionCookie;

const sessionCookieClearHeaders = (deps: AppDeps): readonly string[] => [
  clearCookieHeader(sessionCookieName(deps), secureSessionCookie(deps), sessionCookiePath(deps)),
  clearCookieHeader(plainSessionCookie, false),
  clearCookieHeader(hostSessionCookie, true),
  ...(securePathCookieInUse(deps) ? [clearCookieHeader(plainSessionCookie, false, sessionCookiePath(deps))] : []),
];

const isSessionExpiredError = (error: AppError): boolean =>
  error.code === 'unauthorized' &&
  typeof error.details === 'object' &&
  error.details !== null &&
  'reason' in error.details &&
  error.details.reason === 'session_expired';

const respondAuth = <T,>(deps: AppDeps, result: Result<T, AppError>): Response => {
  const response = respond(result);
  if (!result.ok && isSessionExpiredError(result.error)) {
    for (const header of sessionCookieClearHeaders(deps)) response.headers.append('set-cookie', header);
  }
  return response;
};

const cookieValues = (header: string | undefined, names: readonly string[]): readonly string[] => {
  if (header === undefined) return [];
  const seen = new Set<string>();
  const values: string[] = [];
  for (const part of header.split(';')) {
    const trimmed = part.trim();
    const name = names.find((candidate) => trimmed.startsWith(`${candidate}=`));
    if (name === undefined) continue;
    const value = trimmed.slice(name.length + 1);
    if (seen.has(value)) continue;
    seen.add(value);
    values.push(value);
    if (values.length >= 4) break;
  }
  return values;
};

const ownerSessionCookieNames = (deps: AppDeps): readonly string[] =>
  secureSessionCookie(deps) ? [sessionCookieName(deps)] : [plainSessionCookie, hostSessionCookie];

const ownerSessionCookies = (header: string | undefined, deps: AppDeps): readonly string[] =>
  cookieValues(header, ownerSessionCookieNames(deps));

const revokeLeftoverSessions = async (deps: AppDeps, sessionIds: readonly string[], peerKey: string): Promise<void> => {
  const now = deps.clock.nowIso();
  for (const sessionId of sessionIds) {
    const session = await deps.ownerAuth.findSessionByHash(deps.hasher.sha256Hex(sessionId));
    if (session === null || session.revokedAt !== null) continue;
    await deps.ownerAuth.revokeSession(ownerSessionRevokeInput(deps, session.id, peerKey, now, 'legacy_cookie_name'));
  }
};

const leftoverSessionCookieMiddleware = (deps: AppDeps): MiddlewareHandler => async (c, next) => {
  const cookieHeader = c.req.header('cookie');
  // why: a "__Host-" cookie left from a root mount reaches every app on the origin, so the session it names counts as leaked
  const leftoverHostSessions = securePathCookieInUse(deps) ? cookieValues(cookieHeader, [hostSessionCookie]) : [];
  if (leftoverHostSessions.length > 0) await revokeLeftoverSessions(deps, leftoverHostSessions, deps.peerAddress(c) ?? 'unknown');
  await next();
  if (secureSessionCookie(deps) && cookieValues(cookieHeader, [plainSessionCookie]).length > 0) {
    c.res.headers.append('set-cookie', clearCookieHeader(plainSessionCookie, false));
    if (securePathCookieInUse(deps)) c.res.headers.append('set-cookie', clearCookieHeader(plainSessionCookie, false, sessionCookiePath(deps)));
  }
  if (leftoverHostSessions.length > 0) c.res.headers.append('set-cookie', clearCookieHeader(hostSessionCookie, true));
};

const ownerAuthRecheckMs = 5_000;

const ownerAuthCheckedAt = new WeakMap<AppDeps, number>();

const currentOwnerAuthStatus = async (deps: AppDeps): Promise<AppDeps['ownerAuthStatus']> => {
  if (deps.ownerAuthStatus === 'initialised') return deps.ownerAuthStatus;
  const now = Date.parse(deps.clock.nowIso());
  const checkedAt = ownerAuthCheckedAt.get(deps);
  if (checkedAt !== undefined && now - checkedAt < ownerAuthRecheckMs) return deps.ownerAuthStatus;
  ownerAuthCheckedAt.set(deps, now);
  if (await deps.ownerAuth.hasActiveToken()) deps.ownerAuthStatus = 'initialised';
  return deps.ownerAuthStatus;
};

const ownerAuthRequired = (deps: AppDeps): AppError =>
  deps.ownerAuthStatus === 'not_initialised'
    ? unauthorized('Owner authentication is not initialised', {
        reason: 'owner_not_initialised',
        remedy: `run ztab owner init with setup code file ${deps.ownerSetupCodeFile}`,
      })
    : unauthorized('Owner authentication required', { reason: 'owner_auth_required' });

const resolveActor = async (c: Context, deps: AppDeps, dummySecretHash: string, sessionUse: SessionUse = 'touch'): Promise<Result<Actor, AppError>> => {
  const token = bearerToken(c.req.header('authorization'));
  if (!token.ok) return token;
  const peer = deps.peerAddress(c);
  if (token.value === null) {
    const sessionIds = ownerSessionCookies(c.req.header('cookie'), deps);
    if (sessionIds.length > 0) {
      const allowedPeer = ownerPeerGuard(c, deps);
      if (!allowedPeer.ok) return allowedPeer;
      const session = await activeSession(deps, sessionIds, allowedPeer.value, sessionUse);
      return session.ok ? ok(session.value.actor) : session;
    }
    await currentOwnerAuthStatus(deps);
    return err(ownerAuthRequired(deps));
  }
  if (token.value.kind === 'agent') {
    if (c.get('listenerRole') === 'owner') return err(forbidden('Agent authentication requires the agent listener'));
    return resolveCredentialActor(deps, { id: token.value.id, secret: token.value.secret }, dummySecretHash, peer ?? 'unknown');
  }
  const allowedPeer = ownerPeerGuard(c, deps);
  if (!allowedPeer.ok) return allowedPeer;
  return resolveOwnerTokenActor(deps, { id: token.value.id, secret: token.value.secret }, allowedPeer.value);
};

const ownerVia = (c: Context): 'token' | 'session' => (c.req.header('authorization') === undefined ? 'session' : 'token');

const ownerPeerGuard = (c: Context, deps: AppDeps): Result<string, AppError> => {
  if (c.get('listenerRole') === 'agent') return err(forbidden('Owner authentication requires the owner listener'));
  const peer = deps.peerAddress(c);
  if (!deps.ownerAllowRemote && !isLoopbackPeer(peer)) {
    return err(forbidden('Owner routes require a loopback peer', { reason: 'owner_peer_denied' }));
  }
  if (deps.ownerAllowRemote && !peerAllowed(peer, deps.ownerPeerAllowlist)) {
    return err(forbidden('Owner routes require an allowed peer', { reason: 'owner_peer_denied' }));
  }
  return ok(peer ?? 'unknown');
};

const consumeOwnerAuthFailure = async (deps: AppDeps, peerKey: string): Promise<Result<void, AppError>> =>
  deps.rateLimits.consumeFailedOwnerAuthentication?.({
    peerKey,
    limit: deps.failedAuthPerMinute,
    nowIso: deps.clock.nowIso(),
  }) ?? Promise.resolve(ok(undefined));

const peekOwnerAuthFailure = async (deps: AppDeps, peerKey: string): Promise<Result<void, AppError>> =>
  deps.rateLimits.peekFailedOwnerAuthentication?.({
    peerKey,
    limit: deps.failedAuthPerMinute,
    nowIso: deps.clock.nowIso(),
  }) ?? Promise.resolve(ok(undefined));

const unlinkIfPresent = async (path: string): Promise<void> => {
  await unlink(path).catch((error: unknown) => {
    if (error instanceof Error && 'code' in error && error.code === 'ENOENT') return;
    throw error;
  });
};

const auditOwnerAuthLimitReachedOncePerWindow = async (deps: AppDeps, peer: string): Promise<void> => {
  const claimed = await (deps.rateLimits.claimFailedOwnerAuthenticationOverflow?.({
    peerKey: peer,
    limit: deps.failedAuthPerMinute,
    nowIso: deps.clock.nowIso(),
  }) ?? Promise.resolve(false));
  if (claimed) await auditOwnerAuthFailure(deps, { peer, reason: 'failed_auth_limit_reached', limit: deps.failedAuthPerMinute });
};

const countOwnerAuthFailure = async (deps: AppDeps, peer: string, reason: string): Promise<Result<void, AppError>> => {
  const allowed = await peekOwnerAuthFailure(deps, peer);
  if (!allowed.ok) {
    await auditOwnerAuthLimitReachedOncePerWindow(deps, peer);
    return allowed;
  }
  await auditOwnerAuthFailure(deps, { peer, reason });
  await consumeOwnerAuthFailure(deps, peer);
  return ok(undefined);
};

const streamPrincipalCheck = (c: Context, deps: AppDeps, actor: Actor): (() => Promise<boolean>) => {
  if (actor.kind === 'agent') {
    const credentialId = actor.credential.id;
    return async () => {
      const current = await deps.credentials.findById(credentialId);
      return current !== null && current.revokedAt === null && !isExpired(current.expiresAt, deps.clock.nowIso());
    };
  }
  const bearer = bearerToken(c.req.header('authorization'));
  if (bearer.ok && bearer.value?.kind === 'owner') {
    const token = bearer.value;
    return async () => (await verifiedOwnerToken(deps, token)) !== null;
  }
  const sessionIds = ownerSessionCookies(c.req.header('cookie'), deps);
  const peerKey = deps.peerAddress(c) ?? 'unknown';
  const authId = actor.kind === 'owner' ? actor.authId : null;
  return async () => {
    for (const sessionId of sessionIds) {
      const session = await deps.ownerAuth.findSessionByHash(deps.hasher.sha256Hex(sessionId));
      if (session !== null && session.id === authId) return sessionStanding(session, peerKey, deps.clock.nowIso()) === 'active';
    }
    return false;
  };
};

const resolveAgentActor = async (
  c: Context,
  deps: AppDeps,
  dummySecretHash: string,
): Promise<Result<Extract<Actor, { kind: 'agent' }>, AppError>> => {
  const token = requiredBearerCredential(c.req.header('authorization'));
  return token.ok ? resolveCredentialActor(deps, token.value, dummySecretHash, deps.peerAddress(c) ?? 'unknown') : token;
};

const agentBearerMiddleware =
  (deps: AppDeps, dummySecretHash: string, methods: readonly string[]): MiddlewareHandler<ServerBindings> =>
  async (c, next) => {
    if (!methods.some((method) => method === c.req.method)) {
      await next();
      return;
    }
    const actor = await resolveAgentActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    c.set('agentActor', actor.value);
    await next();
  };

const jsonBody = async (c: Context): Promise<Result<unknown, AppError>> => {
  try {
    return ok(await c.req.json());
  } catch {
    return err(validation('Request body must be JSON'));
  }
};

class SecretValueRequestFailure extends Error {}

const withoutThrownDetail = async <Output,>(run: () => Promise<Output>): Promise<Output> => {
  try {
    return await run();
  } catch {
    throw new SecretValueRequestFailure();
  }
};

const hostName = (host: string): string | null => {
  try {
    return normalizedHost(new URL(`http://${host}`).hostname);
  } catch {
    return null;
  }
};

const normalizedHost = (host: string): string => host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;

interface RequestFacts {
  method: string;
  url: string;
  header: (name: string) => string | undefined;
}

const hostAllowed = (request: RequestFacts, allowedHosts: readonly string[]): boolean => {
  const parsed = hostName(request.header('host') ?? new URL(request.url).host);
  return parsed !== null && allowedHosts.includes(parsed);
};

const sameOriginAllowed = (origin: string | undefined, allowedOrigins: readonly string[]): boolean => {
  if (origin === undefined) return true;
  try {
    return allowedOrigins.includes(new URL(origin).origin);
  } catch {
    return false;
  }
};

const browserSourceAllowed = (deps: AppDeps, request: RequestFacts): Result<void, AppError> => {
  if (!hostAllowed(request, deps.allowedHosts)) {
    return err(forbidden('Host is not allowed'));
  }
  const secFetchSite = request.header('sec-fetch-site');
  if (secFetchSite !== undefined && secFetchSite !== 'same-origin' && secFetchSite !== 'none') {
    return err(forbidden('Cross-site requests are not allowed'));
  }
  if (!sameOriginAllowed(request.header('origin'), deps.allowedOrigins)) {
    return err(forbidden('Origin is not allowed'));
  }
  return ok(undefined);
};

const cookieMutationSourceAllowed = (deps: AppDeps, request: RequestFacts): Result<void, AppError> => {
  if (request.method === 'GET' || request.header('authorization') !== undefined || ownerSessionCookies(request.header('cookie'), deps).length === 0) {
    return ok(undefined);
  }
  const origin = request.header('origin');
  if (origin !== undefined && sameOriginAllowed(origin, deps.allowedOrigins)) return ok(undefined);
  return request.header('sec-fetch-site') === 'same-origin'
    ? ok(undefined)
    : err(forbidden('Cookie-authenticated mutations require a same-origin signal'));
};

const jsonContentTypeAllowed = (request: RequestFacts): Result<void, AppError> => {
  if (request.method !== 'POST' && request.method !== 'PUT' && request.method !== 'PATCH') return ok(undefined);
  const contentType = request.header('content-type');
  if (contentType !== undefined) {
    return contentType.toLowerCase().startsWith('application/json') ? ok(undefined) : err(validation('Request body must be JSON'));
  }
  const length = request.header('content-length');
  return length === undefined || length === '0' ? ok(undefined) : err(validation('Request body must be JSON'));
};

const verifiedOwnerRequest = async (deps: AppDeps, c: Context): Promise<boolean> => {
  if (c.get('listenerRole') === 'agent') return false;
  const bearer = bearerToken(c.req.header('authorization'));
  if (!bearer.ok) return false;
  if (bearer.value !== null) return bearer.value.kind === 'owner' && (await verifiedOwnerToken(deps, bearer.value)) !== null;
  const sessionIds = ownerSessionCookies(c.req.header('cookie'), deps);
  return sessionIds.length > 0 ? ownerSessionVerified(deps, sessionIds, deps.peerAddress(c) ?? 'unknown') : false;
};

const globalRequestBucket = async (deps: AppDeps, c: Context): Promise<GlobalRateLimitBucket> =>
  (await verifiedOwnerRequest(deps, c).catch(() => false)) ? 'global_owner_requests_per_minute' : 'global_requests_per_minute';

const probeRoutes = [API_ROUTES.healthLive, API_ROUTES.healthReady];
const isProbeRequest = (c: Context): boolean => probeRoutes.some((route) => c.req.method === route.method && c.req.path === route.path);
const readinessReuseMs = 1000;

const sharedReadiness = (deps: AppDeps): (() => ReturnType<typeof readiness>) => {
  let latest: { at: number; result: ReturnType<typeof readiness> } | undefined;
  return () => {
    const at = Date.parse(deps.clock.nowIso());
    if (latest === undefined || at < latest.at || at - latest.at >= readinessReuseMs) latest = { at, result: readiness(deps) };
    return latest.result;
  };
};

const globalRequestLimitMiddleware = (deps: AppDeps): MiddlewareHandler => {
  const healthWindows = new Map<GlobalRateLimitBucket, { minute: number; count: number }>();
  return async (c, next) => {
    if (isProbeRequest(c)) {
      await next();
      return;
    }
    const bucket = await globalRequestBucket(deps, c);
    const limit = bucket === 'global_owner_requests_per_minute' ? deps.globalOwnerRequestsPerMinute : deps.globalRequestsPerMinute;
    const nowIso = deps.clock.nowIso();
    let allowed: Result<void, AppError>;
    try {
      allowed = await deps.globalRateLimits.consume({ bucket, limit, nowIso });
    } catch {
      logWarn({ level: 'warn', event: 'global_limiter.unavailable', bucket });
      const denied = err(rateLimited('Global request rate limit exceeded', { bucket, limit }));
      if (c.req.method !== API_ROUTES.health.method || c.req.path !== API_ROUTES.health.path) return respond(denied);
      const minute = Math.floor(Date.parse(nowIso) / 60_000);
      const previous = healthWindows.get(bucket);
      const count = previous?.minute === minute ? previous.count : 0;
      if (count >= limit) return respond(denied);
      healthWindows.set(bucket, { minute, count: count + 1 });
      allowed = ok(undefined);
    }
    if (!allowed.ok) return respond(allowed);
    await next();
  };
};

const routeListeners = new Map(API_ROUTE_DOCS.map((doc) => [doc.route, apiRouteListeners(doc)]));

export const buildApp = (deps: AppDeps, role: ListenerRole = 'combined') => {
  const app = new Hono<ServerBindings>();
  const dummySecretHash = deps.secretHasher.hashSecret('ztab_dummy_secret');
  const on = (key: keyof typeof API_ROUTES, handler: Handler<ServerBindings>): void => {
    const route = API_ROUTES[key];
    if (role === 'combined' || routeListeners.get(key)?.includes(role) === true) app.on(route.method, route.path, handler);
  };

  app.use('*', async (c, next) => {
    c.set('listenerRole', role);
    await next();
  });
  app.use(
    '*',
    secureHeaders({
      contentSecurityPolicy: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        connectSrc: ["'self'"],
        imgSrc: ["'self'", 'data:'],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
      },
      referrerPolicy: 'strict-origin-when-cross-origin',
      strictTransportSecurity: deps.publicOrigin?.startsWith('https://') === true ? 'max-age=15552000' : false,
      xFrameOptions: 'DENY',
    }),
  );

  app.onError((error) => {
    logError({ level: 'error', event: 'request.failed', ...(error instanceof SecretValueRequestFailure ? { message: 'Secret value request failed' } : {}) });
    return respond(err(internal()));
  });
  app.use('/api/*', leftoverSessionCookieMiddleware(deps));
  app.use('/api/*', async (c, next) => {
    const request: RequestFacts = {
      method: c.req.method,
      url: c.req.url,
      header: (name) => c.req.header(name),
    };
    const browserSource = browserSourceAllowed(deps, request);
    if (!browserSource.ok) return respond(browserSource);
    const contentType = jsonContentTypeAllowed(request);
    if (!contentType.ok) return respond(contentType);
    const cookieSource = cookieMutationSourceAllowed(deps, request);
    if (!cookieSource.ok) return respond(cookieSource);
    await next();
  });
  app.use('/api/*', globalRequestLimitMiddleware(deps));
  app.use(
    '/api/*',
    bodyLimit({
      maxSize: deps.maxBodyBytes,
      onError: () => respond(err(validation('Request body too large'))),
    }),
  );
  if (role !== 'owner') {
    app.use(API_ROUTES.read.path, agentBearerMiddleware(deps, dummySecretHash, ['POST']));
    app.use(API_ROUTES.projectCreate.path, agentBearerMiddleware(deps, dummySecretHash, ['POST']));
    app.use(API_ROUTES.projectOperationPropose.path, agentBearerMiddleware(deps, dummySecretHash, ['POST']));
    app.use(API_ROUTES.projectSubmit.path, agentBearerMiddleware(deps, dummySecretHash, ['POST']));
  }

  on('websocket', async (c) => {
    const upgrade = c.env?.websocket;
    if (upgrade === undefined || deps.websocket === undefined) return respond(err(notFound('WebSocket upgrade required')));
    const actor = await resolveAgentActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const query = websocketUpgradeSchema.safeParse(Object.fromEntries(Object.entries(c.req.queries()).map(([key, values]) => [key, values.length === 1 ? values[0] : values])));
    if (!query.success) return respond(err(validation('Invalid WebSocket destination or approval reference')));
    if (deps.agentRequestProof === undefined) return respond(err(forbidden('Device request proof is unavailable; WebSocket upgrades are disabled')));
    const proof = await deps.agentRequestProof({
      credentialId: actor.value.credential.id,
      canonical: canonicalAgentRequest({ method: c.req.method, path: c.req.path, parameters: query.data }),
      headers: c.req.raw.headers,
    });
    if (!proof.ok) return respond(proof);
    const opened = await deps.websocket.open(deps, actor.value, query.data, upgrade);
    return opened.ok ? new Response(null, { status: 204 }) : respond(opened);
  });

  on('healthLive', () => respondWith(healthLiveOutputSchema, liveness(deps)));
  const probeReadiness = sharedReadiness(deps);
  on('healthReady', async () => respondWith(healthReadyOutputSchema, await probeReadiness()));
  on('health', async () => respondWith(healthOutputSchema, await healthReport(deps)));
  on('ownerHealth', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    if (actor.value.kind !== 'owner') return respond(err(forbidden('Actor agent cannot ops:manage')));
    return respondWith(ownerHealthOutputSchema, await ownerHealthReport(deps));
  });
  on('cliBundleManifest', () => {
    const bundle = deps.cliBundle ?? null;
    if (bundle === null) return respond(err(notFound('This server holds no CLI bundle of its commit')));
    return respondWith(cliBundleManifestSchema, ok({ commit: deps.attestation.sha, sha256: bundle.sha256 }));
  });
  on('cliBundle', () => {
    const bundle = deps.cliBundle ?? null;
    if (bundle === null) {
      return respond(err(appError('not_found', 'This server holds no CLI bundle of its commit', { reason: 'cli_bundle_absent', remedy: 'build it with pnpm run build:cli and restart the server' })));
    }
    return new Response(bundle.body, {
      headers: { 'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'no-store', 'content-disposition': `attachment; filename="${CLI_BUNDLE_FILE}"` },
    });
  });
  const eventStreamRoute = (scope: 'agent' | 'owner') => async (c: Context) => {
    const actor = await resolveActor(c, deps, dummySecretHash, 'read_only');
    if (!actor.ok) return respondAuth(deps, actor);
    const streamDeps = { ...deps, releaseEnabled: deps.releaseEnabled === true };
    if (c.req.method === 'HEAD') {
      const admitted = admitEventStream(streamDeps, { actor: actor.value }, scope);
      return admitted.ok ? new Response(null, { status: 200, headers: EVENT_STREAM_RESPONSE_HEADERS }) : respond(admitted);
    }
    const body = eventStreamBody();
    const opened = openEventStream(streamDeps, { actor: actor.value }, { scope, principalValid: streamPrincipalCheck(c, deps, actor.value), sink: body.sink });
    return opened.ok ? body.respond(opened.value.cancel) : respond(opened);
  };
  on('agentEvents', eventStreamRoute('agent'));
  on('ownerEvents', eventStreamRoute('owner'));
  on('ownerInit', async (c) => {
    const peer = ownerPeerGuard(c, deps);
    if (!peer.ok) return respond(peer);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = ownerInitInputSchema.safeParse(body.value);
    if (!input.success) {
      const counted = await countOwnerAuthFailure(deps, peer.value, 'invalid_setup_body');
      if (!counted.ok) return respond(counted);
      return respond(err(validation('Invalid owner init request', input.error.issues)));
    }
    const result = await initialiseOwner(deps, input.data);
    if (result.ok) {
      deps.ownerAuthStatus = 'initialised';
      await unlinkIfPresent(deps.ownerSetupCodeFile).catch((cause: unknown) => {
        logWarn({
          level: 'warn',
          event: 'owner.setup_code_remove_failed',
          message: cause instanceof Error ? cause.message : 'Could not remove owner setup-code file',
        });
      });
      return respondWith(ownerInitOutputSchema, result);
    }
    if (result.error.code === 'unauthorized') {
      const counted = await countOwnerAuthFailure(deps, peer.value, 'invalid_setup_code');
      if (!counted.ok) return respond(counted);
    }
    return respond(result);
  });
  on('ownerSessionCreate', async (c) => {
    const peer = ownerPeerGuard(c, deps);
    if (!peer.ok) return respond(peer);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = ownerSessionCreateInputSchema.safeParse(body.value);
    if (!input.success) {
      const counted = await countOwnerAuthFailure(deps, peer.value, 'invalid_owner_login_body');
      if (!counted.ok) return respond(counted);
      return respond(err(validation('Invalid owner session request', input.error.issues)));
    }
    const result = await createOwnerSession(deps, input.data, {
      peer: peer.value,
      idleMinutes: deps.sessionIdleMinutes,
      absoluteHours: deps.sessionAbsoluteHours,
    });
    if (!result.ok) {
      if (result.error.code === 'unauthorized') {
        const counted = await countOwnerAuthFailure(deps, peer.value, 'invalid_owner_token');
        if (!counted.ok) return respond(counted);
      }
      return respond(result);
    }
    const response = respondWith(ownerSessionCreateOutputSchema, ok(result.value.output));
    response.headers.append('set-cookie', sessionCookieHeader(deps, result.value.sessionId, result.value.output.absoluteExpiresAt));
    return response;
  });
  on('ownerSessionsList', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    if (actor.value.kind !== 'owner') return respond(err(forbidden('Actor agent cannot owner:manage')));
    return respondWith(ownerSessionsListOutputSchema, await listOwnerSessions(deps, { actor: actor.value }));
  });
  on('ownerSessionCurrentDelete', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    const clearedCookies = sessionCookieClearHeaders(deps);
    if (!actor.ok) return respondAuth(deps, actor);
    if (actor.value.kind !== 'owner') return respond(err(forbidden('Actor agent cannot owner:manage')));
    const response = respondWith(
      ownerSessionDeleteOutputSchema,
      await revokeCurrentOwnerSession(deps, {
        actor: actor.value,
        sessionId: actor.value.authId,
      }),
    );
    for (const cookie of clearedCookies) response.headers.append('set-cookie', cookie);
    return response;
  });
  on('ownerSessionsRevokeAll', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    const clearedCookies = sessionCookieClearHeaders(deps);
    if (!actor.ok) return respondAuth(deps, actor);
    if (actor.value.kind !== 'owner') return respond(err(forbidden('Actor agent cannot owner:manage')));
    const response = respondWith(ownerSessionsRevokeAllOutputSchema, await revokeAllOwnerSessions(deps, { actor: actor.value }));
    for (const cookie of clearedCookies) response.headers.append('set-cookie', cookie);
    return response;
  });
  on('ownerTokenRotate', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    const clearedCookies = sessionCookieClearHeaders(deps);
    if (!actor.ok) return respondAuth(deps, actor);
    if (actor.value.kind !== 'owner') return respond(err(forbidden('Actor agent cannot owner:manage')));
    if (ownerVia(c) === 'session') {
      return respond(
        err(
          forbidden('Owner token rotation requires the owner token', {
            reason: 'owner_token_required',
            remedy: 'run ztab owner rotate with the owner token file',
          }),
        ),
      );
    }
    const response = respondWith(ownerTokenRotateOutputSchema, await rotateOwnerToken(deps, { actor: actor.value }));
    for (const cookie of clearedCookies) response.headers.append('set-cookie', cookie);
    return response;
  });
  on('ownerWhoami', async (c) => {
    await currentOwnerAuthStatus(deps);
    const sessionIds = ownerSessionCookies(c.req.header('cookie'), deps);
    if (c.req.header('authorization') === undefined && sessionIds.length === 0) {
      return respondWith(ownerWhoamiOutputSchema, ok({ actor: 'anonymous', ownerAuth: deps.ownerAuthStatus }));
    }
    if (c.req.header('authorization') === undefined) {
      if (sessionIds.length > 0) {
        const allowedPeer = ownerPeerGuard(c, deps);
        if (!allowedPeer.ok) return respond(allowedPeer);
        const session = await activeSession(deps, sessionIds, allowedPeer.value);
        if (!session.ok) return respondAuth(deps, session);
        return respondWith(
          ownerWhoamiOutputSchema,
          ok({
            actor: 'owner',
            via: 'session',
            authId: session.value.actor.authId,
            sessionExpiresAt: session.value.sessionExpiresAt,
            ownerAuth: deps.ownerAuthStatus,
          }),
        );
      }
    }
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    if (actor.value.kind === 'owner') {
      return respondWith(
        ownerWhoamiOutputSchema,
        ok({
          actor: 'owner',
          via: ownerVia(c),
          authId: actor.value.authId,
          ownerAuth: deps.ownerAuthStatus,
        }),
      );
    }
    return respondWith(ownerWhoamiOutputSchema, ok({ actor: 'agent', ownerAuth: deps.ownerAuthStatus }));
  });
  on('ownerDoctor', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    if (actor.value.kind !== 'owner') return respond(err(forbidden('Actor agent cannot ops:manage')));
    const liveHead = await deps.auditEvents.verifyChain();
    if (!liveHead.ok) return respond(liveHead);
    return respondWith(
      doctorOutputSchema,
      await doctor({ ...deps, auditHead: liveHead.value }, { actor: actor.value }, { includeServerUid: isLoopbackPeer(deps.peerAddress(c)) }),
    );
  });
  const drillHandler = <Input, Output>(
    inputSchema: z.ZodType<Input>, outputSchema: z.ZodType<Output>,
    perform: (deps: AppDeps, ctx: { actor: Extract<Actor, { kind: 'owner' }> }, input: Input) => Promise<Result<Output, AppError>>,
  ) => async (c: Context<ServerBindings>) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    if (actor.value.kind !== 'owner') return respond(err(forbidden('Actor agent cannot ops:manage')));
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const parsed = inputSchema.safeParse(body.value);
    if (!parsed.success) return respond(err(validation('Invalid restore drill request')));
    return respondWith(outputSchema, await perform(deps, { actor: actor.value }, parsed.data));
  };
  on('ownerBackupCheckpoint', drillHandler(checkpointExportInputSchema, checkpointSchema, exportCheckpoint));
  on('ownerDrillCheck', drillHandler(drillControlInputSchema, drillControlOutputSchema, checkDrillControl));
  on('ownerCheckpointVerify', drillHandler(checkpointSchema, auditVerifyOutputSchema, verifyCheckpoint));
  on('ownerBackupCreate', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    if (actor.value.kind !== 'owner') return respond(err(forbidden('Actor agent cannot ops:manage')));
    return respondWith(backupCreateOutputSchema, await createBackup(deps, { actor: actor.value }));
  });
  on('ownerBackupsList', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    if (actor.value.kind !== 'owner') return respond(err(forbidden('Actor agent cannot ops:manage')));
    return respondWith(backupListOutputSchema, await listBackups(deps, { actor: actor.value }));
  });
  on('ownerNotificationsTest', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    if (actor.value.kind !== 'owner') return respond(err(forbidden('Actor agent cannot ops:manage')));
    return respondWith(notificationTestOutputSchema, await sendTestNotification(deps, { actor: actor.value }));
  });
  on('auditVerify', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const body = c.req.header('content-type') === undefined && c.req.header('content-length') === undefined ? ok({}) : await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = auditVerifyInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid audit verify request', input.error.issues)));
    return respondWith(auditVerifyOutputSchema, await verifyAuditChain(deps, { actor: actor.value }, input.data));
  });
  on('keysRotate', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = keysRotateInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid keys rotate request', input.error.issues)));
    return respondWith(keysRotateOutputSchema, await rotateKeys(deps, { actor: actor.value }, input.data));
  });
  on('auditList', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const input = auditListInputSchema.safeParse(c.req.query());
    if (!input.success) return respond(err(validation('Invalid audit list request', input.error.issues)));
    return respondWith(auditListOutputSchema, await listAuditEvents(deps, { actor: actor.value }, input.data));
  });
  on('operationsCatalog', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    return respondWith(operationsCatalogOutputSchema, operationsCatalog(deps, { actor: actor.value }));
  });
  on('registrySecrets', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    return respondWith(secretsAvailableOutputSchema, await availableSecrets(deps, { actor: actor.value }));
  });
  on('read', async (c) => {
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = readOperationInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid read request', input.error.issues)));
    return respondWith(readOperationOutputSchema, await executeRead(deps, { actor: c.get('agentActor') }, input.data));
  });
  on('projectsList', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    return respondWith(projectsListOutputSchema, await listProjects(deps, { actor: actor.value }));
  });
  on('projectCreate', async (c) => {
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = projectCreateInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid project create request', input.error.issues)));
    return respondWith(projectCreateOutputSchema, await createProject(deps, { actor: c.get('agentActor') }, input.data));
  });
  on('projectGet', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    return respondWith(projectGetOutputSchema, await getProject(deps, { actor: actor.value }, id.value));
  });
  on('projectOperationPropose', async (c) => {
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = projectOperationProposeInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid operation proposal request', input.error.issues)));
    return respondWith(
      projectOperationProposeOutputSchema,
      await proposeOperation(deps, { actor: c.get('agentActor') }, id.value, input.data),
    );
  });
  on('projectSubmit', async (c) => {
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    if (c.req.header('content-type') !== undefined) {
      const body = await jsonBody(c);
      if (!body.ok) return respond(body);
      const input = projectSubmitInputSchema.safeParse(body.value);
      if (!input.success) return respond(err(validation('Invalid project submit request', input.error.issues)));
    }
    return respondWith(projectSubmitOutputSchema, await submitProject(deps, { actor: c.get('agentActor') }, id.value));
  });
  on('projectPreview', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    return respondWith(projectPreviewOutputSchema, await previewProject(deps, { actor: actor.value }, id.value));
  });
  on('projectApprove', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = projectApproveInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid project approve request', input.error.issues)));
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    return respondWith(projectApproveOutputSchema, await approveProject(deps, { actor: actor.value }, id.value, input.data));
  });
  on('projectReject', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    return respondWith(projectRejectOutputSchema, await rejectProject(deps, { actor: actor.value }, id.value));
  });
  on('projectCancel', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    return respondWith(projectCancelOutputSchema, await cancelProject(deps, { actor: actor.value }, id.value));
  });
  on('projectUndo', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    return respondWith(projectUndoOutputSchema, await undoProject(deps, { actor: actor.value }, id.value));
  });
  on('operationGet', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    return respondWith(operationGetOutputSchema, await getOperation(deps, { actor: actor.value }, id.value));
  });
  on('operationUndo', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    return respondWith(operationUndoOutputSchema, await undoOperation(deps, { actor: actor.value }, id.value));
  });
  on('operationRetry', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = operationRetryInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid operation retry request', input.error.issues)));
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    return respondWith(operationGetOutputSchema, await retryOperation(deps, { actor: actor.value }, id.value, input.data));
  });
  on('credentialsList', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    return respondWith(credentialsListOutputSchema, await listCredentials(deps, { actor: actor.value }));
  });
  on('credentialIssue', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = credentialIssueInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid credential issue request', input.error.issues)));
    return respondWith(credentialIssueOutputSchema, await issueCredential(deps, { actor: actor.value }, input.data));
  });
  on('credentialRevoke', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    return respondWith(credentialRevokeOutputSchema, await revokeCredential(deps, { actor: actor.value }, { id: id.value }));
  });
  on('connectionsList', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    return respondWith(connectionsListOutputSchema, await listConnections(deps, { actor: actor.value }));
  });
  on('connectionStart', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = connectionStartInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid connection start request', input.error.issues)));
    return respondWith(connectionStartOutputSchema, await startConnection(deps, { actor: actor.value }, input.data));
  });
  on('connectionComplete', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = connectionCompleteInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid connection complete request', input.error.issues)));
    const pendingId = pathId(c, 'pendingId');
    if (!pendingId.ok) return respond(pendingId);
    return respondWith(connectionCompleteOutputSchema, await completeConnection(deps, { actor: actor.value }, pendingId.value, input.data));
  });
  on('connectionReconnect', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    return respondWith(connectionStartOutputSchema, await reconnectConnection(deps, { actor: actor.value }, id.value));
  });
  on('connectionRevoke', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    return respondWith(connectionRevokeOutputSchema, await revokeConnection(deps, { actor: actor.value }, id.value));
  });
  on('connectionProbe', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = connectionProbeInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid connection probe request', input.error.issues)));
    return respondWith(connectionProbeOutputSchema, await probeOperation(deps, { actor: actor.value }, input.data));
  });
  on('secretPoolsList', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    return respondWith(secretPoolsListOutputSchema, await listSecretPools(deps, { actor: actor.value }));
  });
  on('secretPoolCreate', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = secretPoolCreateInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid secret pool create request', input.error.issues)));
    return respondWith(secretPoolPublicSchema, await createSecretPool(deps, { actor: actor.value }, input.data));
  });
  on('secretPoolDelete', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    return respondWith(secretPoolDeleteOutputSchema, await deleteSecretPool(deps, { actor: actor.value }, id.value));
  });
  on('secretsList', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    return respondWith(secretsListOutputSchema, await listSecrets(deps, { actor: actor.value }));
  });
  on('secretCreate', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = secretCreateInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid secret create request', input.error.issues)));
    return respondWith(secretCreateOutputSchema, await withoutThrownDetail(() => createSecret(deps, { actor: actor.value }, input.data)));
  });
  on('secretGet', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    return respondWith(secretPublicSchema, await getSecret(deps, { actor: actor.value }, id.value));
  });
  on('secretUpdate', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = secretUpdateInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid secret update request', input.error.issues)));
    const { releaseMode, dryRun } = input.data;
    if (releaseMode === undefined) return respondWith(secretUpdateOutputSchema, await updateSecret(deps, { actor: actor.value }, id.value, input.data));
    if (deps.releases === undefined) return respond(err(internal('Release configuration is not available')));
    return respondWith(
      secretUpdateOutputSchema,
      await setSecretReleaseMode({ ...deps, releases: deps.releases }, { actor: actor.value }, id.value, { releaseMode, dryRun }),
    );
  });
  on('secretRotate', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = secretRotateInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid secret rotate request', input.error.issues)));
    return respondWith(secretRotateOutputSchema, await withoutThrownDetail(() => rotateSecret(deps, { actor: actor.value }, id.value, input.data)));
  });
  on('secretRollback', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    return respondWith(secretRollbackOutputSchema, await rollbackSecret(deps, { actor: actor.value }, id.value));
  });
  on('secretRevoke', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    return respondWith(secretRevokeOutputSchema, await revokeSecret(deps, { actor: actor.value }, id.value));
  });
  on('secretUsage', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    const input = secretUsageInputSchema.safeParse(c.req.query());
    if (!input.success) return respond(err(validation('Invalid secret usage request', input.error.issues)));
    return respondWith(secretUsageOutputSchema, await secretUsage(deps, { actor: actor.value }, id.value, input.data));
  });
  on('secretProbe', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = secretProbeInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid secret probe request', input.error.issues)));
    return respondWith(secretProbeOutputSchema, await probeSecret(deps, { actor: actor.value }, id.value, input.data));
  });
  const releaseDeps = () =>
    deps.releases === undefined
      ? err(internal('Release configuration is not available'))
      : ok({ ...deps, releases: deps.releases, releaseLimits: deps.releaseLimits ?? releaseLimitsFrom({}) });
  const grantTarget = (c: Context): Result<{ profileId: string; credentialId: string }, AppError> => {
    const profileId = pathId(c, 'id');
    if (!profileId.ok) return profileId;
    const credentialId = pathId(c, 'credentialId');
    return credentialId.ok ? ok({ profileId: profileId.value, credentialId: credentialId.value }) : credentialId;
  };
  on('releaseProfilesList', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const release = releaseDeps();
    if (!release.ok) return respond(release);
    return respondWith(releaseProfilesListOutputSchema, await listReleaseProfiles(release.value, { actor: actor.value }));
  });
  on('releaseProfileCreate', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = releaseProfileCreateInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid release profile request', input.error.issues)));
    const release = releaseDeps();
    if (!release.ok) return respond(release);
    return respondWith(releaseProfileChangeOutputSchema, await createReleaseProfile(release.value, { actor: actor.value }, input.data));
  });
  on('releaseProfileGet', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    const release = releaseDeps();
    if (!release.ok) return respond(release);
    return respondWith(releaseProfileGetOutputSchema, await getReleaseProfile(release.value, { actor: actor.value }, id.value));
  });
  on('releaseProfileUpdate', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = releaseProfileUpdateInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid release profile update request', input.error.issues)));
    const release = releaseDeps();
    if (!release.ok) return respond(release);
    return respondWith(releaseProfileChangeOutputSchema, await updateReleaseProfile(release.value, { actor: actor.value }, id.value, input.data));
  });
  on('releaseProfileDelete', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    const release = releaseDeps();
    if (!release.ok) return respond(release);
    return respondWith(releaseProfileChangeOutputSchema, await deleteReleaseProfile(release.value, { actor: actor.value }, id.value));
  });
  on('releaseGrantPut', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const target = grantTarget(c);
    if (!target.ok) return respond(target);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = releaseGrantPutInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid release grant request', input.error.issues)));
    const release = releaseDeps();
    if (!release.ok) return respond(release);
    return respondWith(releaseGrantOutputSchema, await putReleaseGrant(release.value, { actor: actor.value }, target.value, input.data));
  });
  on('releaseGrantDelete', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const target = grantTarget(c);
    if (!target.ok) return respond(target);
    const release = releaseDeps();
    if (!release.ok) return respond(release);
    return respondWith(releaseGrantOutputSchema, await removeReleaseGrant(release.value, { actor: actor.value }, target.value));
  });
  on('releaseGrantEndLease', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const target = grantTarget(c);
    if (!target.ok) return respond(target);
    const release = releaseDeps();
    if (!release.ok) return respond(release);
    return respondWith(releaseGrantOutputSchema, await endReleaseLease(release.value, { actor: actor.value }, target.value));
  });
  const lifecycleDeps = () =>
    deps.releases === undefined
      ? err(internal('Release configuration is not available'))
      : ok({
          ...deps,
          releases: deps.releases,
          releaseEnabled: deps.releaseEnabled === true,
          releaseLifecycle: deps.releaseLifecycle ?? releaseLifecycleLimitsFrom({}),
          releaseLimits: deps.releaseLimits ?? releaseLimitsFrom({}),
        });
  on('releasesList', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const input = releasesListInputSchema.safeParse(c.req.query());
    if (!input.success) return respond(err(validation('Invalid release list request', input.error.issues)));
    const release = lifecycleDeps();
    if (!release.ok) return respond(release);
    return respondWith(releasesListOutputSchema, await listReleases(release.value, { actor: actor.value }, input.data));
  });
  on('releaseGet', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    const release = lifecycleDeps();
    if (!release.ok) return respond(release);
    return respondWith(releaseGetOutputSchema, await getRelease(release.value, { actor: actor.value }, id.value));
  });
  on('releaseApprove', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = releaseApproveInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid release approval request', input.error.issues)));
    const release = lifecycleDeps();
    if (!release.ok) return respond(release);
    return respondWith(releaseDetailOutputSchema, await approveRelease(release.value, { actor: actor.value }, id.value, input.data));
  });
  on('releaseReject', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    const release = lifecycleDeps();
    if (!release.ok) return respond(release);
    return respondWith(releasePublicSchema, await rejectRelease(release.value, { actor: actor.value }, id.value));
  });
  on('releaseCancel', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    const release = lifecycleDeps();
    if (!release.ok) return respond(release);
    return respondWith(releasePublicSchema, await cancelRelease(release.value, { actor: actor.value }, id.value));
  });
  on('registryReleases', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const release = lifecycleDeps();
    if (!release.ok) return respond(release);
    return respondWith(registryReleasesOutputSchema, await grantedReleaseProfiles(release.value, { actor: actor.value }));
  });
  on('releaseRequest', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = releaseRequestInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid release request', input.error.issues)));
    const release = lifecycleDeps();
    if (!release.ok) return respond(release);
    return respondWith(releasePublicSchema, await requestRelease(release.value, { actor: actor.value }, input.data, deps.peerAddress(c) ?? 'unknown'));
  });
  on('releaseCollect', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    const release = lifecycleDeps();
    if (!release.ok) return respond(release);
    return respondWith(releaseCollectOutputSchema, await collectRelease(release.value, { actor: actor.value }, id.value));
  });
  on('releaseReport', async (c) => {
    const actor = await resolveActor(c, deps, dummySecretHash);
    if (!actor.ok) return respondAuth(deps, actor);
    const id = pathId(c, 'id');
    if (!id.ok) return respond(id);
    const body = await jsonBody(c);
    if (!body.ok) return respond(body);
    const input = releaseReportInputSchema.safeParse(body.value);
    if (!input.success) return respond(err(validation('Invalid release report', input.error.issues)));
    const release = lifecycleDeps();
    if (!release.ok) return respond(release);
    return respondWith(releasePublicSchema, await reportRelease(release.value, { actor: actor.value }, id.value, input.data));
  });
  if (role === 'agent') app.notFound(() => respond(err(notFound('No route on this listener'))));
  else app.all('/api/*', (c) =>
    respond(err(notFound(`No API route for ${c.req.method} ${new URL(c.req.url).pathname}`))),
  );

  return app;
};
