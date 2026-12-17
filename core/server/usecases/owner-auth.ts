import type {
  OwnerInitInput,
  OwnerInitOutput,
  OwnerSessionCreateInput,
  OwnerSessionCreateOutput,
  OwnerSessionDeleteOutput,
  OwnerSessionsListOutput,
  OwnerSessionsRevokeAllOutput,
  OwnerTokenRotateOutput,
} from '#core/contract/index.js';
import {
  appError,
  conflict,
  err,
  ok,
  ownerSetupCodeValueSchema,
  ownerTokenValueSchema,
  OWNER_SETUP_CODE_PREFIX,
  OWNER_TOKEN_PREFIX,
  splitPrefixedToken,
  type AppError,
  type Actor,
  type OwnerSession,
  type Result,
  unauthorized,
} from '#core/domain/index.js';

import type { AuditAppendInput, Clock, HasherPort, IdGenerator, LedgerRepositories, SecretHasherPort } from '../ports.js';

export interface OwnerAuthDeps {
  ownerAuth: LedgerRepositories['ownerAuth'];
  auditEvents: LedgerRepositories['auditEvents'];
  hasher: HasherPort;
  secretHasher: SecretHasherPort;
  ids: IdGenerator;
  clock: Clock;
}

const ownerToken = (id: string, secret: string): string => `${OWNER_TOKEN_PREFIX}${id}_${secret}`;

export const ownerSetupCode = (secret: string): string => `${OWNER_SETUP_CODE_PREFIX}${secret}`;

const datePlus = (nowIso: string, amount: number, unit: 'minutes' | 'hours'): string => {
  const multiplier = unit === 'minutes' ? 60_000 : 3_600_000;
  return new Date(Date.parse(nowIso) + amount * multiplier).toISOString();
};

const earliest = (left: string, right: string): string =>
  Date.parse(left) <= Date.parse(right) ? left : right;

const equalHash = (left: string, right: string): boolean => {
  if (left.length !== right.length) return false;
  let mismatch = 0;
  for (let index = 0; index < left.length; index += 1) {
    mismatch |= left.charCodeAt(index) ^ right.charCodeAt(index);
  }
  return mismatch === 0;
};

const setupCodeHash = (deps: Pick<OwnerAuthDeps, 'hasher'>, setupCode: string): Result<string, AppError> => {
  const parsed = ownerSetupCodeValueSchema.safeParse(setupCode);
  return parsed.success ? ok(deps.hasher.sha256Hex(parsed.data)) : err(invalidSetupCode());
};

const invalidSetupCode = (): AppError =>
  unauthorized('Authentication required', {
    reason: 'invalid_setup_code',
    remedy: 'use the setup code from the setup-code file the bridge wrote at its latest boot',
  });

export const auditOwnerAuthFailure = async (
  deps: Pick<OwnerAuthDeps, 'auditEvents' | 'ids' | 'clock'>,
  input: { peer: string; reason: string; limit?: number },
): Promise<void> => {
  await deps.auditEvents.append({
    id: deps.ids.nextId(),
    at: deps.clock.nowIso(),
    actor: { kind: 'system' },
    action: 'owner.auth_failed',
    subject: {},
    callKind: null,
    payload: input,
  });
};

export const initialiseOwner = async (
  deps: OwnerAuthDeps,
  input: OwnerInitInput,
): Promise<Result<OwnerInitOutput, AppError>> => {
  const codeHash = setupCodeHash(deps, input.setupCode);
  if (!codeHash.ok) return codeHash;
  const now = deps.clock.nowIso();
  const tokenId = deps.ids.nextId();
  const tokenSecret = deps.secretHasher.generateSecret();
  const token = {
    id: tokenId,
    tokenHash: deps.hasher.sha256Hex(tokenSecret),
    createdAt: now,
    lastUsedAt: null,
    revokedAt: null,
  };
  const auditEvent: AuditAppendInput = {
    id: deps.ids.nextId(),
    at: now,
    actor: { kind: 'system' },
    action: 'owner.initialised',
    subject: {},
    callKind: null,
    payload: { tokenId },
  };
  const initialised = await deps.ownerAuth.initialise({
    codeHash: codeHash.value,
    token,
    consumedAt: now,
    auditEvent,
  });
  if (initialised.ok) return ok({ ownerToken: ownerToken(tokenId, tokenSecret) });
  if (initialised.reason === 'already_initialised') {
    return err(
      conflict('Owner token is already initialised', {
        reason: 'already_initialised',
        remedy: 'use the existing owner token file; ztab owner rotate replaces a leaked token, pnpm run owner:reset (server stopped) recovers a lost one',
      }),
    );
  }
  return err(invalidSetupCode());
};

export const createOwnerSession = async (
  deps: OwnerAuthDeps,
  input: OwnerSessionCreateInput,
  options: { peer: string; idleMinutes: number; absoluteHours: number },
): Promise<Result<{ output: OwnerSessionCreateOutput; sessionId: string }, AppError>> => {
  const parsed = ownerTokenValueSchema.safeParse(input.ownerToken);
  if (!parsed.success) return err(unauthorized());
  const { id: tokenId, secret: tokenSecret } = splitPrefixedToken(parsed.data, OWNER_TOKEN_PREFIX);
  const token = await deps.ownerAuth.findActiveTokenById(tokenId);
  const tokenHash = deps.hasher.sha256Hex(tokenSecret);
  if (token === null || !equalHash(token.tokenHash, tokenHash)) return err(unauthorized());
  const now = deps.clock.nowIso();
  const sessionId = deps.secretHasher.generateSecret();
  const idleExpiresAt = datePlus(now, options.idleMinutes, 'minutes');
  const absoluteExpiresAt = datePlus(now, options.absoluteHours, 'hours');
  const session: OwnerSession = {
    id: deps.ids.nextId(),
    sessionHash: deps.hasher.sha256Hex(sessionId),
    ownerTokenId: token.id,
    createdAt: now,
    lastSeenAt: now,
    idleExpiresAt,
    absoluteExpiresAt,
    revokedAt: null,
    peer: options.peer,
  };
  const auditEvent: AuditAppendInput = {
    id: deps.ids.nextId(),
    at: now,
    actor: { kind: 'owner', authId: token.id },
    action: 'owner.session_created',
    subject: {},
    callKind: null,
    payload: { sessionId: session.id, ownerTokenId: token.id, peer: options.peer },
  };
  await deps.ownerAuth.createSession({ session, auditEvent, activeSessionLimit: 10 });
  return ok({
    sessionId,
    output: {
      sessionExpiresAt: earliest(idleExpiresAt, absoluteExpiresAt),
      idleExpiresAt,
      absoluteExpiresAt,
    },
  });
};

export const revokeCurrentOwnerSession = async (
  deps: OwnerAuthDeps,
  input: { actor: Extract<Actor, { kind: 'owner' }>; sessionId: string | null },
): Promise<Result<OwnerSessionDeleteOutput, AppError>> => {
  if (input.actor.authId === null || input.sessionId === null) return err(unauthorized());
  const now = deps.clock.nowIso();
  const auditEvent: AuditAppendInput = {
    id: deps.ids.nextId(),
    at: now,
    actor: input.actor,
    action: 'owner.session_revoked',
    subject: {},
    callKind: null,
    payload: { sessionId: input.sessionId },
  };
  const revoked = await deps.ownerAuth.revokeSession({ id: input.sessionId, revokedAt: now, auditEvent });
  return ok({ revoked: revoked !== null });
};

const sessionIdPrefix = (id: string): string => id.slice(0, 8);

export const listOwnerSessions = async (
  deps: OwnerAuthDeps,
  input: { actor: Extract<Actor, { kind: 'owner' }> },
): Promise<Result<OwnerSessionsListOutput, AppError>> => {
  const sessions = await deps.ownerAuth.listActiveSessions();
  return ok({
    sessions: sessions.map((session) => ({
      idPrefix: sessionIdPrefix(session.id),
      createdAt: session.createdAt,
      lastSeenAt: session.lastSeenAt,
      idleExpiresAt: session.idleExpiresAt,
      absoluteExpiresAt: session.absoluteExpiresAt,
      peer: session.peer,
      current: input.actor.authId === session.id,
    })),
  });
};

export const revokeAllOwnerSessions = async (
  deps: OwnerAuthDeps,
  input: { actor: Extract<Actor, { kind: 'owner' }> },
): Promise<Result<OwnerSessionsRevokeAllOutput, AppError>> => {
  const now = deps.clock.nowIso();
  const auditEvent: AuditAppendInput = {
    id: deps.ids.nextId(),
    at: now,
    actor: input.actor,
    action: 'owner.session_revoked',
    subject: {},
    callKind: null,
    payload: { scope: 'all' },
  };
  return ok({ revoked: await deps.ownerAuth.revokeAllSessions({ revokedAt: now, auditEvent }) });
};

export const rotateOwnerToken = async (
  deps: OwnerAuthDeps,
  input: { actor: Extract<Actor, { kind: 'owner' }> },
): Promise<Result<OwnerTokenRotateOutput, AppError>> => {
  const now = deps.clock.nowIso();
  const tokenId = deps.ids.nextId();
  const tokenSecret = deps.secretHasher.generateSecret();
  const token = {
    id: tokenId,
    tokenHash: deps.hasher.sha256Hex(tokenSecret),
    createdAt: now,
    lastUsedAt: null,
    revokedAt: null,
  };
  const auditEvent: AuditAppendInput = {
    id: deps.ids.nextId(),
    at: now,
    actor: input.actor,
    action: 'owner.token_rotated',
    subject: {},
    callKind: null,
    payload: { newTokenId: tokenId },
  };
  const rotated = await deps.ownerAuth.rotate({ token, revokedAt: now, auditEvent });
  if (!rotated.ok) return err(appError('conflict', 'Owner token is not initialised', { reason: 'owner_not_initialised' }));
  return ok({ ownerToken: ownerToken(tokenId, tokenSecret) });
};
