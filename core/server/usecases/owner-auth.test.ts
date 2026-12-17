import { describe, expect, it } from 'vitest';

import type { AuditAppendInput, OwnerInitialiseResult } from '../ports.js';
import {
  auditOwnerAuthFailure,
  createOwnerSession,
  initialiseOwner,
  listOwnerSessions,
  ownerSetupCode,
  revokeAllOwnerSessions,
  revokeCurrentOwnerSession,
  rotateOwnerToken,
  type OwnerAuthDeps,
} from './owner-auth.js';

const now = '2026-09-22T08:00:00.000Z';
const tokenId = '00000000-0000-4000-8000-000000000101';
const auditId = '00000000-0000-4000-8000-000000000102';
const secret = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const setupCode = ownerSetupCode(secret);

const deps = (result: OwnerInitialiseResult): OwnerAuthDeps & { audit: AuditAppendInput[] } => {
  const audit: AuditAppendInput[] = [];
  const ids = [tokenId, auditId];
  let index = 0;
  return {
    audit,
    ownerAuth: {
      hasActiveToken: () => Promise.resolve(false),
      findActiveTokenById: () => Promise.resolve(null),
      findSessionByHash: () => Promise.resolve(null),
      listActiveSessions: () => Promise.resolve([]),
      createSession: (input) => Promise.resolve(input.session),
      touchSession: () => Promise.resolve(null),
      revokeSession: () => Promise.resolve(null),
      revokeAllSessions: () => Promise.resolve(0),
      replaceSetupCode: () => Promise.resolve(),
      initialise: (input) => {
        audit.push(input.auditEvent);
        return Promise.resolve(result.ok ? { ok: true, token: input.token } : result);
      },
      rotate: () => Promise.resolve({ ok: false, reason: 'not_initialised' }),
      reset: () => Promise.resolve(),
    },
    auditEvents: {
      append: (event) => {
        audit.push(event);
        return Promise.resolve({ ...event, seq: audit.length, payloadHash: 'payload', prevHash: 'prev', hash: 'hash' });
      },
      findById: () => Promise.resolve(null),
      findBySeq: () => Promise.resolve(null),
      list: () => Promise.resolve([]),
      verifyChain: () => Promise.resolve({ ok: true, value: { seq: 0, hash: 'head' } }),
    },
    hasher: { sha256Hex: (input) => `sha:${input}` },
    secretHasher: {
      generateSecret: () => secret,
      hashSecret: (value) => `hash:${value}`,
      verifySecret: (value, hash) => hash === `hash:${value}`,
    },
    ids: { nextId: () => ids[index++] ?? '00000000-0000-4000-8000-000000000199' },
    clock: { nowIso: () => now },
  };
};

describe('owner auth use-cases', () => {
  it('initialises an owner token and stores only hashes in the repository input', async () => {
    const state = deps({
      ok: true,
      token: { id: tokenId, tokenHash: 'token-hash', createdAt: now, lastUsedAt: null, revokedAt: null },
    });

    await expect(initialiseOwner(state, { setupCode })).resolves.toEqual({
      ok: true,
      value: { ownerToken: `ztabo_${tokenId}_${secret}` },
    });
    expect(state.audit).toMatchObject([{ action: 'owner.initialised', payload: { tokenId } }]);
  });

  it('refuses malformed setup codes before touching the repository', async () => {
    const state = deps({ ok: false, reason: 'invalid_setup_code' });

    await expect(initialiseOwner(state, { setupCode: 'not-a-setup-code' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'unauthorized' },
    });
    expect(state.audit).toEqual([]);
  });

  it('maps repository init outcomes to conflict or unauthorized', async () => {
    await expect(
      initialiseOwner(deps({ ok: false, reason: 'already_initialised' }), { setupCode }),
    ).resolves.toMatchObject({
      ok: false,
      error: {
        code: 'conflict',
        details: {
          reason: 'already_initialised',
          remedy: 'use the existing owner token file; ztab owner rotate replaces a leaked token, pnpm run owner:reset (server stopped) recovers a lost one',
        },
      },
    });

    await expect(
      initialiseOwner(deps({ ok: false, reason: 'invalid_setup_code' }), { setupCode }),
    ).resolves.toMatchObject({
      ok: false,
      error: {
        code: 'unauthorized',
        details: { reason: 'invalid_setup_code', remedy: 'use the setup code from the setup-code file the bridge wrote at its latest boot' },
      },
    });
  });

  it('audits owner authentication failures without the presented secret', async () => {
    const state = deps({ ok: false, reason: 'invalid_setup_code' });

    await auditOwnerAuthFailure(state, { peer: '127.0.0.1', reason: 'invalid_setup_code' });

    expect(state.audit).toEqual([
      {
        id: tokenId,
        at: now,
        actor: { kind: 'system' },
        action: 'owner.auth_failed',
        subject: {},
        callKind: null,
        payload: { peer: '127.0.0.1', reason: 'invalid_setup_code' },
      },
    ]);
    expect(JSON.stringify(state.audit)).not.toContain(setupCode);
  });

  it('creates a hashed browser session and audits only ids', async () => {
    const state = deps({ ok: false, reason: 'invalid_setup_code' });
    const created: unknown[] = [];
    const ids = [tokenId, auditId];
    let idIndex = 0;
    state.ids = { nextId: () => ids[idIndex++] ?? '00000000-0000-4000-8000-000000000199' };
    state.ownerAuth = {
      ...state.ownerAuth,
      findActiveTokenById: () =>
        Promise.resolve({ id: tokenId, tokenHash: `sha:${secret}`, createdAt: now, lastUsedAt: null, revokedAt: null }),
      createSession: (input) => {
        created.push(input);
        state.audit.push(input.auditEvent);
        return Promise.resolve(input.session);
      },
    };

    await expect(
      createOwnerSession(state, { ownerToken: `ztabo_${tokenId}_${secret}` }, { peer: '127.0.0.1', idleMinutes: 30, absoluteHours: 12 }),
    ).resolves.toEqual({
      ok: true,
      value: {
        sessionId: secret,
        output: {
          sessionExpiresAt: '2026-09-22T08:30:00.000Z',
          idleExpiresAt: '2026-09-22T08:30:00.000Z',
          absoluteExpiresAt: '2026-09-22T20:00:00.000Z',
        },
      },
    });
    expect(created).toHaveLength(1);
    expect(created[0]).toMatchObject({ activeSessionLimit: 10 });
    expect(JSON.stringify(created)).toContain(`sha:${secret}`);
    expect(JSON.stringify(state.audit)).not.toContain(`ztabo_${tokenId}_${secret}`);
  });

  it('rejects invalid owner tokens before creating a browser session', async () => {
    const state = deps({ ok: false, reason: 'invalid_setup_code' });
    const calls: string[] = [];
    state.ownerAuth = {
      ...state.ownerAuth,
      findActiveTokenById: (id) => {
        calls.push(id);
        return Promise.resolve(null);
      },
      createSession: (input) => {
        calls.push(input.session.id);
        return Promise.resolve(input.session);
      },
    };

    await expect(
      createOwnerSession(
        state,
        { ownerToken: `ztabo_${tokenId}_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb` },
        { peer: '127.0.0.1', idleMinutes: 30, absoluteHours: 12 },
      ),
    ).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
    expect(calls).toEqual([tokenId]);
  });

  it('rejects malformed owner tokens before reading active tokens', async () => {
    const state = deps({ ok: false, reason: 'invalid_setup_code' });
    const calls: string[] = [];
    state.ownerAuth = {
      ...state.ownerAuth,
      findActiveTokenById: (id) => {
        calls.push(id);
        return Promise.resolve(null);
      },
    };

    await expect(
      createOwnerSession(state, { ownerToken: 'not-a-token' }, { peer: '127.0.0.1', idleMinutes: 30, absoluteHours: 12 }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
    expect(calls).toEqual([]);
  });

  it('rejects owner session creation when the stored hash differs', async () => {
    const state = deps({ ok: false, reason: 'invalid_setup_code' });
    state.ownerAuth = {
      ...state.ownerAuth,
      findActiveTokenById: () =>
        Promise.resolve({ id: tokenId, tokenHash: 'short', createdAt: now, lastUsedAt: null, revokedAt: null }),
    };

    await expect(
      createOwnerSession(state, { ownerToken: `ztabo_${tokenId}_${secret}` }, { peer: '127.0.0.1', idleMinutes: 30, absoluteHours: 12 }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
  });

  it('uses the absolute timeout when it expires before the idle timeout', async () => {
    const state = deps({ ok: false, reason: 'invalid_setup_code' });
    state.ownerAuth = {
      ...state.ownerAuth,
      findActiveTokenById: () =>
        Promise.resolve({ id: tokenId, tokenHash: `sha:${secret}`, createdAt: now, lastUsedAt: null, revokedAt: null }),
    };

    await expect(
      createOwnerSession(state, { ownerToken: `ztabo_${tokenId}_${secret}` }, { peer: '127.0.0.1', idleMinutes: 180, absoluteHours: 1 }),
    ).resolves.toMatchObject({
      ok: true,
      value: {
        output: {
          sessionExpiresAt: '2026-09-22T09:00:00.000Z',
          idleExpiresAt: '2026-09-22T11:00:00.000Z',
          absoluteExpiresAt: '2026-09-22T09:00:00.000Z',
        },
      },
    });
  });

  it('revokes the current owner session', async () => {
    const state = deps({ ok: false, reason: 'invalid_setup_code' });
    state.ownerAuth = {
      ...state.ownerAuth,
      revokeSession: (input) => {
        state.audit.push(input.auditEvent);
        return Promise.resolve({
          id: input.id,
          sessionHash: 'hash',
          ownerTokenId: tokenId,
          createdAt: now,
          lastSeenAt: now,
          idleExpiresAt: now,
          absoluteExpiresAt: now,
          revokedAt: input.revokedAt,
          peer: '127.0.0.1',
        });
      },
    };

    await expect(
      revokeCurrentOwnerSession(state, {
        actor: { kind: 'owner', authId: '00000000-0000-4000-8000-000000000103' },
        sessionId: '00000000-0000-4000-8000-000000000103',
      }),
    ).resolves.toEqual({ ok: true, value: { revoked: true } });
    expect(state.audit).toMatchObject([{ action: 'owner.session_revoked' }]);
  });

  it('reports no-op current session revocation as not revoked', async () => {
    const state = deps({ ok: false, reason: 'invalid_setup_code' });

    await expect(
      revokeCurrentOwnerSession(state, {
        actor: { kind: 'owner', authId: '00000000-0000-4000-8000-000000000103' },
        sessionId: '00000000-0000-4000-8000-000000000103',
      }),
    ).resolves.toEqual({ ok: true, value: { revoked: false } });
  });

  it('rejects current session revocation without a session-authenticated owner', async () => {
    const state = deps({ ok: false, reason: 'invalid_setup_code' });

    await expect(
      revokeCurrentOwnerSession(state, {
        actor: { kind: 'owner', authId: null },
        sessionId: '00000000-0000-4000-8000-000000000103',
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
    await expect(
      revokeCurrentOwnerSession(state, {
        actor: { kind: 'owner', authId: '00000000-0000-4000-8000-000000000103' },
        sessionId: null,
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
  });

  it('lists active sessions without exposing session hashes', async () => {
    const state = deps({ ok: false, reason: 'invalid_setup_code' });
    state.ownerAuth = {
      ...state.ownerAuth,
      listActiveSessions: () =>
        Promise.resolve([
          {
            id: '00000000-0000-4000-8000-000000000103',
            sessionHash: `sha:${secret}`,
            ownerTokenId: tokenId,
            createdAt: now,
            lastSeenAt: now,
            idleExpiresAt: '2026-09-22T08:30:00.000Z',
            absoluteExpiresAt: '2026-09-22T20:00:00.000Z',
            revokedAt: null,
            peer: '127.0.0.1',
          },
        ]),
    };

    await expect(listOwnerSessions(state, { actor: { kind: 'owner', authId: '00000000-0000-4000-8000-000000000103' } })).resolves.toEqual({
      ok: true,
      value: {
        sessions: [
          {
            idPrefix: '00000000',
            createdAt: now,
            lastSeenAt: now,
            idleExpiresAt: '2026-09-22T08:30:00.000Z',
            absoluteExpiresAt: '2026-09-22T20:00:00.000Z',
            peer: '127.0.0.1',
            current: true,
          },
        ],
      },
    });
  });

  it('revokes all owner sessions with a session-revoked audit event', async () => {
    const state = deps({ ok: false, reason: 'invalid_setup_code' });
    state.ownerAuth = {
      ...state.ownerAuth,
      revokeAllSessions: (input) => {
        state.audit.push(input.auditEvent);
        return Promise.resolve(3);
      },
    };

    await expect(revokeAllOwnerSessions(state, { actor: { kind: 'owner', authId: tokenId } })).resolves.toEqual({
      ok: true,
      value: { revoked: 3 },
    });
    expect(state.audit).toMatchObject([{ action: 'owner.session_revoked', payload: { scope: 'all' } }]);
  });

  it('rotates the owner token without exposing the old or new secret in audit payloads', async () => {
    const state = deps({ ok: false, reason: 'invalid_setup_code' });
    const ids = ['00000000-0000-4000-8000-000000000201', '00000000-0000-4000-8000-000000000202'];
    let idIndex = 0;
    state.ids = { nextId: () => ids[idIndex++] ?? '00000000-0000-4000-8000-000000000299' };
    state.ownerAuth = {
      ...state.ownerAuth,
      rotate: (input) => {
        state.audit.push(input.auditEvent);
        return Promise.resolve({ ok: true, token: input.token });
      },
    };

    await expect(rotateOwnerToken(state, { actor: { kind: 'owner', authId: tokenId } })).resolves.toEqual({
      ok: true,
      value: { ownerToken: `ztabo_00000000-0000-4000-8000-000000000201_${secret}` },
    });
    expect(state.audit).toMatchObject([{ action: 'owner.token_rotated', payload: { newTokenId: '00000000-0000-4000-8000-000000000201' } }]);
    expect(JSON.stringify(state.audit)).not.toContain(secret);
  });

  it('maps rotation before initialisation to conflict', async () => {
    const state = deps({ ok: false, reason: 'invalid_setup_code' });

    await expect(rotateOwnerToken(state, { actor: { kind: 'owner', authId: tokenId } })).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict', details: { reason: 'owner_not_initialised' } },
    });
  });
});
