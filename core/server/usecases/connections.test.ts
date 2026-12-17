import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import type { NotificationEvent } from '#core/contract/index.js';
import {
  err,
  internal,
  ok,
  providerError,
  reauthRequired,
  type AppError,
  type Credential,
  type ConnectionOperationMeta,
  type Result,
} from '#core/domain/index.js';

import type {
  AuditAppendInput,
  ConnectionAuthPort,
  ConnectionAuthorization,
  ConnectionGrant,
  GoogleConnectionPlaintext,
  NotifierPort,
  PendingConnection,
} from '../ports.js';
import type { ScopeCoverage } from '../scopes.js';
import {
  completeConnection,
  ensureConnectionAccess,
  listConnections,
  reconnectConnection,
  revokeConnection,
  startConnection,
} from './connections.js';

const now = '2026-09-22T08:00:00.000Z';
const connectionId = '00000000-0000-4000-8000-000000000001';
const pendingId = '00000000-0000-4000-8000-000000000002';

const owner = { actor: { kind: 'owner', authId: null } } as const;

const credential: Credential = {
  id: '00000000-0000-4000-8000-0000000000aa',
  name: 'agent',
  connectionId: '00000000-0000-4000-8000-000000000001',
  secretHash: 'scrypt$hash',
  executionMode: 'approval',
  grants: [],
  expiresAt: null,
  rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1_200, googleCallsPerDay: 20_000 },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: '2026-09-22T08:00:00.000Z',
  lastUsedAt: '2026-09-22T08:00:00.000Z',
};

const agent = { actor: { kind: 'agent', credential } } as const;

const meta = (scopes: readonly string[], provider = 'fixture'): ConnectionOperationMeta =>
  ({
    id: 'fixture.write',
    provider,
    version: '1',
    title: 'Fixture',
    scopes,
    input: z.strictObject({}),
    constrainable: [],
    idempotent: true,
    custody: 'google',
    readOnly: false,
    reversible: true,
    undoReversible: true,
    riskClass: 'medium',
  }) satisfies ConnectionOperationMeta;

const connection = (overrides: Partial<GoogleConnectionPlaintext> = {}): GoogleConnectionPlaintext => ({
  id: connectionId,
  label: 'personal',
  accountEmail: 'owner@example.com',
  providers: ['fixture'],
  grantedScopes: ['provider.write'],
  refreshToken: 'refresh-token',
  accessToken: 'access-token',
  accessTokenExpiresAt: null,
  status: 'active',
  createdAt: now,
  lastRefreshedAt: now,
  lastUsedAt: now,
  ...overrides,
});

const authorization: ConnectionAuthorization = {
  authUrl: 'https://accounts.example.test/o/oauth2/v2/auth?state=state-nonce',
  state: 'state-nonce',
  codeVerifier: 'code-verifier',
  redirectPort: 47_123,
};

const grant: ConnectionGrant = {
  accountEmail: 'owner@example.com',
  grantedScopes: ['provider.write', 'https://www.googleapis.com/auth/userinfo.email'],
  refreshToken: 'fresh-refresh',
  accessToken: 'fresh-access',
  accessTokenExpiresAt: '2026-09-22T09:00:00.000Z',
};

interface DepsOptions {
  authorization?: Result<ConnectionAuthorization, AppError>;
  exchange?: Result<ConnectionGrant, AppError>;
  refresh?: Result<{ accessToken: string; accessTokenExpiresAt: string | null }, AppError>;
  revoke?: Result<void, AppError>;
  existing?: GoogleConnectionPlaintext | null;
  scopes?: readonly string[];
  metas?: readonly ConnectionOperationMeta[];
  scopeCoverage?: ScopeCoverage;
  providers?: readonly string[];
  replaceGrantMissing?: boolean;
  nowIso?: string;
}

const deps = (options: DepsOptions = {}) => {
  const events: AuditAppendInput[] = [];
  const pending = new Map<string, PendingConnection>();
  const stored = new Map<string, GoogleConnectionPlaintext>();
  const existing = options.existing ?? null;
  if (existing !== null) stored.set(existing.id, existing);
  const authCalls: string[] = [];
  let mintedIds = 0;

  const connectionAuth: ConnectionAuthPort = {
    createAuthorization: () => {
      authCalls.push('authorize');
      return options.authorization ?? ok(authorization);
    },
    exchangeCode: () => {
      authCalls.push('exchange');
      return Promise.resolve(options.exchange ?? ok(grant));
    },
    refreshAccessToken: () => {
      authCalls.push('refresh');
      return Promise.resolve(options.refresh ?? ok({ accessToken: 'rotated', accessTokenExpiresAt: null }));
    },
    revokeRefreshToken: () => {
      authCalls.push('revoke');
      return Promise.resolve(options.revoke ?? ok(undefined));
    },
  };

  return {
    events,
    pending,
    stored,
    authCalls,
    deps: {
      auditEvents: {
        append: (event: AuditAppendInput) => {
          events.push(event);
          return Promise.resolve({ ...event, seq: events.length, payloadHash: 'p', prevHash: 'v', hash: 'h' });
        },
      },
      clock: { nowIso: () => options.nowIso ?? now },
      connectionAuth,
      connections: {
        create: (input: GoogleConnectionPlaintext) => {
          stored.set(input.id, input);
          return Promise.resolve(input);
        },
        findById: (id: string) => Promise.resolve(stored.get(id) ?? null),
        list: () => Promise.resolve([...stored.values()]),
        findByLabel: (label: string) =>
          Promise.resolve([...stored.values()].find((item) => item.label === label) ?? null),
        replaceGrant: (input: {
          id: string;
          accountEmail: string;
          grantedScopes: readonly string[];
          refreshToken: string;
          accessToken: string;
          accessTokenExpiresAt: string | null;
          reconnectedAt: string;
        }) => {
          const current = stored.get(input.id);
          if (current === undefined || options.replaceGrantMissing === true) return Promise.resolve(null);
          const next: GoogleConnectionPlaintext = {
            ...current,
            accountEmail: input.accountEmail,
            grantedScopes: [...input.grantedScopes],
            refreshToken: input.refreshToken,
            accessToken: input.accessToken,
            accessTokenExpiresAt: input.accessTokenExpiresAt,
            status: 'active',
            lastRefreshedAt: input.reconnectedAt,
          };
          stored.set(input.id, next);
          return Promise.resolve(next);
        },
        storeAccessToken: (input: {
          id: string;
          accessToken: string;
          accessTokenExpiresAt: string | null;
          refreshedAt: string;
        }) => {
          const current = stored.get(input.id);
          if (current === undefined) return Promise.resolve(null);
          const next: GoogleConnectionPlaintext = {
            ...current,
            accessToken: input.accessToken,
            accessTokenExpiresAt: input.accessTokenExpiresAt,
            lastRefreshedAt: input.refreshedAt,
          };
          stored.set(input.id, next);
          return Promise.resolve(next);
        },
        markNeedsReconnect: (id: string) => {
          const current = stored.get(id);
          if (current === undefined) return Promise.resolve(null);
          const next: GoogleConnectionPlaintext = { ...current, status: 'needs_reconnect', accessToken: null };
          stored.set(id, next);
          return Promise.resolve(next);
        },
        revoke: (id: string, revokedAt: string) => {
          const current = stored.get(id);
          if (current === undefined) return Promise.resolve(null);
          const next: GoogleConnectionPlaintext = {
            ...current,
            refreshToken: '',
            accessToken: null,
            accessTokenExpiresAt: null,
            status: 'revoked',
            lastRefreshedAt: revokedAt,
          };
          stored.set(id, next);
          return Promise.resolve(next);
        },
      },
      ids: {
        nextId: () => {
          mintedIds += 1;
          return mintedIds === 1 ? pendingId : `00000000-0000-4000-8000-00000000000${String(mintedIds + 2)}`;
        },
      },
      pendingConnections: {
        put: (entry: PendingConnection) => {
          pending.set(entry.id, entry);
          return Promise.resolve();
        },
        take: (id: string, nowIso: string) => {
          const entry = pending.get(id) ?? null;
          pending.delete(id);
          if (entry === null || Date.parse(entry.expiresAt) <= Date.parse(nowIso)) return Promise.resolve(null);
          return Promise.resolve(entry);
        },
      },
      registry: {
        get: () => null,
        list: () => [],
        listMeta: () => options.metas ?? [meta(options.scopes ?? ['provider.read', 'provider.write'])],
        listOperations: () => [],
      },
      scopeCoverage: options.scopeCoverage ?? { 'provider.write': ['provider.read'] },
    },
  };
};

describe('startConnection', () => {
  it('mints a pending flow holding the verifier and state on the server', async () => {
    const state = deps();

    await expect(startConnection(state.deps, owner, { label: 'personal', providers: ['fixture'] })).resolves.toEqual({
      ok: true,
      value: { pendingId, authUrl: authorization.authUrl, port: authorization.redirectPort },
    });
    expect(state.pending.get(pendingId)).toMatchObject({
      label: 'personal',
      connectionId: null,
      state: authorization.state,
      codeVerifier: authorization.codeVerifier,
      redirectPort: authorization.redirectPort,
      expiresAt: '2026-09-22T08:10:00.000Z',
    });
  });

  it('requests the minimal covering scope set instead of every descriptor scope', async () => {
    const state = deps();
    const requested: string[][] = [];
    state.deps.connectionAuth.createAuthorization = ({ scopes }) => {
      requested.push([...scopes]);
      return ok(authorization);
    };

    await startConnection(state.deps, owner, { label: 'personal', providers: ['fixture'] });

    expect(requested).toEqual([['provider.write']]);
  });

  it('requests scopes only for the selected provider set', async () => {
    const state = deps({
      metas: [
        meta(['https://www.googleapis.com/auth/gmail.modify'], 'gmail'),
        meta(['https://www.googleapis.com/auth/drive.readonly', 'https://www.googleapis.com/auth/drive'], 'drive'),
      ],
      scopeCoverage: { 'https://www.googleapis.com/auth/drive': ['https://www.googleapis.com/auth/drive.readonly'] },
    });
    const requested: string[][] = [];
    state.deps.connectionAuth.createAuthorization = ({ scopes }) => {
      requested.push([...scopes]);
      return ok(authorization);
    };

    await startConnection(state.deps, owner, { label: 'mail', providers: ['gmail'] });
    await startConnection(state.deps, owner, { label: 'files', providers: ['drive'] });

    expect(requested).toEqual([
      ['https://www.googleapis.com/auth/gmail.modify'],
      ['https://www.googleapis.com/auth/drive'],
    ]);
  });

  it('refuses a denied scope before any consent screen is built', async () => {
    const state = deps({ scopes: ['https://mail.google.com/'] });

    await expect(startConnection(state.deps, owner, { label: 'personal', providers: ['fixture'] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    expect(state.authCalls).toEqual([]);
  });

  it('refuses an agent bearer', async () => {
    const state = deps();

    await expect(startConnection(state.deps, agent, { label: 'personal', providers: ['fixture'] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
  });

  it('refuses a label that is already connected and accepts a revoked one', async () => {
    const taken = deps({ existing: connection() });
    await expect(startConnection(taken.deps, owner, { label: 'personal', providers: ['fixture'] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict' },
    });

    const revoked = deps({ existing: connection({ status: 'revoked' }) });
    await expect(startConnection(revoked.deps, owner, { label: 'personal', providers: ['fixture'] })).resolves.toMatchObject({ ok: true });
  });

  it('passes an unconfigured OAuth client through unchanged', async () => {
    const state = deps({ authorization: err(internal('Google OAuth is not configured')) });

    await expect(startConnection(state.deps, owner, { label: 'personal', providers: ['fixture'] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'internal' },
    });
  });
});

describe('completeConnection', () => {
  const start = async (options: DepsOptions = {}) => {
    const state = deps(options);
    const started = await startConnection(state.deps, owner, { label: 'personal', providers: [...(options.providers ?? ['fixture'])] });
    if (!started.ok) throw new Error('start failed');
    return { state, started: started.value };
  };

  it('exchanges the code with the verifier it kept and stores the grant as returned', async () => {
    const { state, started } = await start();

    const completed = await completeConnection(state.deps, owner, started.pendingId, {
      code: 'auth-code',
      state: authorization.state,
    });

    expect(completed).toMatchObject({
      ok: true,
      value: {
        connection: {
          label: 'personal',
          accountEmail: grant.accountEmail,
          grantedScopes: grant.grantedScopes,
          status: 'active',
        },
      },
    });
    expect(JSON.stringify(completed)).not.toContain(grant.refreshToken);
    expect(JSON.stringify(completed)).not.toContain(grant.accessToken);
    expect([...state.stored.values()][0]).toMatchObject({
      refreshToken: grant.refreshToken,
      accessToken: grant.accessToken,
      accessTokenExpiresAt: grant.accessTokenExpiresAt,
    });
    expect(state.events.map((event) => event.action)).toEqual(['connection.created']);
    expect(JSON.stringify(state.events)).not.toContain(grant.refreshToken);
  });

  it('rejects denied scopes returned by consent and consumes the pending flow', async () => {
    const deniedGrant = { ...grant, grantedScopes: [...grant.grantedScopes, 'https://mail.google.com/'] };
    const { state, started } = await start({ exchange: ok(deniedGrant) });

    await expect(
      completeConnection(state.deps, owner, started.pendingId, {
        code: 'auth-code',
        state: authorization.state,
      }),
    ).resolves.toMatchObject({
      ok: false,
      error: {
        code: 'validation',
        details: { denied: ['https://mail.google.com/'] },
      },
    });
    expect(state.stored.size).toBe(0);
    await expect(
      completeConnection(state.deps, owner, started.pendingId, {
        code: 'auth-code',
        state: authorization.state,
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
  });

  it('refuses a granular consent grant that omits a requested provider scope', async () => {
    const { state, started } = await start({
      metas: [meta(['https://www.googleapis.com/auth/drive'], 'drive')],
      providers: ['drive'],
      exchange: ok({ ...grant, grantedScopes: ['https://www.googleapis.com/auth/userinfo.email'] }),
    });

    await expect(
      completeConnection(state.deps, owner, started.pendingId, {
        code: 'auth-code',
        state: authorization.state,
      }),
    ).resolves.toMatchObject({
      ok: false,
      error: {
        code: 'validation',
        details: { reason: 'scopes_not_granted', missing: [{ provider: 'drive', scope: 'https://www.googleapis.com/auth/drive' }] },
      },
    });
  });

  it('ignores denied registry scopes when checking a returned consent grant', async () => {
    const state = deps({
      metas: [meta(['https://mail.google.com/'], 'gmail')],
      exchange: ok({ ...grant, grantedScopes: ['https://www.googleapis.com/auth/userinfo.email'] }),
    });
    state.pending.set(pendingId, {
      id: pendingId,
      label: 'personal',
      providers: ['gmail'],
      connectionId: null,
      state: authorization.state,
      codeVerifier: authorization.codeVerifier,
      redirectPort: authorization.redirectPort,
      expiresAt: '2026-09-22T08:05:00.000Z',
    });

    await expect(
      completeConnection(state.deps, owner, pendingId, {
        code: 'auth-code',
        state: authorization.state,
      }),
    ).resolves.toMatchObject({ ok: true });
  });

  it('refuses a state nonce that does not match the one the server minted', async () => {
    const { state, started } = await start();

    await expect(
      completeConnection(state.deps, owner, started.pendingId, { code: 'auth-code', state: 'forged' }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(state.authCalls).toEqual(['authorize']);
  });

  it('consumes the pending flow exactly once', async () => {
    const { state, started } = await start();
    const input = { code: 'auth-code', state: authorization.state };

    await expect(completeConnection(state.deps, owner, started.pendingId, input)).resolves.toMatchObject({ ok: true });
    await expect(completeConnection(state.deps, owner, started.pendingId, input)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
  });

  it('refuses an expired pending flow', async () => {
    const { state, started } = await start();
    state.deps.clock.nowIso = () => '2026-09-22T09:00:00.000Z';

    await expect(
      completeConnection(state.deps, owner, started.pendingId, { code: 'auth-code', state: authorization.state }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
  });

  it('passes a provider failure through without inventing a connection', async () => {
    const { state, started } = await start({ exchange: err(providerError('Google rejected the authorization code')) });

    await expect(
      completeConnection(state.deps, owner, started.pendingId, { code: 'auth-code', state: authorization.state }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'provider_error' } });
    expect(state.stored.size).toBe(0);
    expect(state.events).toEqual([]);
  });

  it('refuses an agent bearer', async () => {
    const { state, started } = await start();

    await expect(
      completeConnection(state.deps, agent, started.pendingId, { code: 'auth-code', state: authorization.state }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'forbidden' } });
  });
});

describe('reconnectConnection', () => {
  it('restores a dead connection through the same pair without changing its id', async () => {
    const state = deps({ existing: connection({ status: 'needs_reconnect', accessToken: null }) });

    const started = await reconnectConnection(state.deps, owner, connectionId);
    if (!started.ok) throw new Error('reconnect start failed');
    expect(state.pending.get(started.value.pendingId)).toMatchObject({ connectionId, label: 'personal' });

    const completed = await completeConnection(state.deps, owner, started.value.pendingId, {
      code: 'auth-code',
      state: authorization.state,
    });

    expect(completed).toMatchObject({
      ok: true,
      value: { connection: { id: connectionId, status: 'active', accountEmail: grant.accountEmail } },
    });
    expect(state.stored.get(connectionId)).toMatchObject({ refreshToken: grant.refreshToken });
    expect(state.events.map((event) => event.action)).toEqual(['connection.reconnected']);
  });

  it('refuses an unknown connection', async () => {
    const state = deps();

    await expect(reconnectConnection(state.deps, owner, connectionId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('refuses an agent bearer', async () => {
    const state = deps({ existing: connection() });

    await expect(reconnectConnection(state.deps, agent, connectionId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
  });

  it('refuses a grant from another Google account and leaves the dead connection untouched', async () => {
    const state = deps({
      existing: connection({ status: 'needs_reconnect', accessToken: null }),
      exchange: ok({ ...grant, accountEmail: 'other@example.com' }),
    });
    const started = await reconnectConnection(state.deps, owner, connectionId);
    if (!started.ok) throw new Error('reconnect start failed');

    await expect(
      completeConnection(state.deps, owner, started.value.pendingId, {
        code: 'auth-code',
        state: authorization.state,
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(state.stored.get(connectionId)).toMatchObject({
      accountEmail: 'owner@example.com',
      refreshToken: 'refresh-token',
      status: 'needs_reconnect',
    });
    expect(state.events).toEqual([]);
  });

  it('accepts the same account under a different spelling', async () => {
    const state = deps({
      existing: connection({ status: 'needs_reconnect', accessToken: null }),
      exchange: ok({ ...grant, accountEmail: 'Owner@Example.com' }),
    });
    const started = await reconnectConnection(state.deps, owner, connectionId);
    if (!started.ok) throw new Error('reconnect start failed');

    await expect(
      completeConnection(state.deps, owner, started.value.pendingId, {
        code: 'auth-code',
        state: authorization.state,
      }),
    ).resolves.toMatchObject({ ok: true, value: { connection: { id: connectionId, status: 'active' } } });
  });

  it('refuses to revive a revoked connection', async () => {
    const state = deps({ existing: connection({ status: 'revoked' }) });
    const started = await reconnectConnection(state.deps, owner, connectionId);
    if (!started.ok) throw new Error('reconnect start failed');

    await expect(
      completeConnection(state.deps, owner, started.value.pendingId, {
        code: 'auth-code',
        state: authorization.state,
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'conflict' } });
    expect(state.stored.get(connectionId)).toMatchObject({ status: 'revoked', refreshToken: 'refresh-token' });
  });

  it('reports a connection deleted between the start and the callback', async () => {
    const state = deps({ existing: connection(), replaceGrantMissing: true });
    const started = await reconnectConnection(state.deps, owner, connectionId);
    if (!started.ok) throw new Error('reconnect start failed');

    await expect(
      completeConnection(state.deps, owner, started.value.pendingId, {
        code: 'auth-code',
        state: authorization.state,
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });

    const dropped = deps({ existing: connection() });
    const startedAgain = await reconnectConnection(dropped.deps, owner, connectionId);
    if (!startedAgain.ok) throw new Error('reconnect start failed');
    dropped.stored.delete(connectionId);

    await expect(
      completeConnection(dropped.deps, owner, startedAgain.value.pendingId, {
        code: 'auth-code',
        state: authorization.state,
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
  });
});

describe('listConnections', () => {
  it('lists public connection fields for the owner', async () => {
    const state = deps({ existing: connection() });

    await expect(listConnections(state.deps, owner)).resolves.toEqual({
      ok: true,
      value: [
        {
          id: connectionId,
          label: 'personal',
          accountEmail: 'owner@example.com',
          providers: ['fixture'],
          grantedScopes: ['provider.write'],
          status: 'active',
          createdAt: now,
          lastRefreshedAt: now,
          lastUsedAt: now,
        },
      ],
    });
  });

  it('refuses an agent bearer', async () => {
    const state = deps({ existing: connection() });

    await expect(listConnections(state.deps, agent)).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
  });
});

describe('revokeConnection', () => {
  it('revokes the refresh token and clears stored token material', async () => {
    const state = deps({ existing: connection() });

    await expect(revokeConnection(state.deps, owner, connectionId)).resolves.toMatchObject({
      ok: true,
      value: { connection: { id: connectionId, status: 'revoked' } },
    });
    expect(state.authCalls).toContain('revoke');
    expect(state.events.map((event) => [event.action, event.callKind])).toEqual([
      ['google.call', 'revoke'],
      ['connection.revoked', null],
    ]);
    expect(state.events[0]).toMatchObject({
      subject: { connectionId },
      payload: { request: { method: 'oauth2.token.revoke' }, response: { revoked: true } },
    });
    expect(state.events[1]).toMatchObject({ actor: { kind: 'owner' }, subject: { connectionId } });
    expect(JSON.stringify(state.events)).not.toContain('refresh-token');
    expect(state.stored.get(connectionId)).toMatchObject({
      status: 'revoked',
      refreshToken: '',
      accessToken: null,
      accessTokenExpiresAt: null,
      lastRefreshedAt: now,
    });
  });

  it('does not call Google again for an already revoked connection', async () => {
    const state = deps({ existing: connection({ status: 'revoked', refreshToken: '' }) });

    await expect(revokeConnection(state.deps, owner, connectionId)).resolves.toMatchObject({
      ok: true,
      value: { connection: { status: 'revoked' } },
    });
    expect(state.authCalls).toEqual([]);
    expect(state.events.map((event) => event.action)).toEqual(['connection.revoked']);
  });

  it('reports authorization, missing row and provider failures without clearing state', async () => {
    const agentState = deps({ existing: connection() });
    await expect(revokeConnection(agentState.deps, agent, connectionId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });

    const missing = deps();
    await expect(revokeConnection(missing.deps, owner, connectionId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const failing = deps({
      existing: connection(),
      revoke: err(providerError('Google refused to revoke the refresh token')),
    });
    await expect(revokeConnection(failing.deps, owner, connectionId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });
    expect(failing.stored.get(connectionId)).toMatchObject({ status: 'active', refreshToken: 'refresh-token' });
    expect(failing.events).toMatchObject([
      {
        action: 'google.call',
        callKind: 'revoke',
        payload: { response: { error: { code: 'provider_error', message: 'Google refused to revoke the refresh token' } } },
      },
    ]);
  });

  it('reports a connection deleted after Google revocation', async () => {
    const state = deps({ existing: connection() });
    state.deps.connectionAuth.revokeRefreshToken = () => {
      state.stored.delete(connectionId);
      return Promise.resolve(ok(undefined));
    };

    await expect(revokeConnection(state.deps, owner, connectionId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });
});

describe('ensureConnectionAccess', () => {
  it('reports an unknown connection', async () => {
    const state = deps();

    await expect(ensureConnectionAccess(state.deps, connectionId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('refuses a connection that already needs reconnecting', async () => {
    const state = deps({ existing: connection({ status: 'needs_reconnect' }) });

    await expect(ensureConnectionAccess(state.deps, connectionId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'reauth_required' },
    });
    expect(state.authCalls).toEqual([]);
  });

  it('leaves a live access token alone', async () => {
    const state = deps({ existing: connection({ accessTokenExpiresAt: '2026-09-22T09:00:00.000Z' }) });

    await expect(ensureConnectionAccess(state.deps, connectionId)).resolves.toEqual({
      ok: true,
      value: { accessToken: 'access-token' },
    });
    expect(state.authCalls).toEqual([]);
  });

  it('refreshes an access token inside the expiry skew and stores the new one', async () => {
    const state = deps({ existing: connection({ accessTokenExpiresAt: '2026-09-22T08:00:30.000Z' }) });

    await expect(ensureConnectionAccess(state.deps, connectionId)).resolves.toEqual({
      ok: true,
      value: { accessToken: 'rotated' },
    });
    expect(state.authCalls).toEqual(['refresh']);
    expect(state.stored.get(connectionId)).toMatchObject({ accessToken: 'rotated', lastRefreshedAt: now });
  });

  it('refreshes when no access token was ever cached', async () => {
    const state = deps({ existing: connection({ accessToken: null }) });

    await expect(ensureConnectionAccess(state.deps, connectionId)).resolves.toEqual({
      ok: true,
      value: { accessToken: 'rotated' },
    });
    expect(state.authCalls).toEqual(['refresh']);
  });

  it('audits every token refresh as a provider call and never logs the token', async () => {
    const state = deps({ existing: connection({ accessToken: null }) });

    await ensureConnectionAccess(state.deps, connectionId);

    const refreshes = state.events.filter((event) => event.action === 'google.call');
    expect(refreshes).toHaveLength(1);
    expect(refreshes[0]).toMatchObject({
      action: 'google.call',
      callKind: 'refresh',
      actor: { kind: 'system' },
      subject: { connectionId },
      payload: { request: { method: 'oauth2.token.refresh' }, response: { expiresAt: null } },
    });
    expect(JSON.stringify(refreshes)).not.toContain('rotated');
  });

  it('audits a refusal to refresh without the refresh token', async () => {
    const state = deps({
      existing: connection({ accessToken: null }),
      refresh: err(providerError('Google refused to refresh the access token', { status: 503 })),
    });

    await ensureConnectionAccess(state.deps, connectionId);

    expect(state.events.filter((event) => event.action === 'google.call')[0]).toMatchObject({
      callKind: 'refresh',
      payload: { response: { error: { code: 'provider_error' } } },
    });
    expect(JSON.stringify(state.events)).not.toContain('refresh-token');
  });

  it('flips the connection to needs_reconnect when the refresh token is dead', async () => {
    const state = deps({
      existing: connection({ accessToken: null }),
      refresh: err(reauthRequired('Google refused the refresh token')),
    });
    const events: NotificationEvent[] = [];
    const notifier: NotifierPort = {
      enabled: true,
      enqueue: (event) => {
        events.push(event);
        return Promise.resolve(null);
      },
      lastDeliveryFailed: () => Promise.resolve(false),
    };

    await expect(ensureConnectionAccess({ ...state.deps, notifier }, connectionId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'reauth_required' },
    });
    expect(state.stored.get(connectionId)).toMatchObject({ status: 'needs_reconnect' });
    expect(events).toEqual([{ event: 'connection.needs_reconnect', connectionId }]);
  });

  it('keeps the connection active when the refresh failed for a transient reason', async () => {
    const state = deps({
      existing: connection({ accessToken: null }),
      refresh: err(providerError('Google refused to refresh the access token', { status: 503 })),
    });

    await expect(ensureConnectionAccess(state.deps, connectionId)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });
    expect(state.stored.get(connectionId)).toMatchObject({ status: 'active' });
  });
});
