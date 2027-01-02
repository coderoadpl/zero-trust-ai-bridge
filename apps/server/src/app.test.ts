import { once } from 'node:events';
import { readFile, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { sql } from 'drizzle-orm';
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { createAesGcmEncryptor } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import { createDb, type DbHandle } from '#adapters/db/client.js';
import { createInProcessEventBus } from '#adapters/events/in-process.js';
import { createFakeGoogleAuth } from '#adapters/google/fake/oauth.js';
import { createInMemoryPendingConnections } from '#adapters/google/pending-connections.js';
import { re2PatternEngine } from '#adapters/regex/re2js.js';
import { API_ROUTE_DOCS, API_ROUTES } from '#core/contract/index.js';
import { eventStreamLimitsFrom, serverEnvSchema, SERVER_ENV_KEYS } from '#core/server/config.js';
import { CAPABILITY_MATRIX, err, internal, notFound, ok, rateLimited, type Credential, type ConnectionOperationMeta, type OwnerSession, type OwnerToken, type Project } from '#core/domain/index.js';
import type { GlobalRateLimitPort, GoogleConnectionPlaintext, ConnectionOperationDescriptor, OperationRecordPlaintext } from '#core/server/index.js';

import { buildApp } from './app.js';
import type { AppDeps } from './composition.js';
import { createBridgeListener } from './listener.node.js';

const deps: AppDeps = {
  health: { pingDatabase: () => Promise.resolve(true) },
  auditEvents: {
    append: () => Promise.reject(new Error('append is not used by this route')),
    findById: () => Promise.resolve(null),
    findBySeq: () => Promise.resolve(null),
    list: () => Promise.resolve([]),
    verifyChain: () => Promise.resolve(ok({ seq: 1, hash: 'audit-head' })),
  },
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
    initialise: () => Promise.resolve({ ok: false, reason: 'invalid_setup_code' }),
    rotate: () => Promise.resolve({ ok: false, reason: 'not_initialised' }),
    reset: () => Promise.resolve(),
  },
  credentials: {
    create: () => Promise.reject(new Error('create is not used by this route')),
    findById: () => Promise.resolve(null),
    list: () => Promise.resolve([]),
    revoke: () => Promise.resolve(null),
  },
  connections: {
    create: (connection) => Promise.resolve(connection),
    findById: () => Promise.resolve(null),
    list: () => Promise.resolve([]),
    findByLabel: () => Promise.resolve(null),
    replaceGrant: () => Promise.resolve(null),
    storeAccessToken: () => Promise.resolve(null),
    markNeedsReconnect: () => Promise.resolve(null),
    revoke: () => Promise.resolve(null),
  },
  projects: {
    create: () => Promise.reject(new Error('project create is not used by this route')),
    findById: () => Promise.resolve(null),
    list: () => Promise.resolve([]),
    listByCredentialId: () => Promise.resolve([]),
    withExecutionLock: async <Output,>(_projectId: string, run: () => Promise<Output>) => ({ ok: true, value: await run() }) as const,
    freezeAndSubmit: () => Promise.resolve({ ok: false, reason: 'not_found' } as const),
    approveItems: () => Promise.resolve({ ok: false, reason: 'not_found' } as const),
    updateExecutionStatus: () => Promise.resolve(null),
    reject: () => Promise.resolve({ ok: false, reason: 'not_found' } as const),
    cancel: () => Promise.resolve({ ok: false, reason: 'not_found' } as const),
    sweepExpired: () => Promise.resolve({ projects: 0, operations: 0 }),
  },
  operationRecords: {
    create: () => Promise.reject(new Error('operation create is not used by this route')),
    createProposed: () => Promise.reject(new Error('operation proposal is not used by this route')),
    findById: () => Promise.resolve(null),
    findByProjectIdAndClientRef: () => Promise.resolve(null),
    listByProjectId: () => Promise.resolve([]),
    listExecuting: () => Promise.resolve([]),
    listPending: () => Promise.resolve([]),
    storePreview: () => Promise.resolve(null),
    storeResultPreview: () => Promise.resolve(null),
    startExecution: () => Promise.resolve({ ok: false, reason: 'not_found' } as const),
    finishExecution: () => Promise.resolve(null),
    failBeforeExecution: () => Promise.resolve(null),
    interruptExecuting: () => Promise.resolve([]),
    startUndo: () => Promise.resolve({ ok: false, reason: 'not_found' } as const),
    finishUndo: () => Promise.resolve({ ok: false, reason: 'not_found' } as const),
  },
  approvals: {
    create: () => Promise.reject(new Error('approval create is not used by this route')),
    findById: () => Promise.resolve(null),
    findByOperationRecordId: () => Promise.resolve(null),
  },
  secrets: {
    createPool: () => Promise.reject(new Error('secret pools are not used by these routes')),
    deletePool: () => Promise.reject(new Error('secret pools are not used by these routes')),
    listPools: () => Promise.resolve([]),
    findPoolById: () => Promise.resolve(null),
    findPoolByName: () => Promise.resolve(null),
    list: () => Promise.resolve([]),
    findById: () => Promise.resolve(null),
    findByName: () => Promise.resolve(null),
    create: () => Promise.reject(new Error('secrets are not used by these routes')),
    updateConfig: () => Promise.reject(new Error('secrets are not used by these routes')),
    rotate: () => Promise.resolve(err(notFound('Secret not found'))),
    rollback: () => Promise.resolve(err(notFound('Secret not found'))),
    revoke: () => Promise.resolve(err(notFound('Secret not found'))),
    destroyExpiredVersions: () => Promise.resolve([]),
    markUsed: () => Promise.reject(new Error('secrets are not used by these routes')),
  },
  releases: {
    setReleaseMode: () => Promise.reject(new Error('release modes are not used by these routes')),
    listProfiles: () => Promise.resolve([]),
    findProfile: () => Promise.resolve(null),
    recentReleases: () => Promise.resolve([]),
    credentialGrants: () => Promise.resolve([]),
    createProfile: () => Promise.resolve(err(notFound('Secret not found'))),
    changeProfile: () => Promise.resolve(err(notFound('Release profile not found'))),
    deleteProfile: () => Promise.resolve(err(notFound('Release profile not found'))),
    putGrant: () => Promise.resolve(err(notFound('Release profile not found'))),
    removeGrant: () => Promise.resolve(err(notFound('Release profile not found'))),
    endLease: () => Promise.resolve(err(notFound('Release profile not found'))),
    listReleases: () => Promise.resolve([]),
    findRelease: () => Promise.resolve(null),
    grantedProfiles: () => Promise.resolve([]),
    request: () => Promise.resolve(err(notFound('Release profile not found'))),
    approve: () => Promise.resolve(err(notFound('Release not found'))),
    close: () => Promise.resolve(err(notFound('Release not found'))),
    collect: () => Promise.resolve(err(notFound('Release not found'))),
    report: () => Promise.resolve(err(notFound('Release not found'))),
    sweepReleases: () => Promise.resolve({ expired: 0, collectExpired: 0, leasesEnded: 0 }),
    countCollectOverdue: () => Promise.resolve(0),
    endCredentialLeases: () => Promise.resolve(0),
  },
  egress: {
    send: () => Promise.reject(new Error('egress is not used by these routes')),
  },
  secretProbe: {
    probe: () => Promise.reject(new Error('the secret probe is not used by these routes')),
  },
  maintenance: {
    countEncryptedBlobs: () => Promise.resolve({
      googleConnectionRefreshTokens: 0,
      googleConnectionAccessTokens: 0,
      operationInputs: 0,
      operationPreStates: 0,
      operationPreviews: 0,
      operationResultPreviews: 0,
      operationResults: 0,
      auditPayloads: 0,
      secretValues: 0,
      total: 0,
    }),
    rotateEncryptedBlobs: () => Promise.resolve({
      googleConnectionRefreshTokens: 0,
      googleConnectionAccessTokens: 0,
      operationInputs: 0,
      operationPreStates: 0,
      operationPreviews: 0,
      operationResultPreviews: 0,
      operationResults: 0,
      auditPayloads: 0,
      secretValues: 0,
      total: 0,
    }),
    sweepRetention: () => Promise.resolve({ records: 0, inputs: 0, preStates: 0, results: 0 }),
  },
  keyRotation: {
    rotate: () =>
      Promise.resolve(
        ok({
          dryRun: true,
          kid: 'kid',
          counts: {
            googleConnectionRefreshTokens: 0,
            googleConnectionAccessTokens: 0,
            operationInputs: 0,
            operationPreStates: 0,
            operationPreviews: 0,
            operationResultPreviews: 0,
            operationResults: 0,
            auditPayloads: 0,
            secretValues: 0,
            total: 0,
          },
        }),
      ),
  },
  registry: { get: () => null, list: () => [], listMeta: () => [], listOperations: () => [] },
  patternEngine: re2PatternEngine,
  connectionAuth: createFakeGoogleAuth({ redirectPort: 47_001 }),
  pendingConnections: createInMemoryPendingConnections(),
  providerProbe: { probe: () => Promise.resolve(err(notFound('No probe is defined for this operation'))) },
  scopeCoverage: {},
  hasher: { sha256Hex: (input: string) => input },
  secretHasher: {
    generateSecret: () => 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    hashSecret: (secret: string) => `hash:${secret}`,
    verifySecret: (secret: string, secretHash: string) => secretHash === `hash:${secret}`,
  },
  rateLimits: {
    consumeInboundRequest: () => Promise.resolve(ok(undefined)),
    peekInboundBucket: () => Promise.resolve(ok(undefined)),
    checkOutboundCall: () => Promise.resolve(ok(undefined)),
  },
  globalRateLimits: { consume: () => Promise.resolve(ok(undefined)) },
  tokenSupplier: {
    withProviderClient: (_provider, _connectionId, useClient) => useClient({}),
  },
  ids: { nextId: () => '123e4567-e89b-42d3-a456-426614174000' },
  clock: { nowIso: () => '2026-09-22T08:00:00.000Z' },
  attestation: { version: '0.1.0', sha: 'local' },
  auditHead: { seq: 1, hash: 'audit-head' },
  backups: {
    create: () => Promise.resolve(err(notFound('No backup port is defined for this test'))),
    list: () => Promise.resolve(ok({ backups: [] })),
  },
  executorQueue: { enqueueProject: () => Promise.resolve(ok(undefined)) },
  eventBus: createInProcessEventBus(),
  eventsEnabled: true,
  eventStreamLimits: eventStreamLimitsFrom({}),
  timer: { every: () => ({ cancel: () => undefined }) },
  killSwitch: 'off',
  auditAnchorFile: undefined,
  auditAnchorParentDir: undefined,
  backupDir: undefined,
  codeRoot: '/tmp/ztab-code',
  currentMasterKeyKid: () => 'kid',
  dbPath: '/tmp/ztab-data',
  doctorFs: {
    pathFacts: () => Promise.resolve({ exists: false, mode: null, uid: null, stDev: null, mtimeIso: null, kind: null }),
    readText: () => Promise.resolve(null),
    newestBackupManifest: () => Promise.resolve(null),
  },
  oauthClientConfigured: false,
  notificationSecretFile: undefined,
  notificationWebhookUrl: undefined,
  notifier: { enabled: false, enqueue: () => Promise.resolve(null), lastDeliveryFailed: () => Promise.resolve(false) },
  oauthAppStatus: 'testing',
  approvalTtlMinutes: 60,
  ledgerRetentionDays: 0,
  sweepIntervalSeconds: undefined,
  secretMaxGraceSeconds: 168 * 3600,
  secretDefaultRateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
  maxAttempts: 3,
  previewTtlMinutes: 15,
  projectTtlHours: 72,
  globalRequestsPerMinute: 3000,
  globalOwnerRequestsPerMinute: 120,
  allowedHosts: ['127.0.0.1', 'localhost', '::1'],
  allowedOrigins: ['http://127.0.0.1:47310', 'http://localhost:47310', 'http://[::1]:47310'],
  maxBatchItems: 1000,
  maxBodyBytes: 1_048_576,
  ownerAllowRemote: false,
  ownerPeerAllowlist: ['127.0.0.0/8', '::1/128'],
  failedAuthPerMinute: 20,
  sessionIdleMinutes: 30,
  sessionAbsoluteHours: 12,
  publicOrigin: undefined,
  publicBasePath: '',
  providerAdapters: { gmail: 'real', drive: 'real', http: 'real' } as const,
  ownerAuthStatus: 'not_initialised',
  ownerSetupCodeFile: '/tmp/ztab-owner-setup-code',
  serverUid: 501,
  peerAddress: () => '127.0.0.1',
  secretHealth: () => Promise.resolve({ insecureTransportRules: 0, queryPlacements: 0, overdueGraceVersions: 0, autoPolicyUsable: [] }),
  tlsEnvironment: { rejectUnauthorizedDisabled: false, extraCaCertsSet: false },
  close: () => Promise.resolve(),
};

const jsonType = { 'content-type': 'application/json' };
const connectionStartEnvelopeSchema = z.object({
  ok: z.literal(true),
  data: z.object({ pendingId: z.string(), authUrl: z.string(), port: z.number() }),
});
const token = 'ztab_00000000-0000-4000-8000-000000000002_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
const ownerToken = 'ztabo_00000000-0000-4000-8000-000000000102_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
const ownerHeaders = { authorization: `Bearer ${ownerToken}` };
const sessionId = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
const sessionHeaders = { cookie: `ztab_session=${sessionId}` };
const now = '2026-09-22T08:00:00.000Z';

const credential: Credential = {
  id: '00000000-0000-4000-8000-000000000002',
  name: 'agent',
  connectionId: '00000000-0000-4000-8000-000000000001',
  secretHash: 'hash:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12',
  executionMode: 'approval',
  grants: [{ operationId: 'gmail.messages.list', constraints: {} }],
  expiresAt: null,
  rateLimit: {
    requestsPerMinute: 600,
    googleCallsPerMinute: 1200,
    googleCallsPerDay: 20000,
  },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: now,
  lastUsedAt: now,
};

const connection: GoogleConnectionPlaintext = {
  id: '00000000-0000-4000-8000-000000000001',
  label: 'personal',
  accountEmail: 'owner@example.com',
  providers: ['gmail'],
  grantedScopes: ['gmail.modify'],
  refreshToken: 'refresh-token',
  accessToken: 'access-token',
  accessTokenExpiresAt: null,
  status: 'active',
  createdAt: now,
  lastRefreshedAt: now,
  lastUsedAt: now,
};

const activeOwnerToken = {
  id: '00000000-0000-4000-8000-000000000102',
  tokenHash: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12',
  createdAt: now,
  lastUsedAt: null,
  revokedAt: null,
};

const activeOwnerSession: OwnerSession = {
  id: '00000000-0000-4000-8000-000000000222',
  sessionHash: sessionId,
  ownerTokenId: activeOwnerToken.id,
  createdAt: '2026-09-22T07:00:00.000Z',
  lastSeenAt: now,
  idleExpiresAt: '2026-09-22T08:30:00.000Z',
  absoluteExpiresAt: '2026-09-22T20:00:00.000Z',
  revokedAt: null,
  peer: '127.0.0.1',
};

const ownerAuthRepository = (input: { ownerTokenActive?: boolean; session?: OwnerSession | null } = {}) => ({
  ...deps.ownerAuth,
  findActiveTokenById: (id: string) =>
    Promise.resolve((input.ownerTokenActive ?? true) && id === activeOwnerToken.id ? activeOwnerToken : null),
  findSessionByHash: (hash: string) => Promise.resolve(hash === sessionId ? (input.session ?? activeOwnerSession) : null),
  listActiveSessions: () => Promise.resolve(input.session === null ? [] : [input.session ?? activeOwnerSession]),
  revokeAllSessions: () => Promise.resolve(1),
  rotate: (rotateInput: Parameters<AppDeps['ownerAuth']['rotate']>[0]) =>
    Promise.resolve({ ok: true, token: rotateInput.token } satisfies Awaited<ReturnType<AppDeps['ownerAuth']['rotate']>>),
});

const ownerReadyDeps = (overrides: Partial<AppDeps> = {}): AppDeps => ({
  ...deps,
  ownerAuthStatus: 'initialised',
  ownerAuth: ownerAuthRepository(),
  ...overrides,
});

const messagesListMeta = {
  id: 'gmail.messages.list',
  provider: 'gmail',
  version: '1',
  title: 'List messages',
  scopes: ['gmail.readonly'],
  input: z.strictObject({
    q: z.string().optional(),
    labelIds: z.string().array().optional(),
    includeSpamTrash: z.boolean().optional(),
  }),
  constrainable: [
    { path: 'q', absenceWidens: true, absenceWidening: 'an input omitting q lists the whole mailbox' },
    { path: 'labelIds', absenceWidens: true, absenceWidening: 'an input omitting labelIds can search every label' },
    {
      path: 'includeSpamTrash',
      absenceWidens: true,
      absenceWidening: 'an input omitting includeSpamTrash uses the provider default',
    },
  ],
  idempotent: true,
  custody: 'google',
  readOnly: true,
  riskClass: 'low',
} satisfies ConnectionOperationMeta;

const messagesGetMeta = {
  id: 'gmail.messages.get',
  provider: 'gmail',
  version: '1',
  title: 'Get message',
  scopes: ['gmail.readonly'],
  input: z.strictObject({ id: z.string(), format: z.enum(['full', 'metadata']).optional() }),
  constrainable: [
    { path: 'id' },
    {
      path: 'format',
      absenceWidens: true,
      absenceWidening: 'an input omitting format returns the provider default representation',
    },
  ],
  idempotent: true,
  custody: 'google',
  readOnly: true,
  riskClass: 'low',
} satisfies ConnectionOperationMeta;

const descriptor = (meta: ConnectionOperationMeta): ConnectionOperationDescriptor => ({
  meta,
  handlers: {
    resourceSelector: () => [],
    execute: () => Promise.resolve(ok({})),
    preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
  },
});

const warningRegistry = {
  get: (id: string) => {
    if (id === messagesListMeta.id) return descriptor(messagesListMeta);
    if (id === messagesGetMeta.id) return descriptor(messagesGetMeta);
    return null;
  },
  list: () => [descriptor(messagesListMeta), descriptor(messagesGetMeta)],
  listMeta: () => [messagesListMeta, messagesGetMeta],
  listOperations: () => [],
};

const serverSourceFiles = async (dir: string): Promise<readonly string[]> => {
  const entries = await readdir(dir, { withFileTypes: true });
  const nested = await Promise.all(
    entries.map(async (entry) => {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) return serverSourceFiles(path);
      return entry.isFile() && entry.name.endsWith('.ts') && !entry.name.endsWith('.test.ts') ? [path] : [];
    }),
  );
  return nested.flat();
};

describe('createBridgeListener', () => {
  it('serves encoded static assets for GET and HEAD, rejects POST and OPTIONS, and falls back for percent-bearing names', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'ztab-static-files-'));
    const started: ReturnType<typeof createBridgeListener>[] = [];
    try {
      const server = createBridgeListener(deps, 'combined', directory);
      started.push(server);
      const asset = 'export const asset = "ordinary";';
      const percentAsset = 'export const asset = "percent";';
      const fallback = '<html>SPA fallback</html>';
      await writeFile(join(directory, 'a b.js'), asset);
      await writeFile(join(directory, 'c%d.js'), percentAsset);
      await writeFile(join(directory, 'index.html'), fallback);
      server.listen(0, '127.0.0.1');
      await once(server, 'listening');
      const address = server.address();
      if (address === null || typeof address === 'string') throw new Error('Expected a TCP listener');
      const origin = `http://127.0.0.1:${String(address.port)}`;
      const get = await fetch(`${origin}/a%20b.js`);
      expect(get.status).toBe(200);
      expect(get.headers.get('content-type')).toContain('javascript');
      await expect(get.text()).resolves.toBe(asset);
      const head = await fetch(`${origin}/a%20b.js`, { method: 'HEAD' });
      expect(head.status).toBe(200);
      expect(head.headers.get('content-type')).toBe(get.headers.get('content-type'));
      expect(head.headers.get('content-length')).toBe(String(Buffer.byteLength(asset)));
      await expect(head.text()).resolves.toBe('');
      for (const method of ['POST', 'OPTIONS']) {
        const response = await fetch(`${origin}/a%20b.js`, { method });
        expect(response.status, method).toBe(404);
        const body = await response.text();
        expect(body, method).not.toContain(asset);
        expect(body, method).not.toContain(fallback);
      }
      const percent = await fetch(`${origin}/c%25d.js`);
      expect(percent.status).toBe(200);
      await expect(percent.text()).resolves.toBe(fallback);
    } finally {
      try {
        for (const listener of started) {
          if (!listener.listening) continue;
          await new Promise<void>((resolve, reject) => {
            listener.close((error) => { if (error === undefined) resolve(); else reject(error); });
            if ('closeAllConnections' in listener) listener.closeAllConnections();
          });
        }
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }
  });
});

describe('buildApp', () => {
  it('limits public health to operational attestations', async () => {
    const response = await buildApp(deps, 'agent').request('/api/health');
    await expect(response.json()).resolves.toEqual({ ok: true, data: {
      sha: 'local', brokerSha: null, migrationsHead: null, database: 'up', broker: 'down', lastVerifiedBackupAt: null,
    } });
  });

  it('serves owner health as an authenticated envelope', async () => {
    const response = await buildApp(ownerReadyDeps()).request('/api/owner/health', { headers: ownerHeaders });

    await expect(response.json()).resolves.toEqual({
      ok: true,
      data: {
        status: 'ok',
        database: 'up',
        ownerAllowRemote: false,
        ownerPeerAllowlist: ['127.0.0.0/8', '::1/128'],
        auditAnchor: 'off',
        killSwitch: 'off',
        retentionDays: 0,
        sweepIntervalSeconds: null,
        warnings: ['ZTAB_AUDIT_ANCHOR_FILE is off: the chain head lives only among the rows it protects'],
        providerAdapter: 'real',
        providerAdapters: { gmail: 'real', drive: 'real', http: 'real' },
        ownerAuth: 'initialised',
        globalLimiter: 'shared',
        version: '0.1.0',
        sha: 'local',
      },
    });
  });

  it('reports remote-owner health warnings', async () => {
    const response = await buildApp(ownerReadyDeps({ ownerAllowRemote: true })).request('/api/owner/health', { headers: ownerHeaders });

    await expect(response.json()).resolves.toMatchObject({
      ok: true,
      data: {
        ownerAllowRemote: true,
        warnings: [
          'ZTAB_OWNER_ALLOW_REMOTE=true: owner routes are reachable from peers in 127.0.0.0/8,::1/128',
          'ZTAB_AUDIT_ANCHOR_FILE is off: the chain head lives only among the rows it protects',
        ],
        auditAnchor: 'off',
      },
    });
  });

  it('mounts exactly the contract route set', () => {
    const honoRouteSchema = z.object({ method: z.string(), path: z.string() });
    const key = (route: { method: string; path: string }): string => `${route.method} ${route.path}`;
    const mounted = buildApp(deps).routes.map((route) => honoRouteSchema.parse(route)).filter((route) => route.method !== 'ALL');
    const expected = Object.values(API_ROUTES).map(key).sort();
    const actual = mounted.map(key).sort();

    expect(actual).toEqual(expected);
    expect(new Set(actual).size).toBe(actual.length);
    expect(new Set(API_ROUTE_DOCS.map((doc) => doc.route)).size).toBe(Object.keys(API_ROUTES).length);
  });

  it('answers exactly the documented production agent API routes', async () => {
    const document = await readFile(new URL('../../../docs/threat-model.md', import.meta.url), 'utf8');
    const section = /^### Agent listener route inventory\n([\s\S]*?)(?=^#{2,3} )/mu.exec(document)?.[1];
    expect(section, 'threat model §15 route inventory').toBeDefined();
    const listed = [...(section ?? '').matchAll(/^\| \x60([A-Z]+)\x60 \| \x60(\/[^\x60]+)\x60 \|$/gmu)]
      .map(([, method, path]) => `${method} ${path}`);
    expect(listed).not.toHaveLength(0);
    const app = buildApp(deps, 'agent');
    expect(app.routes.filter(({ method }) => method === 'ALL').map(({ path }) => path)).toEqual([
      '/*', '/*',
      '/api/*', '/api/*', '/api/*', '/api/*',
      '/api/read', '/api/projects', '/api/projects/:id/operations', '/api/projects/:id/submit',
    ]);
    const key = ({ method, path }: { method: string; path: string }) => `${method} ${path}`;
    const mounted = app.routes.filter(({ method }) => method !== 'ALL').map(key);
    expect([...mounted].sort()).toEqual([...listed].sort());
    expect(new Set(listed).size).toBe(listed.length);
    const routes = Object.values(API_ROUTES);
    expect(routes.map(key)).toEqual(expect.arrayContaining(listed));
    const errorEnvelope = z.object({ ok: z.literal(false), error: z.object({ code: z.string(), message: z.string() }) });
    for (const path of ['/api/route-inventory-absent', '/route-inventory-absent']) {
      const response = await app.request(path);
      expect(response.status, path).toBe(404);
      expect(errorEnvelope.parse(await response.json()).error, path).toEqual({ code: 'not_found', message: 'No route on this listener' });
    }
    for (const route of routes) {
      const path = route.path.replace(/:[A-Za-z]+/gu, '00000000-0000-4000-8000-000000000001');
      const response = await app.request(path, { method: route.method });
      const parsed = errorEnvelope.safeParse(await response.json());
      const message = parsed.success ? parsed.data.error.message : '';
      if (listed.includes(key(route))) {
        expect(message, key(route)).not.toBe('No route on this listener');
        expect(message, key(route)).not.toMatch(/^No API route for /u);
      } else {
        expect(response.status, key(route)).toBe(404);
        expect(parsed.success ? parsed.data.error : null, key(route)).toEqual({ code: 'not_found', message: 'No route on this listener' });
      }
    }
  });

  it('authenticates and authorises both event streams before answering events_disabled with ZTAB_EVENTS=false', async () => {
    const app = buildApp(
      ownerReadyDeps({ eventsEnabled: false, credentials: { ...deps.credentials, findById: (id) => Promise.resolve(id === credential.id ? credential : null) } }),
    );
    const answer = async (path: string, headers: Record<string, string>) => {
      const response = await app.request(path, { headers });
      const body = z.looseObject({ ok: z.boolean(), error: z.looseObject({ code: z.string(), details: z.unknown().optional() }).optional() }).parse(await response.json());
      return [response.status, body.error?.code, body.error?.details];
    };
    const agentHeaders = { authorization: `Bearer ${token}` };
    const disabled = { reason: 'events_disabled' };

    expect(await answer(API_ROUTES.agentEvents.path, agentHeaders)).toEqual([404, 'not_found', disabled]);
    expect(await answer(API_ROUTES.ownerEvents.path, ownerHeaders)).toEqual([404, 'not_found', disabled]);
    expect((await answer(API_ROUTES.agentEvents.path, ownerHeaders)).slice(0, 2)).toEqual([403, 'forbidden']);
    expect((await answer(API_ROUTES.ownerEvents.path, agentHeaders)).slice(0, 2)).toEqual([403, 'forbidden']);
    expect((await answer(API_ROUTES.agentEvents.path, {})).slice(0, 2)).toEqual([401, 'unauthorized']);
    expect((await answer(API_ROUTES.ownerEvents.path, {})).slice(0, 2)).toEqual([401, 'unauthorized']);
  });

  it('initialises the owner token once through the setup code route', async () => {
    const app = buildApp({
      ...deps,
      ids: {
        nextId: (() => {
          const ids = ['00000000-0000-4000-8000-000000000101', '00000000-0000-4000-8000-000000000102'];
          let index = 0;
          return () => ids[index++] ?? '00000000-0000-4000-8000-000000000199';
        })(),
      },
      ownerAuth: {
        ...deps.ownerAuth,
        initialise: (input) =>
          Promise.resolve(input.codeHash === 'ztabs_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
            ? { ok: true, token: input.token }
            : { ok: false, reason: 'invalid_setup_code' }),
      },
    });

    const response = await app.request('/api/owner/init', {
      method: 'POST',
      headers: jsonType,
      body: JSON.stringify({ setupCode: 'ztabs_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }),
    });

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toEqual({
      ok: true,
      data: {
        ownerToken: 'ztabo_00000000-0000-4000-8000-000000000101_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      },
    });
  });

  it('covers owner init replay, wrong code, disallowed peer and owner-bucket throttling', async () => {
    const replay = await buildApp({
      ...deps,
      ownerAuth: {
        ...deps.ownerAuth,
        initialise: () => Promise.resolve({ ok: false, reason: 'already_initialised' }),
      },
    }).request('/api/owner/init', {
      method: 'POST',
      headers: jsonType,
      body: JSON.stringify({ setupCode: 'ztabs_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }),
    });

    expect(replay.status).toBe(409);
    await expect(replay.json()).resolves.toMatchObject({ ok: false, error: { code: 'conflict' } });

    const failures: string[] = [];
    const wrong = await buildApp({
      ...deps,
      auditEvents: {
        ...deps.auditEvents,
        append: (event) => {
          failures.push(event.action);
          return Promise.resolve({ ...event, seq: 1, payloadHash: 'payload', prevHash: 'prev', hash: 'hash' });
        },
      },
      rateLimits: {
        ...deps.rateLimits,
        peekFailedOwnerAuthentication: () => Promise.resolve(ok(undefined)),
        consumeFailedOwnerAuthentication: () => Promise.resolve(ok(undefined)),
      },
    }).request('/api/owner/init', {
      method: 'POST',
      headers: jsonType,
      body: JSON.stringify({ setupCode: 'ztabs_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' }),
    });

    expect(wrong.status).toBe(401);
    expect(failures).toEqual(['owner.auth_failed']);

    const disallowed = await buildApp({ ...deps, peerAddress: () => '203.0.113.10' }).request('/api/owner/init', {
      method: 'POST',
      headers: jsonType,
      body: JSON.stringify({ setupCode: 'ztabs_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }),
    });

    expect(disallowed.status).toBe(403);
    await expect(disallowed.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden', details: { reason: 'owner_peer_denied' } },
    });

    const throttled = await buildApp({
      ...deps,
      rateLimits: {
        ...deps.rateLimits,
        peekFailedOwnerAuthentication: () =>
          Promise.resolve({
            ok: false,
            error: { code: 'rate_limited', message: 'Rate limit exceeded', details: { bucket: 'failed_auth_owner_peer' } },
          }),
      },
    }).request('/api/owner/init', {
      method: 'POST',
      headers: jsonType,
      body: JSON.stringify({ setupCode: 'ztabs_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' }),
    });

    expect(throttled.status).toBe(429);
    await expect(throttled.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'rate_limited', details: { bucket: 'failed_auth_owner_peer' } },
    });

    const fallbackLimiter = await buildApp({
      ...deps,
      auditEvents: {
        ...deps.auditEvents,
        append: (event) =>
          Promise.resolve({ ...event, seq: 1, payloadHash: 'payload', prevHash: 'prev', hash: 'hash' }),
      },
    }).request('/api/owner/init', {
      method: 'POST',
      headers: jsonType,
      body: JSON.stringify({ setupCode: 'ztabs_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' }),
    });

    expect(fallbackLimiter.status).toBe(401);

    const remoteDenied = await buildApp({
      ...deps,
      ownerAllowRemote: true,
      ownerPeerAllowlist: ['203.0.113.0/24'],
      peerAddress: () => '198.51.100.7',
    }).request('/api/owner/init', {
      method: 'POST',
      headers: jsonType,
      body: JSON.stringify({ setupCode: 'ztabs_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }),
    });

    expect(remoteDenied.status).toBe(403);
    await expect(remoteDenied.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden', details: { reason: 'owner_peer_denied' } },
    });

    const remoteAllowed = await buildApp({
      ...deps,
      ownerAllowRemote: true,
      ownerPeerAllowlist: ['198.51.100.0/24'],
      peerAddress: () => '198.51.100.7',
      ownerAuth: {
        ...deps.ownerAuth,
        initialise: (input) => Promise.resolve({ ok: true, token: input.token }),
      },
    }).request('/api/owner/init', {
      method: 'POST',
      headers: jsonType,
      body: JSON.stringify({ setupCode: 'ztabs_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }),
    });

    expect(remoteAllowed.status).toBe(200);
  });

  it('returns the owner token when setup-code removal fails after owner init', async () => {
    const setupCodeFile = await mkdtemp(join(tmpdir(), 'ztab-owner-init-unlink-'));
    const localDeps: AppDeps = {
      ...deps,
      ownerSetupCodeFile: setupCodeFile,
      ownerAuth: {
        ...deps.ownerAuth,
        initialise: (input: Parameters<AppDeps['ownerAuth']['initialise']>[0]) => Promise.resolve({ ok: true, token: input.token } as const),
      },
    };
    const write = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    try {
      const response = await buildApp(localDeps).request('/api/owner/init', {
        method: 'POST',
        headers: jsonType,
        body: JSON.stringify({ setupCode: 'ztabs_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }),
      });

      expect(response.status).toBe(200);
      const envelope = z.object({ ok: z.literal(true), data: z.object({ ownerToken: z.string().regex(/^ztabo_/u) }) }).parse(await response.json());
      expect(envelope.data.ownerToken).toMatch(/^ztabo_/u);
      expect(localDeps.ownerAuthStatus).toBe('initialised');
      expect(JSON.parse(String(write.mock.calls[0]?.[0]))).toMatchObject({
        level: 'warn',
        event: 'owner.setup_code_remove_failed',
      });
    } finally {
      write.mockRestore();
      await rm(setupCodeFile, { recursive: true, force: true });
    }
  });

  it('serves liveness without touching the database', async () => {
    const response = await buildApp({
      ...deps,
      health: {
        pingDatabase: () => Promise.reject(new Error('the database must not be touched')),
      },
    }).request('/api/health/live');

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toEqual({
      ok: true,
      data: { status: 'ok', version: '0.1.0', sha: 'local' },
    });
  });

  it('uses 500 for failed readiness', async () => {
    const response = await buildApp({
      ...deps,
      health: { pingDatabase: () => Promise.resolve(false) },
    }).request('/api/health/ready');

    expect(response.status).toBe(500);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'internal' },
    });
  });

  it('never caches an API response and sends the security baseline', async () => {
    const response = await buildApp(deps).request('/api/health');

    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(response.headers.get('x-content-type-options')).toBe('nosniff');
    expect(response.headers.get('x-frame-options')).toBe('DENY');
    expect(response.headers.get('content-security-policy')).toContain("script-src 'self'");
    expect(response.headers.get('content-security-policy')).toContain("default-src 'self'");
    expect(response.headers.get('content-security-policy')).toContain("form-action 'self'");
    expect(response.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    expect(response.headers.get('strict-transport-security')).toBeNull();
    expect(response.headers.get('referrer-policy')).toBe('strict-origin-when-cross-origin');
    expect(response.headers.get('access-control-allow-origin')).toBeNull();

    const https = await buildApp({ ...deps, publicOrigin: 'https://bridge.example.test' }).request('/api/health');
    expect(https.headers.get('strict-transport-security')).toContain('max-age=');
  });

  it('marks both owner peer denial variants with a contract detail reason', async () => {
    const loopback = await buildApp(ownerReadyDeps({ peerAddress: () => '100.64.0.2' })).request('/api/projects', {
      headers: ownerHeaders,
    });
    await expect(loopback.json()).resolves.toEqual({
      ok: false,
      error: {
        code: 'forbidden',
        message: 'Owner routes require a loopback peer',
        details: { reason: 'owner_peer_denied' },
      },
    });

    const allowlist = await buildApp(ownerReadyDeps({
      ownerAllowRemote: true,
      ownerPeerAllowlist: ['100.64.0.0/10'],
      peerAddress: () => '192.0.2.10',
    })).request('/api/projects', { headers: ownerHeaders });
    await expect(allowlist.json()).resolves.toEqual({
      ok: false,
      error: {
        code: 'forbidden',
        message: 'Owner routes require an allowed peer',
        details: { reason: 'owner_peer_denied' },
      },
    });
  });

  it('requires owner authentication for credential-less owner-capability requests from every peer', async () => {
    for (const peerAddress of ['127.0.0.1', '203.0.113.7']) {
      const initialised = await buildApp(ownerReadyDeps({ peerAddress: () => peerAddress })).request('/api/credentials');
      expect(initialised.status).toBe(401);
      await expect(initialised.json()).resolves.toMatchObject({
        ok: false,
        error: { code: 'unauthorized', details: { reason: 'owner_auth_required' } },
      });

      const notInitialised = await buildApp({ ...deps, peerAddress: () => peerAddress }).request('/api/credentials');
      expect(notInitialised.status).toBe(401);
      await expect(notInitialised.json()).resolves.toMatchObject({
        ok: false,
        error: {
          code: 'unauthorized',
          details: { reason: 'owner_not_initialised', remedy: 'run ztab owner init with setup code file /tmp/ztab-owner-setup-code' },
        },
      });
    }
  });

  it('enqueues a test notification for the owner and refuses while notifications are off', async () => {
    const enqueued: unknown[] = [];
    const app = buildApp(
      ownerReadyDeps({
        notifier: {
          enabled: true,
          enqueue: (event) => {
            enqueued.push(event);
            return Promise.resolve({ deliveryId: '00000000-0000-4000-8000-0000000000f1' });
          },
          lastDeliveryFailed: () => Promise.resolve(false),
        },
      }),
    );
    const sent = await app.request(API_ROUTES.ownerNotificationsTest.path, { method: 'POST', headers: ownerHeaders });
    expect(sent.status).toBe(200);
    await expect(sent.json()).resolves.toEqual({ ok: true, data: { deliveryId: '00000000-0000-4000-8000-0000000000f1', event: 'test' } });
    expect(enqueued).toEqual([{ event: 'test' }]);

    const off = await buildApp(ownerReadyDeps()).request(API_ROUTES.ownerNotificationsTest.path, { method: 'POST', headers: ownerHeaders });
    expect(off.status).toBe(400);
    await expect(off.json()).resolves.toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'notifications_off' } } });
  });

  it('covers the G8 owner-capability route principal matrix', async () => {
    const routeRequest = (route: keyof typeof API_ROUTES) => {
      const id = '00000000-0000-4000-8000-000000000001';
      switch (route) {
        case 'operationsCatalog':
          return { path: API_ROUTES.operationsCatalog.path, init: { method: API_ROUTES.operationsCatalog.method } };
        case 'projectsList':
          return { path: API_ROUTES.projectsList.path, init: { method: API_ROUTES.projectsList.method } };
        case 'projectGet':
          return { path: API_ROUTES.projectGet.path.replace(':id', id), init: { method: API_ROUTES.projectGet.method } };
        case 'projectPreview':
          return { path: API_ROUTES.projectPreview.path.replace(':id', id), init: { method: API_ROUTES.projectPreview.method } };
        case 'projectApprove':
          return {
            path: API_ROUTES.projectApprove.path.replace(':id', id),
            init: { method: API_ROUTES.projectApprove.method, headers: jsonType, body: JSON.stringify({ expectedProjectHash: 'hash' }) },
          };
        case 'projectReject':
          return { path: API_ROUTES.projectReject.path.replace(':id', id), init: { method: API_ROUTES.projectReject.method } };
        case 'projectCancel':
          return { path: API_ROUTES.projectCancel.path.replace(':id', id), init: { method: API_ROUTES.projectCancel.method } };
        case 'projectUndo':
          return { path: API_ROUTES.projectUndo.path.replace(':id', id), init: { method: API_ROUTES.projectUndo.method } };
        case 'operationGet':
          return { path: API_ROUTES.operationGet.path.replace(':id', id), init: { method: API_ROUTES.operationGet.method } };
        case 'operationUndo':
          return { path: API_ROUTES.operationUndo.path.replace(':id', id), init: { method: API_ROUTES.operationUndo.method } };
        case 'operationRetry':
          return {
            path: API_ROUTES.operationRetry.path.replace(':id', id),
            init: { method: API_ROUTES.operationRetry.method, headers: jsonType, body: JSON.stringify({}) },
          };
        case 'credentialsList':
          return { path: API_ROUTES.credentialsList.path, init: { method: API_ROUTES.credentialsList.method } };
        case 'credentialIssue':
          return {
            path: API_ROUTES.credentialIssue.path,
            init: { method: API_ROUTES.credentialIssue.method, headers: jsonType, body: JSON.stringify({ name: 'missing fields' }) },
          };
        case 'credentialRevoke':
          return { path: API_ROUTES.credentialRevoke.path.replace(':id', id), init: { method: API_ROUTES.credentialRevoke.method } };
        case 'connectionsList':
          return { path: API_ROUTES.connectionsList.path, init: { method: API_ROUTES.connectionsList.method } };
        case 'connectionStart':
          return {
            path: API_ROUTES.connectionStart.path,
            init: { method: API_ROUTES.connectionStart.method, headers: jsonType, body: JSON.stringify({ label: '' }) },
          };
        case 'connectionComplete':
          return {
            path: API_ROUTES.connectionComplete.path.replace(':pendingId', id),
            init: { method: API_ROUTES.connectionComplete.method, headers: jsonType, body: JSON.stringify({}) },
          };
        case 'connectionReconnect':
          return {
            path: API_ROUTES.connectionReconnect.path.replace(':id', id),
            init: { method: API_ROUTES.connectionReconnect.method },
          };
        case 'connectionRevoke':
          return { path: API_ROUTES.connectionRevoke.path.replace(':id', id), init: { method: API_ROUTES.connectionRevoke.method } };
        case 'connectionProbe':
          return {
            path: API_ROUTES.connectionProbe.path,
            init: { method: API_ROUTES.connectionProbe.method, headers: jsonType, body: JSON.stringify({ operationId: 'gmail.messages.list' }) },
          };
        case 'auditList':
          return { path: API_ROUTES.auditList.path, init: { method: API_ROUTES.auditList.method } };
        case 'auditVerify':
          return { path: API_ROUTES.auditVerify.path, init: { method: API_ROUTES.auditVerify.method } };
        case 'keysRotate':
          return {
            path: API_ROUTES.keysRotate.path,
            init: {
              method: API_ROUTES.keysRotate.method,
              headers: jsonType,
              body: JSON.stringify({ newKey: Buffer.alloc(32, 1).toString('base64'), dryRun: true }),
            },
          };
        case 'ownerSessionsList':
          return { path: API_ROUTES.ownerSessionsList.path, init: { method: API_ROUTES.ownerSessionsList.method } };
        case 'ownerSessionCurrentDelete':
          return {
            path: API_ROUTES.ownerSessionCurrentDelete.path,
            init: {
              method: API_ROUTES.ownerSessionCurrentDelete.method,
              headers: { 'sec-fetch-site': 'same-origin' },
            },
          };
        case 'ownerSessionsRevokeAll':
          return {
            path: API_ROUTES.ownerSessionsRevokeAll.path,
            init: { method: API_ROUTES.ownerSessionsRevokeAll.method, headers: { 'sec-fetch-site': 'same-origin' } },
          };
        case 'ownerTokenRotate':
          return {
            path: API_ROUTES.ownerTokenRotate.path,
            init: { method: API_ROUTES.ownerTokenRotate.method, headers: { 'sec-fetch-site': 'same-origin' } },
          };
        case 'ownerHealth':
          return { path: API_ROUTES.ownerHealth.path, init: { method: API_ROUTES.ownerHealth.method } };
        case 'ownerDoctor':
          return { path: API_ROUTES.ownerDoctor.path, init: { method: API_ROUTES.ownerDoctor.method } };
        case 'ownerBackupCheckpoint':
        case 'ownerDrillCheck':
        case 'ownerCheckpointVerify':
          return { path: API_ROUTES[route].path, init: { method: API_ROUTES[route].method, headers: jsonType, body: '{}' } };
        case 'ownerBackupCreate':
          return { path: API_ROUTES.ownerBackupCreate.path, init: { method: API_ROUTES.ownerBackupCreate.method } };
        case 'ownerBackupsList':
          return { path: API_ROUTES.ownerBackupsList.path, init: { method: API_ROUTES.ownerBackupsList.method } };
        case 'ownerNotificationsTest':
          return { path: API_ROUTES.ownerNotificationsTest.path, init: { method: API_ROUTES.ownerNotificationsTest.method } };
        case 'secretPoolsList':
          return { path: API_ROUTES.secretPoolsList.path, init: { method: API_ROUTES.secretPoolsList.method } };
        case 'secretPoolCreate':
          return {
            path: API_ROUTES.secretPoolCreate.path,
            init: { method: API_ROUTES.secretPoolCreate.method, headers: jsonType, body: JSON.stringify({ name: 'Not A Slug' }) },
          };
        case 'secretPoolDelete':
          return { path: API_ROUTES.secretPoolDelete.path.replace(':id', id), init: { method: API_ROUTES.secretPoolDelete.method } };
        case 'secretsList':
          return { path: API_ROUTES.secretsList.path, init: { method: API_ROUTES.secretsList.method } };
        case 'secretCreate':
          return {
            path: API_ROUTES.secretCreate.path,
            init: { method: API_ROUTES.secretCreate.method, headers: jsonType, body: JSON.stringify({ name: 'missing fields' }) },
          };
        case 'secretGet':
          return { path: API_ROUTES.secretGet.path.replace(':id', id), init: { method: API_ROUTES.secretGet.method } };
        case 'secretUpdate':
          return {
            path: API_ROUTES.secretUpdate.path.replace(':id', id),
            init: { method: API_ROUTES.secretUpdate.method, headers: jsonType, body: JSON.stringify({ approvalPolicy: 'auto' }) },
          };
        case 'secretRotate':
          return {
            path: API_ROUTES.secretRotate.path.replace(':id', id),
            init: { method: API_ROUTES.secretRotate.method, headers: jsonType, body: JSON.stringify({ graceSeconds: 1 }) },
          };
        case 'secretRollback':
          return { path: API_ROUTES.secretRollback.path.replace(':id', id), init: { method: API_ROUTES.secretRollback.method } };
        case 'secretRevoke':
          return { path: API_ROUTES.secretRevoke.path.replace(':id', id), init: { method: API_ROUTES.secretRevoke.method } };
        case 'secretUsage':
          return { path: API_ROUTES.secretUsage.path.replace(':id', id), init: { method: API_ROUTES.secretUsage.method } };
        case 'secretProbe':
          return {
            path: API_ROUTES.secretProbe.path.replace(':id', id),
            init: { method: API_ROUTES.secretProbe.method, headers: jsonType, body: JSON.stringify({ method: 'GET', path: '/' }) },
          };
        case 'releaseProfilesList':
          return { path: API_ROUTES.releaseProfilesList.path, init: { method: API_ROUTES.releaseProfilesList.method } };
        case 'releaseProfileCreate':
          return {
            path: API_ROUTES.releaseProfileCreate.path,
            init: { method: API_ROUTES.releaseProfileCreate.method, headers: jsonType, body: JSON.stringify({ name: 'Not A Slug' }) },
          };
        case 'releaseProfileGet':
        case 'releaseProfileDelete':
          return { path: API_ROUTES[route].path.replace(':id', id), init: { method: API_ROUTES[route].method } };
        case 'releaseProfileUpdate':
          return {
            path: API_ROUTES.releaseProfileUpdate.path.replace(':id', id),
            init: { method: API_ROUTES.releaseProfileUpdate.method, headers: jsonType, body: JSON.stringify({ description: 'matrix' }) },
          };
        case 'releaseGrantPut':
          return {
            path: API_ROUTES.releaseGrantPut.path.replace(':id', id).replace(':credentialId', id),
            init: { method: API_ROUTES.releaseGrantPut.method, headers: jsonType, body: JSON.stringify({ mode: 'approval' }) },
          };
        case 'releaseGrantDelete':
        case 'releaseGrantEndLease':
          return { path: API_ROUTES[route].path.replace(':id', id).replace(':credentialId', id), init: { method: API_ROUTES[route].method } };
        case 'releasesList':
          return { path: API_ROUTES.releasesList.path, init: { method: API_ROUTES.releasesList.method } };
        case 'releaseGet':
        case 'releaseReject':
        case 'releaseCancel':
          return { path: API_ROUTES[route].path.replace(':id', id), init: { method: API_ROUTES[route].method } };
        case 'releaseApprove':
          return {
            path: API_ROUTES.releaseApprove.path.replace(':id', id),
            init: { method: API_ROUTES.releaseApprove.method, headers: jsonType, body: JSON.stringify({ expectedReleaseHash: 'hash' }) },
          };
        case 'ownerEvents':
          return { path: API_ROUTES.ownerEvents.path, init: { method: API_ROUTES.ownerEvents.method } };
        default:
          throw new Error(`missing matrix route fixture for ${route}`);
      }
    };
    const validOwnerStatus = (route: keyof typeof API_ROUTES): number => {
      switch (route) {
        case 'operationsCatalog':
        case 'projectsList':
        case 'credentialsList':
        case 'connectionsList':
        case 'auditList':
        case 'auditVerify':
        case 'keysRotate':
        case 'ownerSessionsList':
        case 'ownerSessionCurrentDelete':
        case 'ownerSessionsRevokeAll':
        case 'ownerTokenRotate':
        case 'ownerHealth':
        case 'ownerDoctor':
        case 'ownerBackupsList':
        case 'secretPoolsList':
        case 'secretsList':
        case 'releaseProfilesList':
        case 'releasesList':
        case 'ownerEvents':
          return 200;
        case 'credentialIssue':
        case 'connectionStart':
        case 'connectionComplete':
        case 'ownerNotificationsTest':
        case 'ownerBackupCheckpoint':
        case 'ownerDrillCheck':
        case 'ownerCheckpointVerify':
        case 'secretPoolCreate':
        case 'secretCreate':
        case 'secretRotate':
        case 'releaseProfileCreate':
          return 400;
        default:
          return 404;
      }
    };
    const validAgentStatus = (route: keyof typeof API_ROUTES): number => {
      switch (route) {
        case 'operationsCatalog':
        case 'projectsList':
        case 'releasesList':
          return 200;
        case 'credentialIssue':
        case 'connectionStart':
        case 'connectionComplete':
        case 'secretPoolCreate':
        case 'secretCreate':
        case 'secretRotate':
        case 'releaseProfileCreate':
          return 400;
        case 'projectGet':
        case 'projectCancel':
        case 'operationGet':
        case 'releaseGet':
        case 'releaseCancel':
          return 404;
        default:
          return 403;
      }
    };
    const expiredSession = { ...activeOwnerSession, idleExpiresAt: '2026-09-22T07:59:00.000Z' };
    const revokedSession = { ...activeOwnerSession, revokedAt: now };
    const auditEvents = {
      ...deps.auditEvents,
      append: (event: Parameters<AppDeps['auditEvents']['append']>[0]) =>
        Promise.resolve({ ...event, seq: 1, payloadHash: 'payload', prevHash: 'prev', hash: 'hash' }),
    };
    const base = ownerReadyDeps({
      auditEvents,
      releaseEnabled: true,
      credentials: { ...deps.credentials, findById: (id) => Promise.resolve(id === credential.id ? credential : null) },
    });
    const cases = [
      { name: 'none', deps: base, headers: {}, expected: () => 401 },
      {
        name: 'agent bearer',
        deps: base,
        headers: { authorization: `Bearer ${token}` },
        expected: (route: keyof typeof API_ROUTES) => validAgentStatus(route),
      },
      {
        name: 'revoked owner token',
        deps: { ...base, ownerAuth: ownerAuthRepository({ ownerTokenActive: false }) },
        headers: ownerHeaders,
        expected: () => 401,
      },
      {
        name: 'expired session',
        deps: { ...base, ownerAuth: ownerAuthRepository({ session: expiredSession }) },
        headers: { ...sessionHeaders, 'sec-fetch-site': 'same-origin' },
        expected: () => 401,
      },
      {
        name: 'revoked session',
        deps: { ...base, ownerAuth: ownerAuthRepository({ session: revokedSession }) },
        headers: { ...sessionHeaders, 'sec-fetch-site': 'same-origin' },
        expected: () => 401,
      },
      {
        name: 'disallowed peer',
        deps: { ...base, peerAddress: () => '203.0.113.7' },
        headers: ownerHeaders,
        expected: () => 403,
      },
      { name: 'valid token', deps: base, headers: ownerHeaders, expected: validOwnerStatus },
      {
        name: 'valid session',
        deps: base,
        headers: { ...sessionHeaders, 'sec-fetch-site': 'same-origin' },
        expected: (route: keyof typeof API_ROUTES) => (route === 'ownerTokenRotate' ? 403 : validOwnerStatus(route)),
      },
    ];
    const seen: string[] = [];

    for (const doc of API_ROUTE_DOCS) {
      if (doc.capability === null || !CAPABILITY_MATRIX[doc.capability].some((kind) => kind === 'owner')) continue;
      seen.push(doc.route);
      const request = routeRequest(doc.route);
      for (const entry of cases) {
        const response = await buildApp(entry.deps).request(request.path, {
          ...request.init,
          headers: { ...request.init.headers, ...entry.headers },
        });
        await response.body?.cancel();
        expect([doc.route, entry.name, response.status]).toEqual([doc.route, entry.name, entry.expected(doc.route)]);
      }
    }

    expect(seen.sort()).toEqual(
      API_ROUTE_DOCS.filter((doc) => doc.capability !== null && CAPABILITY_MATRIX[doc.capability].some((kind) => kind === 'owner'))
        .map((doc) => doc.route)
        .sort(),
    );
  });

  it.each([
    ['secretPoolCreate', { name: 'personal-apis' }],
    [
      'secretCreate',
      {
        poolId: '00000000-0000-4000-8000-000000000001',
        name: 'todoist',
        value: 'planted-secret-value-0123',
        placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
        hosts: [{ host: 'api.example.com', scheme: 'https' }],
      },
    ],
    ['secretRotate', { value: 'planted-secret-value-0123' }],
  ] as const)('refuses a valid %s request from a device credential without a write or an audit event', async (route, body) => {
    const write = vi.fn(() => Promise.resolve(err(notFound('Secret not found'))));
    const append = vi.fn(deps.auditEvents.append);
    const pool = { id: '00000000-0000-4000-8000-000000000001', name: 'personal-apis', description: '', createdAt: now, updatedAt: now };
    const app = buildApp(
      ownerReadyDeps({
        auditEvents: { ...deps.auditEvents, append },
        credentials: { ...deps.credentials, findById: (id) => Promise.resolve(id === credential.id ? credential : null) },
        secrets: { ...deps.secrets, findPoolById: () => Promise.resolve(pool), createPool: write, create: write, rotate: write },
      }),
    );
    const response = await app.request(API_ROUTES[route].path.replace(':id', '00000000-0000-4000-8000-000000000001'), {
      method: API_ROUTES[route].method,
      headers: { ...jsonType, authorization: `Bearer ${token}` },
      body: JSON.stringify(body),
    });

    expect(response.status).toBe(403);
    await expect(response.json()).resolves.toEqual({ ok: false, error: { code: 'forbidden', message: 'Actor agent cannot secret:manage' } });
    expect(write).not.toHaveBeenCalled();
    expect(append).not.toHaveBeenCalled();
  });

  it('omits owner-only routes on the agent listener, including anonymous setup and session routes', async () => {
    const ownerOnly = API_ROUTE_DOCS.filter((doc) => {
      if (doc.capability === null) return /^(ownerInit|ownerSessionCreate|ownerWhoami)$/u.test(doc.route);
      const callers = 'callers' in doc ? doc.callers : CAPABILITY_MATRIX[doc.capability];
      return callers.some((kind) => kind === 'owner') && !callers.some((kind) => kind === 'agent');
    });
    const criticalOwnerOnly = [
      'ownerInit', 'ownerSessionCreate', 'ownerTokenRotate', 'keysRotate', 'ownerBackupCreate', 'credentialIssue', 'projectApprove',
    ] as const;
    const agent = buildApp(ownerReadyDeps(), 'agent');
    const owner = buildApp(ownerReadyDeps(), 'owner');
    for (const route of new Set([...criticalOwnerOnly, ...ownerOnly.map((doc) => doc.route)])) {
      const { path, method } = API_ROUTES[route];
      const url = path.replace(/:[a-zA-Z]+/gu, '00000000-0000-4000-8000-000000000001');
      const response = await agent.request(url, { method, headers: ownerHeaders });
      expect([route, response.status]).toEqual([route, 404]);
    }
    expect((await agent.request('/api/owner/whoami', { method: 'HEAD' })).status).toBe(404);
    expect((await owner.request('/api/owner/whoami', { headers: ownerHeaders })).status).toBe(200);
    expect((await agent.request('/api/health')).status).toBe(200);
  });

  it.each([ownerHeaders, { ...sessionHeaders, 'sec-fetch-site': 'same-origin' }])(
    'does not authenticate the owner on shared routes on the agent listener', async (headers) => {
      const app = buildApp(ownerReadyDeps(), 'agent');
      expect((await app.request('/api/projects', { headers })).status).toBe(403);
    },
  );

  it('does not authenticate a valid agent on shared routes on the owner listener', async () => {
    const ready = ownerReadyDeps({
      credentials: { ...deps.credentials, findById: (id) => Promise.resolve(id === credential.id ? credential : null) },
    });
    const { path, method } = API_ROUTES.projectsList;
    const headers = { authorization: `Bearer ${token}` };
    expect((await buildApp(ready, 'agent').request(path, { method, headers })).status).toBe(200);
    expect((await buildApp(ready, 'owner').request(path, { method, headers })).status).toBe(403);
  });

  it('refuses malformed secret route ids, bodies and queries before any use case runs', async () => {
    const app = buildApp(ownerReadyDeps());
    const badId = async (route: keyof typeof API_ROUTES, body?: string) =>
      (
        await app.request(API_ROUTES[route].path.replace(':id', 'not-a-uuid'), {
          method: API_ROUTES[route].method,
          headers: body === undefined ? ownerHeaders : { ...ownerHeaders, ...jsonType },
          ...(body === undefined ? {} : { body }),
        })
      ).status;
    const badBody = async (route: keyof typeof API_ROUTES) =>
      (
        await app.request(API_ROUTES[route].path.replace(':id', '00000000-0000-4000-8000-000000000001'), {
          method: API_ROUTES[route].method,
          headers: { ...ownerHeaders, ...jsonType },
          body: '{',
        })
      ).status;

    expect(
      await Promise.all(
        (['secretPoolDelete', 'secretGet', 'secretRollback', 'secretRevoke', 'secretUsage'] as const).map((route) => badId(route)),
      ),
    ).toEqual([404, 404, 404, 404, 404]);
    expect(await Promise.all((['secretUpdate', 'secretRotate'] as const).map((route) => badId(route, '{}')))).toEqual([404, 404]);
    expect(
      await Promise.all((['secretPoolCreate', 'secretCreate', 'secretUpdate', 'secretRotate'] as const).map((route) => badBody(route))),
    ).toEqual([400, 400, 400, 400]);
    const invalidUpdate = await app.request(API_ROUTES.secretUpdate.path.replace(':id', '00000000-0000-4000-8000-000000000001'), {
      method: 'PATCH',
      headers: { ...ownerHeaders, ...jsonType },
      body: JSON.stringify({ value: 'planted-secret-value-0123' }),
    });
    expect(invalidUpdate.status).toBe(400);
    expect(await invalidUpdate.text()).not.toContain('planted-secret-value-0123');
  });

  it('does not expose an env key or app branch that restores loopback-as-owner', async () => {
    expect(SERVER_ENV_KEYS.filter((key) => /LOOPBACK|TRUST/u.test(key))).toEqual([]);
    expect(Object.keys(serverEnvSchema.parse({ ZTAB_MASTER_KEY: Buffer.alloc(32).toString('base64'), ZTAB_OWNER_TRUST_LOOPBACK: 'true' })).filter((key) => /LOOPBACK|TRUST/u.test(key))).toEqual([]);
    const files = await serverSourceFiles(import.meta.dirname);
    const sources = await Promise.all(files.map(async (file) => ({ file, source: await readFile(file, 'utf8') })));
    const appSource = sources.find((entry) => entry.file.endsWith('/app.ts'))?.source ?? '';
    expect(appSource.match(/kind: 'owner', authId: ownerToken\.id/gu)).toHaveLength(1);
    expect(appSource.match(/kind: 'owner', authId: session\.id/gu)).toHaveLength(1);
    expect(appSource).not.toContain("return ok({ kind: 'owner', authId: null })");
    expect(appSource.match(/isLoopbackPeer\(/gu)).toHaveLength(2);
    for (const entry of sources.filter((item) => !item.file.endsWith('/app.ts'))) {
      expect(entry.source).not.toContain('isLoopbackPeer(');
      expect(entry.source).not.toContain("kind: 'owner', authId: null");
    }
  });

  it('keeps A-1 loopback no-bearer regressions from writing rows or audit events', async () => {
    const calls: string[] = [];
    const app = buildApp(ownerReadyDeps({
      auditEvents: {
        ...deps.auditEvents,
        append: (event) => {
          calls.push(event.action);
          return Promise.resolve({ ...event, seq: 2, payloadHash: 'payload', prevHash: 'audit-head', hash: 'new-head' });
        },
      },
      credentials: {
        ...deps.credentials,
        create: (input) => {
          calls.push(`credential:${input.name}`);
          return Promise.resolve({ ...credential, name: input.name });
        },
      },
      projects: {
        ...deps.projects,
        approveItems: () => {
          calls.push('project.approve');
          return Promise.resolve({ ok: false, reason: 'not_found' });
        },
      },
      keyRotation: {
        rotate: () => {
          calls.push('keys.rotate');
          return Promise.resolve(err(notFound('not reached')));
        },
      },
    }));

    const issue = await app.request('/api/credentials', {
      method: 'POST',
      headers: jsonType,
      body: JSON.stringify({
        name: 'loopback escalator',
        connectionId: connection.id,
        executionMode: 'auto',
        allowHighRiskAuto: true,
        grants: [{ operationId: 'gmail.messages.trash', constraints: {} }],
      }),
    });
    const approve = await app.request('/api/projects/00000000-0000-4000-8000-000000000001/approve', {
      method: 'POST',
      headers: jsonType,
      body: JSON.stringify({ expectedProjectHash: 'hash' }),
    });
    const rotate = await app.request('/api/keys/rotate', {
      method: 'POST',
      headers: jsonType,
      body: JSON.stringify({ newKey: Buffer.alloc(32, 1).toString('base64'), dryRun: true }),
    });

    for (const response of [issue, approve, rotate]) {
      expect(response.status).toBe(401);
      await expect(response.json()).resolves.toMatchObject({
        ok: false,
        error: { code: 'unauthorized', details: { reason: 'owner_auth_required' } },
      });
    }
    expect(calls).toEqual([]);
  });

  it('normalizes an unhandled throw into the internal envelope', async () => {
    let stderr = '';
    const write = vi.spyOn(process.stderr, 'write').mockImplementation((chunk: string | Uint8Array) => {
      stderr += String(chunk);
      return true;
    });
    const secret = 'ztabo_00000000-0000-4000-8000-000000000002_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
    const response = await (async () => {
      try {
        return await buildApp({
          ...deps,
          health: {
            pingDatabase: () => Promise.reject(new Error(`connection reset ${secret}`)),
          },
        }).request('/api/health');
      } finally {
        write.mockRestore();
      }
    })();

    expect(response.status).toBe(500);
    await expect(response.json()).resolves.toEqual({
      ok: false,
      error: { code: 'internal', message: 'Internal error' },
    });
    expect(stderr).not.toContain(secret);
    expect(JSON.parse(stderr)).toEqual({
      level: 'error',
      event: 'request.failed',
    });
  });

  it('normalizes an unknown API path into the not found envelope', async () => {
    const response = await buildApp(deps).request('/api/nope');

    expect(response.status).toBe(404);
    expect(response.headers.get('cache-control')).toBe('no-store');
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('normalizes a wrong API method into the not found envelope', async () => {
    const response = await buildApp(deps).request('/api/health', { method: 'POST' });

    expect(response.status).toBe(404);
    expect(response.headers.get('cache-control')).toBe('no-store');
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('serves operation retry and undo routes as envelopes', async () => {
    const operation: OperationRecordPlaintext = {
      id: '00000000-0000-4000-8000-000000000001',
      projectId: null,
      sequence: null,
      operationId: 'gmail.messages.list',
      kind: 'read',
      clientRef: null,
      input: {},
      inputHash: 'hash',
      status: 'executed',
      preState: null,
      preStateHash: null,
      preStatePurgedAt: null,
      preview: null,
      previewedAt: null,
      resultPreview: null,
      result: {},
      error: null,
      attempts: 1,
      undoesOperationId: null,
      undoneByOperationId: null,
      boundRegistryVersion: null,
      proposedAt: now,
      decidedAt: now,
      startedAt: now,
      finishedAt: now,
    };
    const app = buildApp(ownerReadyDeps({
      operationRecords: {
        ...deps.operationRecords,
        findById: (id: string) => Promise.resolve(id === operation.id ? operation : null),
      },
    }));

    await expect((await app.request('/api/projects/00000000-0000-4000-8000-000000000001/undo', { method: 'POST', headers: ownerHeaders })).json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect((await app.request('/api/operations/00000000-0000-4000-8000-000000000001', { headers: ownerHeaders })).json()).resolves.toMatchObject({
      ok: true,
      data: { id: operation.id },
    });
    await expect((await app.request('/api/operations/00000000-0000-4000-8000-000000000002', { headers: ownerHeaders })).json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect((await app.request('/api/operations/00000000-0000-4000-8000-000000000002/undo', { method: 'POST', headers: ownerHeaders })).json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(
      (
        await app.request('/api/operations/00000000-0000-4000-8000-000000000001/retry', {
          method: 'POST',
          headers: { ...ownerHeaders, ...jsonType },
          body: 'nope',
        })
      ).json(),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(
      (
        await app.request('/api/operations/00000000-0000-4000-8000-000000000001/retry', {
          method: 'POST',
          headers: { ...ownerHeaders, ...jsonType },
          body: '{"confirmedOutcome":"yes"}',
        })
      ).json(),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(
      (
        await app.request('/api/operations/00000000-0000-4000-8000-000000000001/retry', {
          method: 'POST',
          headers: { ...ownerHeaders, ...jsonType },
          body: '{}',
        })
      ).json(),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('serves owner project decision routes as envelopes', async () => {
    const app = buildApp(ownerReadyDeps());

    await expect(
      (
        await app.request('/api/projects/00000000-0000-4000-8000-000000000001/approve', {
          method: 'POST',
          headers: { ...ownerHeaders, ...jsonType },
          body: 'nope',
        })
      ).json(),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(
      (
        await app.request('/api/projects/00000000-0000-4000-8000-000000000001/approve', {
          method: 'POST',
          headers: { ...ownerHeaders, ...jsonType },
          body: '{}',
        })
      ).json(),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(
      (
        await app.request('/api/projects/00000000-0000-4000-8000-000000000001/approve', {
          method: 'POST',
          headers: { ...ownerHeaders, ...jsonType },
          body: '{"expectedProjectHash":"hash"}',
        })
      ).json(),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect((await app.request('/api/projects/00000000-0000-4000-8000-000000000001/preview', { headers: ownerHeaders })).json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect((await app.request('/api/projects/00000000-0000-4000-8000-000000000001/reject', { method: 'POST', headers: ownerHeaders })).json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect((await app.request('/api/projects/00000000-0000-4000-8000-000000000001/cancel', { method: 'POST', headers: ownerHeaders })).json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('serves the operations catalog as an envelope', async () => {
    const response = await buildApp(ownerReadyDeps()).request('/api/registry/operations', { headers: ownerHeaders });

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toEqual({
      ok: true,
      data: [],
    });
  });

  it('runs owner doctor against the live audit head instead of the boot head', async () => {
    const heads: string[] = [];
    const doctorApp = (verifyChain: AppDeps['auditEvents']['verifyChain']) =>
      buildApp(ownerReadyDeps({ auditEvents: { ...deps.auditEvents, verifyChain }, auditAnchorFile: undefined }));
    const live = await doctorApp(() => {
      heads.push('live');
      return Promise.resolve(ok({ seq: 7, hash: 'live-head' }));
    }).request('/api/owner/doctor', { headers: ownerHeaders });
    const broken = await doctorApp(() => Promise.resolve(err(internal('Audit chain broken at seq 3')))).request('/api/owner/doctor', {
      headers: ownerHeaders,
    });

    expect(live.status).toBe(200);
    expect(heads).toEqual(['live']);
    await expect(broken.json()).resolves.toMatchObject({ ok: false, error: { code: 'internal', message: 'Audit chain broken at seq 3' } });
  });

  it('serves audit verification as an envelope', async () => {
    const response = await buildApp(ownerReadyDeps()).request('/api/audit/verify', { method: 'POST', headers: ownerHeaders });

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toEqual({
      ok: true,
      data: { seq: 1, hash: 'audit-head' },
    });
  });

  it('rotates keys through the owner route and denies agent bearers', async () => {
    const response = await buildApp(ownerReadyDeps({
      keyRotation: {
        rotate: (input) =>
          Promise.resolve(
            ok({
              dryRun: input.dryRun,
              kid: 'kid-new',
              counts: {
                googleConnectionRefreshTokens: 1,
                googleConnectionAccessTokens: 1,
                operationInputs: 2,
                operationPreStates: 1,
                operationPreviews: 1,
                operationResultPreviews: 0,
                operationResults: 1,
                auditPayloads: 3,
                secretValues: 0,
                total: 10,
              },
            }),
          ),
      },
    })).request('/api/keys/rotate', {
      method: 'POST',
      headers: { ...ownerHeaders, ...jsonType },
      body: JSON.stringify({ newKey: Buffer.alloc(32, 1).toString('base64'), dryRun: true }),
    });

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({
      ok: true,
      data: { dryRun: true, kid: 'kid-new', counts: { total: 10 } },
    });

    const denied = await buildApp({
      ...deps,
      credentials: { ...deps.credentials, findById: () => Promise.resolve(credential) },
    }).request('/api/keys/rotate', {
      method: 'POST',
      headers: { ...jsonType, authorization: `Bearer ${token}` },
      body: JSON.stringify({ newKey: Buffer.alloc(32, 1).toString('base64') }),
    });

    expect(denied.status).toBe(403);
  });

  it('serves owner audit and connection list routes as envelopes', async () => {
    const response = await buildApp(ownerReadyDeps({
      auditEvents: {
        ...deps.auditEvents,
        list: () =>
          Promise.resolve([
            {
              id: '00000000-0000-4000-8000-000000000030',
              seq: 1,
              at: now,
              actor: { kind: 'owner', authId: null },
              action: 'credential.issued',
              subject: { credentialId: credential.id },
              callKind: null,
              payload: { name: credential.name },
              payloadHash: 'payload-hash',
              prevHash: 'prev-hash',
              hash: 'hash',
            },
          ]),
      },
      connections: {
        ...deps.connections,
        list: () => Promise.resolve([connection]),
      },
    })).request('/api/audit?limit=1', { headers: ownerHeaders });

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({
      ok: true,
      data: { events: [{ id: '00000000-0000-4000-8000-000000000030' }], nextCursor: null },
    });

    const connections = await buildApp(ownerReadyDeps({
      connections: {
        ...deps.connections,
        list: () => Promise.resolve([connection]),
      },
    })).request('/api/connections', { headers: ownerHeaders });

    expect(connections.status).toBe(200);
    await expect(connections.json()).resolves.toMatchObject({
      ok: true,
      data: [{ id: connection.id, label: connection.label, accountEmail: connection.accountEmail }],
    });
  });

  it('revokes a connection through the owner route without returning token material', async () => {
    const revoked = { ...connection, refreshToken: '', accessToken: null, status: 'revoked' as const };
    const audited: unknown[] = [];
    const response = await buildApp(ownerReadyDeps({
      auditEvents: {
        ...deps.auditEvents,
        append: (event) => {
          audited.push(event);
          return Promise.resolve({ ...event, seq: audited.length, payloadHash: 'payload', prevHash: 'prev', hash: 'hash' });
        },
      },
      connections: {
        ...deps.connections,
        findById: () => Promise.resolve(connection),
        revoke: () => Promise.resolve(revoked),
      },
    })).request(`/api/connections/${connection.id}`, { method: 'DELETE', headers: ownerHeaders });

    expect(response.status).toBe(200);
    const payload = z.unknown().parse(await response.json());
    expect(payload).toMatchObject({
      ok: true,
      data: { connection: { id: connection.id, status: 'revoked' } },
    });
    expect(JSON.stringify(payload)).not.toContain('refresh-token');
    expect(JSON.stringify(payload)).not.toContain('access-token');
    expect(audited).toMatchObject([
      { action: 'google.call', callKind: 'revoke' },
      { action: 'connection.revoked', subject: { connectionId: connection.id } },
    ]);
    expect(JSON.stringify(audited)).not.toContain('refresh-token');
  });

  it('validates response payloads against the HTTP contract before sending them', async () => {
    const response = await buildApp(ownerReadyDeps({
      projects: {
        ...deps.projects,
        list: () =>
          Promise.resolve([
            {
              id: '00000000-0000-4000-8000-000000000010',
              name: '',
              credentialId: credential.id,
              connectionId: credential.connectionId,
              status: 'draft',
              note: null,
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
            },
          ]),
      },
    })).request('/api/projects', { headers: ownerHeaders });

    expect(response.status).toBe(500);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'internal', message: 'Response data does not match the contract' },
    });
  });

  it('denies audit verification to an agent bearer', async () => {
    const response = await buildApp({
      ...deps,
      credentials: { ...deps.credentials, findById: () => Promise.resolve(credential) },
    }).request('/api/audit/verify', {
      method: 'POST',
      headers: { authorization: `Bearer ${token}` },
    });

    expect(response.status).toBe(403);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
  });

  it('refuses owner routes from a non-loopback socket and ignores spoofed peer headers', async () => {
    const response = await buildApp(ownerReadyDeps({
      peerAddress: () => '203.0.113.10',
    })).request('/api/credentials', {
      headers: { ...ownerHeaders, 'x-forwarded-for': '127.0.0.1' },
    });

    expect(response.status).toBe(403);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
  });

  it('refuses owner routes when the socket peer cannot be determined', async () => {
    const response = await buildApp(ownerReadyDeps({
      peerAddress: () => null,
    })).request('/api/credentials', { headers: ownerHeaders });

    expect(response.status).toBe(403);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
  });

  it('refuses remote-owner mode when the socket peer cannot be determined', async () => {
    const response = await buildApp(ownerReadyDeps({
      ownerAllowRemote: true,
      ownerPeerAllowlist: ['203.0.113.0/24'],
      peerAddress: () => null,
    })).request('/api/credentials', { headers: ownerHeaders });

    expect(response.status).toBe(403);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden', message: 'Owner routes require an allowed peer' },
    });
  });

  it('allows remote-owner mode from loopback even when the allowlist is remote-only', async () => {
    const response = await buildApp(ownerReadyDeps({
      ownerAllowRemote: true,
      ownerPeerAllowlist: ['203.0.113.0/24'],
      peerAddress: () => '127.0.0.1',
    })).request('/api/credentials', { headers: ownerHeaders });

    expect(response.status).toBe(200);
  });

  it('refuses cross-site preview GET requests', async () => {
    const response = await buildApp(deps).request('/api/projects/00000000-0000-4000-8000-000000000001/preview', {
      headers: { 'sec-fetch-site': 'cross-site' },
    });

    expect(response.status).toBe(403);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
  });

  it('allows owner routes from a non-loopback socket only when remote owner access is enabled', async () => {
    const response = await buildApp(ownerReadyDeps({
      ownerAllowRemote: true,
      ownerPeerAllowlist: ['203.0.113.0/24'],
      peerAddress: () => '203.0.113.10',
    })).request('/api/credentials', { headers: ownerHeaders });

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({ ok: true, data: [] });
  });

  it('refuses remote owner routes outside the configured peer allowlist', async () => {
    const response = await buildApp(ownerReadyDeps({
      ownerAllowRemote: true,
      ownerPeerAllowlist: ['203.0.113.0/24'],
      peerAddress: () => '198.51.100.7',
    })).request('/api/credentials', { headers: ownerHeaders });

    expect(response.status).toBe(403);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden', message: 'Owner routes require an allowed peer' },
    });
  });

  it('refuses remote owner routes when peer or allowlist CIDRs are malformed', async () => {
    const app = buildApp(ownerReadyDeps({
      ownerAllowRemote: true,
      ownerPeerAllowlist: ['not-a-cidr', '203.0.113.0/x', '999.0.0.0/8'],
      peerAddress: () => '203.bad.peer',
    }));

    const response = await app.request('/api/credentials', { headers: ownerHeaders });

    expect(response.status).toBe(403);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden', message: 'Owner routes require an allowed peer' },
    });
  });

  it('applies the failed-authentication limiter before deriving a bearer secret', async () => {
    let derivations = 0;
    const response = await buildApp({
      ...deps,
      rateLimits: {
        ...deps.rateLimits,
        peekFailedAuthentication: () =>
          Promise.resolve({
            ok: false,
            error: { code: 'rate_limited', message: 'Too many failed authentications', details: { bucket: 'failed_auth' } },
          }),
      },
      secretHasher: {
        ...deps.secretHasher,
        verifySecret: () => {
          derivations += 1;
          return false;
        },
      },
    }).request('/api/registry/operations', { headers: { authorization: `Bearer ${token}` } });

    expect(response.status).toBe(429);
    expect(derivations).toBe(0);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'rate_limited', details: { bucket: 'failed_auth' } },
    });
  });

  it('keeps a valid credential usable after unknown bearer ids exhaust the peer failed-auth bucket', async () => {
    await withLedgerDb(async (db) => {
      const app = buildApp({
        ...deps,
        credentials: { ...deps.credentials, findById: (id) => Promise.resolve(id === credential.id ? credential : null) },
        rateLimits: db.rateLimits,
        failedAuthPerMinute: 20,
      });
      const forged = (index: number) =>
        `ztab_00000000-0000-4000-8000-${String(700_000 + index).padStart(12, '0')}_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb`;

      const statuses = [];
      for (let index = 0; index < 25; index += 1) {
        statuses.push((await app.request('/api/registry/operations', { headers: { authorization: `Bearer ${forged(index)}` } })).status);
      }
      const valid = await app.request('/api/registry/operations', { headers: { authorization: `Bearer ${token}` } });
      const furtherForged = await app.request('/api/registry/operations', { headers: { authorization: `Bearer ${forged(99)}` } });

      expect(statuses).toContain(401);
      expect(statuses).toContain(429);
      expect(valid.status).toBe(200);
      expect(furtherForged.status).toBe(429);
    });
  }, 30_000);

  it('accepts owner bearer tokens through the owner peer guard and keeps owner failures out of agent buckets', async () => {
    const calls: string[] = [];
    const app = buildApp(ownerReadyDeps({
      ownerAuthStatus: 'initialised',
      auditEvents: {
        ...deps.auditEvents,
        append: (event) => Promise.resolve({ ...event, seq: 1, payloadHash: 'payload', prevHash: 'prev', hash: 'hash' }),
      },
      ownerAuth: {
        ...deps.ownerAuth,
        findActiveTokenById: (id) =>
          Promise.resolve(
            id === '00000000-0000-4000-8000-000000000102'
              ? {
                  id,
                  tokenHash: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12',
                  createdAt: now,
                  lastUsedAt: null,
                  revokedAt: null,
                }
              : null,
          ),
      },
      rateLimits: {
        ...deps.rateLimits,
        peekFailedAuthentication: () => {
          calls.push('agent.peek');
          return Promise.resolve(err(rateLimited('Rate limit exceeded', { bucket: 'failed_auth_peer' })));
        },
        consumeFailedAuthentication: () => {
          calls.push('agent.consume');
          return Promise.resolve(ok(undefined));
        },
        peekFailedOwnerAuthentication: () => {
          calls.push('owner.peek');
          return Promise.resolve(err(rateLimited('Rate limit exceeded', { bucket: 'failed_auth_owner_peer' })));
        },
        consumeFailedOwnerAuthentication: () => {
          calls.push('owner.consume');
          return Promise.resolve(ok(undefined));
        },
      },
    }));

    const invalidOwner = await app.request('/api/credentials', {
      headers: { authorization: 'Bearer ztabo_00000000-0000-4000-8000-000000000102_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' },
    });
    const validOwner = await app.request('/api/credentials', { headers: ownerHeaders });

    expect(invalidOwner.status).toBe(429);
    expect(validOwner.status).toBe(200);
    await expect(validOwner.json()).resolves.toMatchObject({ ok: true });
    expect(calls).toEqual(['owner.peek']);
  });

  it('audits and consumes the owner bucket for invalid owner bearer tokens', async () => {
    const calls: string[] = [];
    const app = buildApp(ownerReadyDeps({
      auditEvents: {
        ...deps.auditEvents,
        append: (event) => {
          calls.push(event.action);
          return Promise.resolve({ ...event, seq: 1, payloadHash: 'payload', prevHash: 'prev', hash: 'hash' });
        },
      },
      rateLimits: {
        ...deps.rateLimits,
        peekFailedOwnerAuthentication: () => {
          calls.push('owner.peek');
          return Promise.resolve(ok(undefined));
        },
        consumeFailedOwnerAuthentication: () => {
          calls.push('owner.consume');
          return Promise.resolve(ok(undefined));
        },
      },
    }));

    const response = await app.request('/api/credentials', {
      headers: { authorization: 'Bearer ztabo_00000000-0000-4000-8000-000000000102_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' },
    });

    expect(response.status).toBe(401);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: {
        code: 'unauthorized',
        details: { reason: 'invalid_owner_token', remedy: 'the owner token was revoked or rotated; use the current owner token file' },
      },
    });
    expect(calls).toEqual(['owner.peek', 'owner.auth_failed', 'owner.consume']);
  });

  it('reports owner whoami for anonymous, agent and owner callers', async () => {
    const app = buildApp({
      ...deps,
      ownerAuthStatus: 'initialised',
      auditEvents: {
        ...deps.auditEvents,
        append: (event) => Promise.resolve({ ...event, seq: 1, payloadHash: 'payload', prevHash: 'prev', hash: 'hash' }),
      },
      ownerAuth: {
        ...deps.ownerAuth,
        findActiveTokenById: (id) =>
          Promise.resolve(
            id === '00000000-0000-4000-8000-000000000102'
              ? {
                  id,
                  tokenHash: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12',
                  createdAt: now,
                  lastUsedAt: null,
                  revokedAt: null,
                }
              : null,
          ),
      },
      credentials: { ...deps.credentials, findById: () => Promise.resolve(credential) },
    });

    const anonymous = await app.request('/api/owner/whoami');
    const agent = await app.request('/api/owner/whoami', { headers: { authorization: `Bearer ${token}` } });
    const owner = await app.request('/api/owner/whoami', { headers: ownerHeaders });
    const malformed = await app.request('/api/owner/whoami', { headers: { authorization: 'Bearer nope' } });

    expect(anonymous.status).toBe(200);
    await expect(anonymous.json()).resolves.toEqual({
      ok: true,
      data: { actor: 'anonymous', ownerAuth: 'initialised' },
    });
    expect(agent.status).toBe(200);
    await expect(agent.json()).resolves.toEqual({
      ok: true,
      data: { actor: 'agent', ownerAuth: 'initialised' },
    });
    expect(owner.status).toBe(200);
    await expect(owner.json()).resolves.toEqual({
      ok: true,
      data: {
        actor: 'owner',
        via: 'token',
        authId: '00000000-0000-4000-8000-000000000102',
        ownerAuth: 'initialised',
      },
    });
    expect(malformed.status).toBe(401);
    await expect(malformed.json()).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
  });

  it('creates owner sessions with HttpOnly same-site cookies and audits session creation', async () => {
    const events: string[] = [];
    const app = buildApp({
      ...deps,
      ownerAuthStatus: 'initialised',
      ownerAuth: {
        ...deps.ownerAuth,
        findActiveTokenById: (id) =>
          Promise.resolve(
            id === '00000000-0000-4000-8000-000000000102'
              ? {
                  id,
                  tokenHash: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12',
                  createdAt: now,
                  lastUsedAt: null,
                  revokedAt: null,
                }
              : null,
          ),
        createSession: (input) => {
          events.push(input.auditEvent.action);
          return Promise.resolve(input.session);
        },
      },
    });

    const response = await app.request('/api/owner/sessions', {
      method: 'POST',
      headers: jsonType,
      body: JSON.stringify({ ownerToken }),
    });

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({
      ok: true,
      data: {
        sessionExpiresAt: '2026-09-22T08:30:00.000Z',
        idleExpiresAt: '2026-09-22T08:30:00.000Z',
        absoluteExpiresAt: '2026-09-22T20:00:00.000Z',
      },
    });
    expect(response.headers.get('set-cookie')).toContain('ztab_session=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
    expect(response.headers.get('set-cookie')).toContain('HttpOnly');
    expect(response.headers.get('set-cookie')).toContain('SameSite=Strict');
    expect(events).toEqual(['owner.session_created']);
  });

  it('uses secure host-prefixed cookies for https public origins', async () => {
    const response = await buildApp({
      ...deps,
      publicOrigin: 'https://bridge.example.test',
      allowedHosts: [...deps.allowedHosts, 'bridge.example.test'],
      ownerAuth: {
        ...deps.ownerAuth,
        findActiveTokenById: (id) =>
          Promise.resolve({
            id,
            tokenHash: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12',
            createdAt: now,
            lastUsedAt: null,
            revokedAt: null,
          }),
      },
    }).request('/api/owner/sessions', {
      method: 'POST',
      headers: { ...jsonType, host: 'bridge.example.test' },
      body: JSON.stringify({ ownerToken }),
    });

    expect(response.status).toBe(200);
    expect(response.headers.get('set-cookie')).toContain('__Host-ztab_session=');
    expect(response.headers.get('set-cookie')).toContain('Secure');
  });

  it('honours only the host-prefixed session cookie under an https public origin and clears a plain one', async () => {
    const app = buildApp(
      ownerReadyDeps({
        publicOrigin: 'HTTPS://bridge.example.test',
        allowedHosts: [...deps.allowedHosts, 'bridge.example.test'],
        allowedOrigins: [...deps.allowedOrigins, 'https://bridge.example.test'],
      }),
    );
    const host = { host: 'bridge.example.test' };
    const plainClear = 'ztab_session=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Strict';

    const plainWhoami = await app.request('/api/owner/whoami', { headers: { ...host, cookie: `ztab_session=${sessionId}` } });
    const plainList = await app.request('/api/credentials', { headers: { ...host, cookie: `ztab_session=${sessionId}` } });
    const prefixed = await app.request('/api/owner/whoami', { headers: { ...host, cookie: `__Host-ztab_session=${sessionId}` } });
    const both = await app.request('/api/credentials', {
      headers: { ...host, cookie: `ztab_session=${sessionId}; __Host-ztab_session=${sessionId}` },
    });

    await expect(plainWhoami.json()).resolves.toMatchObject({ ok: true, data: { actor: 'anonymous' } });
    expect(plainWhoami.headers.get('set-cookie')).toBe(plainClear);
    expect(plainList.status).toBe(401);
    await expect(plainList.json()).resolves.toMatchObject({ ok: false, error: { details: { reason: 'owner_auth_required' } } });
    expect(plainList.headers.get('set-cookie')).toBe(plainClear);
    await expect(prefixed.json()).resolves.toMatchObject({ ok: true, data: { actor: 'owner', via: 'session' } });
    expect(prefixed.headers.get('set-cookie')).toBeNull();
    expect(both.status).toBe(200);
    expect(both.headers.get('set-cookie')).toBe(plainClear);
  });

  describe('under a public base path', () => {
    const basePathDeps = (overrides: Partial<AppDeps> = {}): AppDeps =>
      ownerReadyDeps({
        publicOrigin: 'https://bridge.example.test',
        publicBasePath: '/ztab',
        allowedHosts: [...deps.allowedHosts, 'bridge.example.test'],
        allowedOrigins: [...deps.allowedOrigins, 'https://bridge.example.test'],
        ...overrides,
      });
    const host = { host: 'bridge.example.test' };
    const clearedAt = 'Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Strict';

    it('scopes a secure-prefixed session cookie to the base path instead of the whole origin', async () => {
      const response = await buildApp(basePathDeps()).request('/api/owner/sessions', {
        method: 'POST',
        headers: { ...jsonType, ...host },
        body: JSON.stringify({ ownerToken }),
      });

      expect(response.status).toBe(200);
      const cookie = response.headers.get('set-cookie') ?? '';
      expect(cookie).toMatch(/^__Secure-ztab_session=[^;]+; Path=\/ztab\/; Expires=[^;]+; HttpOnly; SameSite=Strict; Secure$/u);
      expect(cookie).not.toContain('__Host-');
    });

    it('keeps a plain cookie on the base path when the public origin is not https', async () => {
      const response = await buildApp(
        basePathDeps({ publicOrigin: 'http://bridge.example.test', allowedOrigins: [...deps.allowedOrigins, 'http://bridge.example.test'] }),
      ).request('/api/owner/sessions', {
        method: 'POST',
        headers: { ...jsonType, ...host },
        body: JSON.stringify({ ownerToken }),
      });

      expect(response.status).toBe(200);
      expect(response.headers.get('set-cookie')).toMatch(/^ztab_session=[^;]+; Path=\/ztab\/; Expires=[^;]+; HttpOnly; SameSite=Strict$/u);
    });

    it('honours only the base-path cookie and clears it and every older name on logout', async () => {
      const app = buildApp(basePathDeps());

      const hostPrefixed = await app.request('/api/owner/whoami', { headers: { ...host, cookie: `__Host-ztab_session=${sessionId}` } });
      const pathPrefixed = await app.request('/api/owner/whoami', { headers: { ...host, cookie: `__Secure-ztab_session=${sessionId}` } });
      const logout = await app.request('/api/owner/sessions/current', {
        method: 'DELETE',
        headers: { ...host, origin: 'https://bridge.example.test', cookie: `__Secure-ztab_session=${sessionId}` },
      });

      await expect(hostPrefixed.json()).resolves.toMatchObject({ ok: true, data: { actor: 'anonymous' } });
      await expect(pathPrefixed.json()).resolves.toMatchObject({ ok: true, data: { actor: 'owner', via: 'session' } });
      expect(logout.status).toBe(200);
      expect(logout.headers.getSetCookie()).toEqual([
        `__Secure-ztab_session=; Path=/ztab/; ${clearedAt}; Secure`,
        `ztab_session=; Path=/; ${clearedAt}`,
        `__Host-ztab_session=; Path=/; ${clearedAt}; Secure`,
        `ztab_session=; Path=/ztab/; ${clearedAt}`,
      ]);
    });

    it('clears a leftover plain cookie at both the origin root and the base path', async () => {
      const response = await buildApp(basePathDeps()).request('/api/owner/whoami', {
        headers: { ...host, cookie: `ztab_session=${sessionId}` },
      });

      expect(response.headers.getSetCookie()).toEqual([`ztab_session=; Path=/; ${clearedAt}`, `ztab_session=; Path=/ztab/; ${clearedAt}`]);
    });

    it('clears a leftover __Host- cookie at the origin root and revokes the session it names', async () => {
      const revoked: Parameters<AppDeps['ownerAuth']['revokeSession']>[0][] = [];
      let session: OwnerSession = activeOwnerSession;
      const app = buildApp(
        basePathDeps({
          auditEvents: {
            ...deps.auditEvents,
            append: (event) => Promise.resolve({ ...event, seq: 1, payloadHash: 'payload', prevHash: 'prev', hash: 'hash' }),
          },
          ownerAuth: {
            ...ownerAuthRepository(),
            findSessionByHash: (hash) => Promise.resolve(hash === sessionId ? session : null),
            revokeSession: (input) => {
              revoked.push(input);
              session = { ...session, revokedAt: input.revokedAt };
              return Promise.resolve(session);
            },
          },
        }),
      );

      const leftover = await app.request('/api/owner/whoami', { headers: { ...host, cookie: `__Host-ztab_session=${sessionId}` } });
      const replay = await app.request('/api/owner/whoami', { headers: { ...host, cookie: `__Secure-ztab_session=${sessionId}` } });

      await expect(leftover.json()).resolves.toMatchObject({ ok: true, data: { actor: 'anonymous' } });
      expect(leftover.headers.getSetCookie()).toEqual([`__Host-ztab_session=; Path=/; ${clearedAt}; Secure`]);
      expect(revoked).toMatchObject([
        {
          id: activeOwnerSession.id,
          auditEvent: { action: 'owner.session_revoked', payload: { sessionId: activeOwnerSession.id, reason: 'legacy_cookie_name' } },
        },
      ]);
      expect(replay.status).toBe(401);
      await expect(replay.json()).resolves.toMatchObject({ ok: false, error: { details: { reason: 'session_expired' } } });
    });

    it('leaves an unknown or already revoked leftover __Host- session alone apart from clearing the cookie', async () => {
      const revokeSession = vi.fn(() => Promise.resolve(null));
      const app = buildApp(
        basePathDeps({
          ownerAuth: {
            ...ownerAuthRepository({ session: { ...activeOwnerSession, revokedAt: now } }),
            revokeSession,
          },
        }),
      );

      const revokedLeftover = await app.request('/api/owner/whoami', { headers: { ...host, cookie: `__Host-ztab_session=${sessionId}` } });
      const unknownLeftover = await app.request('/api/owner/whoami', { headers: { ...host, cookie: '__Host-ztab_session=unknown' } });

      expect(revokedLeftover.headers.getSetCookie()).toEqual([`__Host-ztab_session=; Path=/; ${clearedAt}; Secure`]);
      expect(unknownLeftover.headers.getSetCookie()).toEqual([`__Host-ztab_session=; Path=/; ${clearedAt}; Secure`]);
      expect(revokeSession).not.toHaveBeenCalled();
    });
  });

  it('writes one aggregate owner.auth_failed event per window once the owner failure bucket is full', async () => {
    const payloads: unknown[] = [];
    const claims: string[] = [];
    const app = buildApp(
      ownerReadyDeps({
        auditEvents: {
          ...deps.auditEvents,
          append: (event) => {
            payloads.push({ action: event.action, payload: event.payload });
            return Promise.resolve({ ...event, seq: payloads.length, payloadHash: 'payload', prevHash: 'prev', hash: 'hash' });
          },
        },
        rateLimits: {
          ...deps.rateLimits,
          peekFailedOwnerAuthentication: () => Promise.resolve(err(rateLimited('Rate limit exceeded', { bucket: 'failed_auth_owner_peer' }))),
          consumeFailedOwnerAuthentication: () => Promise.reject(new Error('a full bucket must not be consumed')),
          claimFailedOwnerAuthenticationOverflow: (input) => {
            claims.push(`${input.peerKey}:${String(input.limit)}`);
            return Promise.resolve(claims.length === 1);
          },
        },
      }),
    );
    const forgedOwner = { authorization: 'Bearer ztabo_00000000-0000-4000-8000-000000000102_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' };

    const statuses = [
      (await app.request('/api/credentials', { headers: forgedOwner })).status,
      (await app.request('/api/credentials', { headers: { cookie: 'ztab_session=forged' } })).status,
      (await app.request('/api/owner/sessions', { method: 'POST', headers: jsonType, body: JSON.stringify({ ownerToken: 1 }) })).status,
    ];

    expect(statuses).toEqual([429, 429, 429]);
    expect(claims).toEqual(['127.0.0.1:20', '127.0.0.1:20', '127.0.0.1:20']);
    expect(payloads).toEqual([
      { action: 'owner.auth_failed', payload: { peer: '127.0.0.1', reason: 'failed_auth_limit_reached', limit: 20 } },
    ]);
  });

  it('returns session_expired and clears the cookie for a known expired session even when the owner failure bucket is full', async () => {
    const fullBucket = {
      ...deps.rateLimits,
      peekFailedOwnerAuthentication: () => Promise.resolve(err(rateLimited('Rate limit exceeded', { bucket: 'failed_auth_owner_peer' }))),
    };
    const appFor = (session: OwnerSession) => buildApp(ownerReadyDeps({ rateLimits: fullBucket, ownerAuth: ownerAuthRepository({ session }) }));

    const idleExpired = await appFor({ ...activeOwnerSession, idleExpiresAt: now }).request('/api/credentials', { headers: sessionHeaders });
    const revoked = await appFor({ ...activeOwnerSession, revokedAt: now }).request('/api/owner/whoami', { headers: sessionHeaders });
    const unknown = await appFor(activeOwnerSession).request('/api/credentials', { headers: { cookie: 'ztab_session=unknown' } });

    for (const response of [idleExpired, revoked]) {
      expect(response.status).toBe(401);
      expect(response.headers.get('set-cookie')).toContain('ztab_session=;');
      await expect(response.json()).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized', details: { reason: 'session_expired' } } });
    }
    expect(unknown.status).toBe(429);
    expect(unknown.headers.get('set-cookie')).toBeNull();
  });

  it('audits invalid owner-session login attempts after checking the peer guard', async () => {
    const actions: string[] = [];
    const consumedPeers: string[] = [];
    const app = buildApp({
      ...deps,
      ownerAuthStatus: 'initialised',
      auditEvents: {
        ...deps.auditEvents,
        append: (event) => {
          actions.push(event.action);
          return Promise.resolve({ ...event, seq: actions.length, payloadHash: 'payload', prevHash: 'prev', hash: 'hash' });
        },
      },
      ownerAuth: {
        ...deps.ownerAuth,
        findActiveTokenById: (id) =>
          Promise.resolve({
            id,
            tokenHash: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12',
            createdAt: now,
            lastUsedAt: null,
            revokedAt: null,
          }),
      },
      rateLimits: {
        ...deps.rateLimits,
        peekFailedOwnerAuthentication: () => Promise.resolve(ok(undefined)),
        consumeFailedOwnerAuthentication: (input) => {
          consumedPeers.push(input.peerKey);
          return Promise.resolve(ok(undefined));
        },
      },
    });

    const response = await app.request('/api/owner/sessions', {
      method: 'POST',
      headers: jsonType,
      body: JSON.stringify({ ownerToken: 'ztabo_00000000-0000-4000-8000-000000000102_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' }),
    });
    const malformed = await app.request('/api/owner/sessions', {
      method: 'POST',
      headers: jsonType,
      body: JSON.stringify({ ownerToken: 123 }),
    });

    expect(response.status).toBe(401);
    expect(malformed.status).toBe(400);
    expect(actions).toEqual(['owner.auth_failed', 'owner.auth_failed']);
    expect(consumedPeers).toEqual(['127.0.0.1', '127.0.0.1']);
  });

  it('short-circuits owner-session login when the owner failure bucket is exhausted', async () => {
    const actions: string[] = [];
    const consumedPeers: string[] = [];
    const app = buildApp({
      ...deps,
      ownerAuthStatus: 'initialised',
      auditEvents: {
        ...deps.auditEvents,
        append: (event) => {
          actions.push(event.action);
          return Promise.resolve({ ...event, seq: actions.length, payloadHash: 'payload', prevHash: 'prev', hash: 'hash' });
        },
      },
      ownerAuth: {
        ...deps.ownerAuth,
        findActiveTokenById: (id) =>
          Promise.resolve({
            id,
            tokenHash: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12',
            createdAt: now,
            lastUsedAt: null,
            revokedAt: null,
          }),
      },
      rateLimits: {
        ...deps.rateLimits,
        peekFailedOwnerAuthentication: () => Promise.resolve(err(rateLimited('Too many failed owner logins'))),
        consumeFailedOwnerAuthentication: (input) => {
          consumedPeers.push(input.peerKey);
          return Promise.resolve(ok(undefined));
        },
      },
    });

    const response = await app.request('/api/owner/sessions', {
      method: 'POST',
      headers: jsonType,
      body: JSON.stringify({ ownerToken: 'ztabo_00000000-0000-4000-8000-000000000102_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' }),
    });

    expect(response.status).toBe(429);
    expect(actions).toEqual([]);
    expect(consumedPeers).toEqual([]);
  });

  it('resolves valid owner session cookies, refreshes idle expiry once per minute and logs out', async () => {
    const touched: string[] = [];
    const revoked: string[] = [];
    const sessionId = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
    const app = buildApp({
      ...deps,
      ownerAuthStatus: 'initialised',
      ownerAuth: {
        ...deps.ownerAuth,
        findSessionByHash: (hash) =>
          Promise.resolve(
            hash === sessionId
              ? {
                  id: '00000000-0000-4000-8000-000000000222',
                  sessionHash: sessionId,
                  ownerTokenId: '00000000-0000-4000-8000-000000000102',
                  createdAt: '2026-09-22T07:00:00.000Z',
                  lastSeenAt: '2026-09-22T07:58:00.000Z',
                  idleExpiresAt: '2026-09-22T08:28:00.000Z',
                  absoluteExpiresAt: '2026-09-22T20:00:00.000Z',
                  revokedAt: null,
                  peer: '127.0.0.1',
                }
              : null,
          ),
        touchSession: (input) => {
          touched.push(input.id);
          return Promise.resolve(null);
        },
        revokeSession: (input) => {
          revoked.push(input.id);
          return Promise.resolve(null);
        },
      },
    });

    const list = await app.request('/api/credentials', { headers: { cookie: `ztab_session=${sessionId}` } });
    const whoami = await app.request('/api/owner/whoami', { headers: { cookie: `ztab_session=${sessionId}` } });
    const logout = await app.request('/api/owner/sessions/current', {
      method: 'DELETE',
      headers: { cookie: `ztab_session=${sessionId}`, 'sec-fetch-site': 'same-origin' },
    });

    expect(list.status).toBe(200);
    expect(whoami.status).toBe(200);
    await expect(whoami.json()).resolves.toMatchObject({
      ok: true,
      data: {
        actor: 'owner',
        via: 'session',
        authId: '00000000-0000-4000-8000-000000000222',
        sessionExpiresAt: '2026-09-22T08:30:00.000Z',
      },
    });
    expect(logout.status).toBe(200);
    expect(logout.headers.get('set-cookie')).toContain('ztab_session=;');
    expect(touched).toEqual([
      '00000000-0000-4000-8000-000000000222',
      '00000000-0000-4000-8000-000000000222',
      '00000000-0000-4000-8000-000000000222',
    ]);
    expect(revoked).toEqual(['00000000-0000-4000-8000-000000000222']);
  });

  it('tries later owner session cookie candidates before counting an auth failure', async () => {
    const audit: string[] = [];
    const app = buildApp(ownerReadyDeps({
      auditEvents: {
        ...deps.auditEvents,
        append: (event) => {
          audit.push(event.action);
          return Promise.resolve({ ...event, seq: audit.length, payloadHash: 'payload', prevHash: 'prev', hash: 'hash' });
        },
      },
    }));

    const whoami = await app.request('/api/owner/whoami', { headers: { cookie: `ztab_session=bogus; ztab_session=${sessionId}` } });
    const verified = await app.request('/api/audit/verify', {
      method: 'POST',
      headers: { cookie: `ztab_session=bogus; ztab_session=${sessionId}`, 'sec-fetch-site': 'same-origin' },
    });

    expect(whoami.status).toBe(200);
    expect(whoami.headers.get('set-cookie')).toBeNull();
    expect(verified.status).toBe(200);
    expect(verified.headers.get('set-cookie')).toBeNull();
    expect(audit).not.toContain('owner.auth_failed');
  });

  it('lists and revokes all active owner sessions', async () => {
    const app = buildApp(ownerReadyDeps());

    const list = await app.request('/api/owner/sessions', { headers: { cookie: `ztab_session=${sessionId}` } });
    const revoke = await app.request('/api/owner/sessions/revoke-all', {
      method: 'POST',
      headers: { cookie: `ztab_session=${sessionId}`, 'sec-fetch-site': 'same-origin' },
    });

    expect(list.status).toBe(200);
    await expect(list.json()).resolves.toMatchObject({
      ok: true,
      data: {
        sessions: [
          {
            idPrefix: '00000000',
            peer: '127.0.0.1',
            current: true,
          },
        ],
      },
    });
    expect(revoke.status).toBe(200);
    await expect(revoke.json()).resolves.toEqual({ ok: true, data: { revoked: 1 } });
    expect(revoke.headers.get('set-cookie')).toContain('ztab_session=;');
  });

  it('rotates the owner token, revokes sessions and rejects the old token immediately', async () => {
    const actions: string[] = [];
    let currentToken: OwnerToken = activeOwnerToken;
    let revokedSessions = 0;
    const app = buildApp(ownerReadyDeps({
      auditEvents: {
        ...deps.auditEvents,
        append: (event) => {
          actions.push(event.action);
          return Promise.resolve({ ...event, seq: actions.length, payloadHash: 'payload', prevHash: 'prev', hash: 'hash' });
        },
      },
      ids: {
        nextId: (() => {
          const ids = ['00000000-0000-4000-8000-000000000333', '00000000-0000-4000-8000-000000000334'];
          let index = 0;
          return () => ids[index++] ?? '00000000-0000-4000-8000-000000000399';
        })(),
      },
      ownerAuth: {
        ...deps.ownerAuth,
        findActiveTokenById: (id) => Promise.resolve(id === currentToken.id ? currentToken : null),
        rotate: (input) => {
          currentToken = input.token;
          revokedSessions = 1;
          actions.push(input.auditEvent.action);
          return Promise.resolve({ ok: true, token: input.token });
        },
      },
    }));

    const rotated = await app.request('/api/owner/token/rotate', { method: 'POST', headers: ownerHeaders });
    const oldToken = await app.request('/api/credentials', { headers: ownerHeaders });

    expect(rotated.status).toBe(200);
    await expect(rotated.json()).resolves.toEqual({
      ok: true,
      data: {
        ownerToken: 'ztabo_00000000-0000-4000-8000-000000000333_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      },
    });
    expect(rotated.headers.get('set-cookie')).toContain('ztab_session=;');
    expect(oldToken.status).toBe(401);
    expect(actions).toEqual(['owner.token_rotated', 'owner.auth_failed']);
    expect(revokedSessions).toBe(1);
  });

  it('refuses owner token rotation to a cookie session and keeps the session and token intact', async () => {
    const rotate = vi.fn(() => Promise.reject(new Error('rotate must not be called')));
    const app = buildApp(ownerReadyDeps({ ownerAuth: { ...ownerAuthRepository(), rotate } }));

    const response = await app.request('/api/owner/token/rotate', {
      method: 'POST',
      headers: { ...sessionHeaders, 'sec-fetch-site': 'same-origin' },
    });

    expect(response.status).toBe(403);
    expect(response.headers.get('set-cookie')).toBeNull();
    await expect(response.json()).resolves.toEqual({
      ok: false,
      error: {
        code: 'forbidden',
        message: 'Owner token rotation requires the owner token',
        details: { reason: 'owner_token_required', remedy: 'run ztab owner rotate with the owner token file' },
      },
    });
    expect(rotate).not.toHaveBeenCalled();
  });

  it('allows cookie-authenticated mutations from an allowed origin', async () => {
    const revoked: string[] = [];
    const sessionId = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
    const response = await buildApp({
      ...deps,
      ownerAuthStatus: 'initialised',
      ownerAuth: {
        ...deps.ownerAuth,
        findSessionByHash: () =>
          Promise.resolve({
            id: '00000000-0000-4000-8000-000000000222',
            sessionHash: sessionId,
            ownerTokenId: '00000000-0000-4000-8000-000000000102',
            createdAt: '2026-09-22T07:00:00.000Z',
            lastSeenAt: now,
            idleExpiresAt: '2026-09-22T08:30:00.000Z',
            absoluteExpiresAt: '2026-09-22T20:00:00.000Z',
            revokedAt: null,
            peer: '127.0.0.1',
          }),
        revokeSession: (input) => {
          revoked.push(input.id);
          return Promise.resolve(null);
        },
      },
    }).request('/api/owner/sessions/current', {
      method: 'DELETE',
      headers: { cookie: `ztab_session=${sessionId}`, origin: 'http://localhost:47310' },
    });

    expect(response.status).toBe(200);
    expect(revoked).toEqual(['00000000-0000-4000-8000-000000000222']);
  });

  it('returns not found for invalid owner route ids after authenticating the owner', async () => {
    const app = buildApp({
      ...deps,
      ownerAuthStatus: 'initialised',
      ownerAuth: {
        ...deps.ownerAuth,
        findActiveTokenById: (id) =>
          Promise.resolve({
            id,
            tokenHash: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12',
            createdAt: now,
            lastUsedAt: null,
            revokedAt: null,
          }),
      },
    });

    const operation = await app.request('/api/operations/not-a-uuid', { headers: ownerHeaders });
    const operationUndo = await app.request('/api/operations/not-a-uuid/undo', { method: 'POST', headers: ownerHeaders });
    const operationRetry = await app.request('/api/operations/not-a-uuid/retry', {
      method: 'POST',
      headers: { ...ownerHeaders, ...jsonType },
      body: JSON.stringify({}),
    });
    const credentialRevoke = await app.request('/api/credentials/not-a-uuid/revoke', { method: 'POST', headers: ownerHeaders });

    expect(operation.status).toBe(404);
    expect(operationUndo.status).toBe(404);
    expect(operationRetry.status).toBe(404);
    expect(credentialRevoke.status).toBe(404);
  });

  it('rejects expired sessions and malformed authorization wins over a valid cookie', async () => {
    const sessionId = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
    const app = buildApp({
      ...deps,
      ownerAuthStatus: 'initialised',
      auditEvents: {
        ...deps.auditEvents,
        append: (event) => Promise.resolve({ ...event, seq: 1, payloadHash: 'payload', prevHash: 'prev', hash: 'hash' }),
      },
      ownerAuth: {
        ...deps.ownerAuth,
        findSessionByHash: () =>
          Promise.resolve({
            id: '00000000-0000-4000-8000-000000000222',
            sessionHash: sessionId,
            ownerTokenId: '00000000-0000-4000-8000-000000000102',
            createdAt: '2026-09-22T07:00:00.000Z',
            lastSeenAt: '2026-09-22T07:10:00.000Z',
            idleExpiresAt: '2026-09-22T07:40:00.000Z',
            absoluteExpiresAt: '2026-09-22T20:00:00.000Z',
            revokedAt: null,
            peer: '127.0.0.1',
          }),
      },
    });

    const expired = await app.request('/api/credentials', { headers: { cookie: `ztab_session=${sessionId}` } });
    const malformed = await app.request('/api/credentials', {
      headers: { authorization: 'Bearer nope', cookie: `ztab_session=${sessionId}` },
    });

    expect(expired.status).toBe(401);
    expect(expired.headers.get('set-cookie')).toContain('ztab_session=;');
    await expect(expired.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'unauthorized', details: { reason: 'session_expired' } },
    });
    expect(malformed.status).toBe(401);
    await expect(malformed.json()).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
  });

  it('revokes a session replayed from a different peer', async () => {
    const revoked: Array<{ id: string; reason: unknown }> = [];
    const response = await buildApp({
      ...deps,
      ownerAuthStatus: 'initialised',
      peerAddress: () => '127.0.0.1',
      auditEvents: {
        ...deps.auditEvents,
        append: (event) => Promise.resolve({ ...event, seq: 1, payloadHash: 'payload', prevHash: 'prev', hash: 'hash' }),
      },
      rateLimits: {
        ...deps.rateLimits,
        consumeFailedOwnerAuthentication: () => Promise.resolve(ok(undefined)),
      },
      ownerAuth: {
        ...deps.ownerAuth,
        findSessionByHash: () => Promise.resolve({ ...activeOwnerSession, peer: '100.64.0.2' }),
        revokeSession: (input) => {
          revoked.push({ id: input.id, reason: input.auditEvent.payload });
          return Promise.resolve({ ...activeOwnerSession, revokedAt: input.revokedAt });
        },
      },
    }).request('/api/credentials', { headers: sessionHeaders });

    expect(response.status).toBe(401);
    expect(response.headers.get('set-cookie')).toContain('ztab_session=;');
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'unauthorized', details: { reason: 'session_expired' } },
    });
    expect(revoked).toEqual([
      {
        id: activeOwnerSession.id,
        reason: { sessionId: activeOwnerSession.id, peer: '127.0.0.1', reason: 'session_expired' },
      },
    ]);
  });

  it('bounds peer-mismatch failure auditing when the owner failure bucket is full', async () => {
    const reasons: unknown[] = [];
    const app = buildApp(ownerReadyDeps({
      ownerAuth: ownerAuthRepository({ session: { ...activeOwnerSession, peer: '100.64.0.2' } }),
      rateLimits: {
        ...deps.rateLimits,
        peekFailedOwnerAuthentication: () => Promise.resolve(err(rateLimited('Rate limit exceeded', { bucket: 'failed_auth_owner_peer' }))),
        claimFailedOwnerAuthenticationOverflow: () => Promise.resolve(reasons.length === 0),
      },
      auditEvents: {
        ...deps.auditEvents,
        append: (event) => {
          if (event.action === 'owner.auth_failed') reasons.push(event.payload);
          return Promise.resolve({ ...event, seq: reasons.length, payloadHash: 'payload', prevHash: 'prev', hash: 'hash' });
        },
      },
    }));

    for (let index = 0; index < 3; index += 1) {
      const response = await app.request('/api/credentials', { headers: sessionHeaders });
      expect(response.status).toBe(401);
      await expect(response.json()).resolves.toMatchObject({ error: { details: { reason: 'session_expired' } } });
    }
    expect(reasons).toEqual([{ peer: '127.0.0.1', reason: 'failed_auth_limit_reached', limit: 20 }]);
  });

  it('rejects a session past its absolute expiry even while its idle window is open', async () => {
    const appFor = (session: OwnerSession) =>
      buildApp({
        ...deps,
        ownerAuthStatus: 'initialised',
        auditEvents: {
          ...deps.auditEvents,
          append: (event) => Promise.resolve({ ...event, seq: 1, payloadHash: 'payload', prevHash: 'prev', hash: 'hash' }),
        },
        ownerAuth: ownerAuthRepository({ session }),
      });
    const absoluteElapsed = await appFor({
      ...activeOwnerSession,
      idleExpiresAt: '2026-09-22T08:29:00.000Z',
      absoluteExpiresAt: '2026-09-22T07:00:00.000Z',
    }).request('/api/credentials', { headers: sessionHeaders });
    const idleBoundary = await appFor({ ...activeOwnerSession, idleExpiresAt: now }).request('/api/credentials', {
      headers: sessionHeaders,
    });

    for (const response of [absoluteElapsed, idleBoundary]) {
      expect(response.status).toBe(401);
      expect(response.headers.get('set-cookie')).toContain('ztab_session=;');
      await expect(response.json()).resolves.toMatchObject({
        ok: false,
        error: { code: 'unauthorized', details: { reason: 'session_expired' } },
      });
    }
  });

  it('refuses a remote-peer session cookie once remote owner access is off without revoking it', async () => {
    const revokeSession = vi.fn(() => Promise.reject(new Error('revokeSession must not be called')));
    const response = await buildApp({
      ...deps,
      ownerAuthStatus: 'initialised',
      ownerAllowRemote: false,
      peerAddress: () => '10.0.0.5',
      ownerAuth: { ...ownerAuthRepository({ session: { ...activeOwnerSession, peer: '10.0.0.5' } }), revokeSession },
    }).request('/api/credentials', { headers: sessionHeaders });

    expect(response.status).toBe(403);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden', details: { reason: 'owner_peer_denied' } },
    });
    expect(revokeSession).not.toHaveBeenCalled();
  });

  it('requires same-origin signals for cookie-authenticated mutations', async () => {
    const sessionId = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
    const app = buildApp({
      ...deps,
      ownerAuthStatus: 'initialised',
      ownerAuth: {
        ...deps.ownerAuth,
        findSessionByHash: () =>
          Promise.resolve({
            id: '00000000-0000-4000-8000-000000000222',
            sessionHash: sessionId,
            ownerTokenId: '00000000-0000-4000-8000-000000000102',
            createdAt: '2026-09-22T07:00:00.000Z',
            lastSeenAt: now,
            idleExpiresAt: '2026-09-22T08:30:00.000Z',
            absoluteExpiresAt: '2026-09-22T20:00:00.000Z',
            revokedAt: null,
            peer: '127.0.0.1',
          }),
      },
    });

    const missingSignal = await app.request('/api/credentials', {
      method: 'POST',
      headers: { ...jsonType, cookie: `ztab_session=${sessionId}` },
      body: JSON.stringify({}),
    });
    const crossSiteForm = await app.request('/api/credentials', {
      method: 'POST',
      headers: { cookie: `ztab_session=${sessionId}`, 'content-type': 'text/plain', 'sec-fetch-site': 'cross-site' },
      body: '{}',
    });
    const dnsRebinding = await app.request('/api/credentials', {
      method: 'POST',
      headers: { ...jsonType, cookie: `ztab_session=${sessionId}`, host: 'evil.example.test', 'sec-fetch-site': 'same-origin' },
      body: JSON.stringify({}),
    });

    expect(missingSignal.status).toBe(403);
    expect(crossSiteForm.status).toBe(403);
    expect(dnsRebinding.status).toBe(403);
  });

  it('treats agent bearers as agents even when owner-shaped cookies are present and rejects malformed authorization', async () => {
    const credential: Credential = {
      id: '00000000-0000-4000-8000-000000000002',
      name: 'agent',
      secretHash: 'hash:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12',
      connectionId: '00000000-0000-4000-8000-000000000001',
      executionMode: 'approval',
      grants: [],
      expiresAt: null,
      rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1200, googleCallsPerDay: 20000 },
      allowHighRiskAuto: false,
      revokedAt: null,
      createdAt: now,
      lastUsedAt: now,
    };
    const app = buildApp({
      ...deps,
      ownerAuthStatus: 'initialised',
      credentials: { ...deps.credentials, findById: () => Promise.resolve(credential) },
    });

    const agent = await app.request('/api/credentials', {
      headers: { authorization: `Bearer ${token}`, cookie: `ztab_session=${ownerToken}` },
    });
    const malformed = await app.request('/api/credentials', {
      headers: { authorization: 'Bearer nope', cookie: `ztab_session=${ownerToken}` },
    });

    expect(agent.status).toBe(403);
    await expect(agent.json()).resolves.toMatchObject({ ok: false, error: { code: 'forbidden' } });
    expect(malformed.status).toBe(401);
    await expect(malformed.json()).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
  });

  it('treats a bearer-bearing loopback request as an agent on owner-only routes', async () => {
    const app = buildApp({
      ...deps,
      credentials: { ...deps.credentials, findById: () => Promise.resolve(credential) },
    });
    const headers = { authorization: `Bearer ${token}`, ...jsonType };

    const approve = await app.request('/api/projects/00000000-0000-4000-8000-000000000001/approve', {
      method: 'POST',
      headers,
      body: JSON.stringify({ expectedProjectHash: 'hash' }),
    });
    const issue = await app.request('/api/credentials', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        name: 'agent',
        connectionId: connection.id,
        executionMode: 'approval',
        grants: [{ operationId: 'gmail.messages.list', constraints: {} }],
      }),
    });

    expect(approve.status).toBe(403);
    expect(issue.status).toBe(403);
    await expect(approve.json()).resolves.toMatchObject({ ok: false, error: { code: 'forbidden' } });
    await expect(issue.json()).resolves.toMatchObject({ ok: false, error: { code: 'forbidden' } });
  });

  it('returns unauthorized before resolving protected read routes with an invalid bearer', async () => {
    const app = buildApp(ownerReadyDeps());
    const headers = { authorization: 'Bearer ztab_unknown_secret' };

    const audit = await app.request('/api/audit/verify', { method: 'POST', headers });
    const projects = await app.request('/api/projects', { headers });
    const create = await app.request('/api/projects', {
      method: 'POST',
      headers: { ...headers, ...jsonType },
      body: JSON.stringify({ name: 'batch' }),
    });

    for (const response of [audit, projects, create]) {
      expect(response.status).toBe(401);
      await expect(response.json()).resolves.toMatchObject({
        ok: false,
        error: { code: 'unauthorized' },
      });
    }
  });

  it('hides operation records that belong to another credential from agents', async () => {
    const foreignProject: Project = {
      id: '00000000-0000-4000-8000-000000000020',
      name: 'foreign',
      credentialId: '00000000-0000-4000-8000-000000000099',
      connectionId: credential.connectionId,
      status: 'executed',
      note: null,
      createdAt: now,
      submittedAt: now,
      decidedAt: now,
      startedAt: now,
      finishedAt: now,
      expiresAt: null,
      projectHash: 'hash',
      previewedAt: null,
      boundExecutionMode: null,
      boundAllowHighRiskAuto: null,
    };
    const foreignOperation: OperationRecordPlaintext = {
      id: '00000000-0000-4000-8000-000000000021',
      projectId: foreignProject.id,
      sequence: 1,
      operationId: 'gmail.messages.modify',
      kind: 'write',
      clientRef: null,
      input: { id: 'message-1' },
      inputHash: 'hash',
      status: 'executed',
      preState: { labels: ['INBOX'] },
      preStateHash: 'pre-hash',
      preStatePurgedAt: null,
      preview: null,
      previewedAt: null,
      resultPreview: null,
      result: { id: 'message-1' },
      error: null,
      attempts: 1,
      undoesOperationId: null,
      undoneByOperationId: null,
      boundRegistryVersion: null,
      proposedAt: now,
      decidedAt: now,
      startedAt: now,
      finishedAt: now,
    };
    const response = await buildApp({
      ...deps,
      credentials: { ...deps.credentials, findById: () => Promise.resolve(credential) },
      projects: { ...deps.projects, findById: () => Promise.resolve(foreignProject) },
      operationRecords: { ...deps.operationRecords, findById: () => Promise.resolve(foreignOperation) },
    }).request(`/api/operations/${foreignOperation.id}`, {
      headers: { authorization: `Bearer ${token}` },
    });

    expect(response.status).toBe(404);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('hides standalone read operation records from agents', async () => {
    const readOperation: OperationRecordPlaintext = {
      id: '00000000-0000-4000-8000-000000000022',
      projectId: null,
      sequence: null,
      operationId: 'gmail.messages.list',
      kind: 'read',
      clientRef: null,
      input: {},
      inputHash: 'hash',
      status: 'executed',
      preState: null,
      preStateHash: null,
      preStatePurgedAt: null,
      preview: null,
      previewedAt: null,
      resultPreview: null,
      result: { messages: [] },
      error: null,
      attempts: 1,
      undoesOperationId: null,
      undoneByOperationId: null,
      boundRegistryVersion: null,
      proposedAt: now,
      decidedAt: now,
      startedAt: now,
      finishedAt: now,
    };
    const response = await buildApp({
      ...deps,
      credentials: { ...deps.credentials, findById: () => Promise.resolve(credential) },
      operationRecords: { ...deps.operationRecords, findById: () => Promise.resolve(readOperation) },
    }).request(`/api/operations/${readOperation.id}`, {
      headers: { authorization: `Bearer ${token}` },
    });

    expect(response.status).toBe(404);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('treats an unknown bearer token as unauthorized on the registry route', async () => {
    const response = await buildApp(deps).request('/api/registry/operations', {
      headers: { authorization: 'Bearer ztab_unknown_secret' },
    });

    expect(response.status).toBe(401);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'unauthorized' },
    });
  });

  it('issues credentials with absence-widening warnings through the route', async () => {
    const created: Credential[] = [];
    const response = await buildApp(ownerReadyDeps({
      registry: warningRegistry,
      connections: {
        ...deps.connections,
        findById: () =>
          Promise.resolve({
            id: '00000000-0000-4000-8000-000000000001',
            label: 'personal',
            accountEmail: 'owner@example.com',
            providers: ['gmail'],
            grantedScopes: ['gmail.readonly'],
            refreshToken: 'refresh',
            accessToken: null,
            accessTokenExpiresAt: null,
            status: 'active',
            createdAt: now,
            lastRefreshedAt: now,
            lastUsedAt: now,
          }),
      },
      credentials: {
        ...deps.credentials,
        create: (value: Credential) => {
          created.push(value);
          return Promise.resolve(value);
        },
      },
      auditEvents: {
        ...deps.auditEvents,
        append: (event) =>
          Promise.resolve({
            ...event,
            seq: 1,
            payloadHash: 'payload-hash',
            prevHash: 'prev-hash',
            hash: 'hash',
          }),
      },
    })).request('/api/credentials', {
      method: 'POST',
      headers: { ...ownerHeaders, ...jsonType },
      body: JSON.stringify({
        name: 'reader',
        connectionId: '00000000-0000-4000-8000-000000000001',
        executionMode: 'approval',
        grants: [
          {
            operationId: 'gmail.messages.list',
            constraints: {
              q: { kind: 'pattern', regex: 'inbox' },
              labelIds: { kind: 'one_of', values: ['Label_1'] },
              includeSpamTrash: { kind: 'exact', value: false },
            },
          },
          {
            operationId: 'gmail.messages.get',
            constraints: {
              id: { kind: 'pattern', regex: '.+' },
              format: { kind: 'exact', value: 'metadata' },
            },
          },
        ],
      }),
    });

    expect(response.status).toBe(200);
    const payload = z.unknown().parse(await response.json());
    expect(payload).toMatchObject({
      ok: true,
      data: {
        token: 'ztab_123e4567-e89b-42d3-a456-426614174000_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        warnings: [
          { operationId: 'gmail.messages.list', path: 'q' },
          { operationId: 'gmail.messages.list', path: 'labelIds' },
          { operationId: 'gmail.messages.list', path: 'includeSpamTrash' },
          { operationId: 'gmail.messages.get', path: 'format' },
        ],
      },
    });
    expect(created[0]?.secretHash).toBe('hash:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
  });

  it('serves credential list and revoke envelopes', async () => {
    const listResponse = await buildApp(ownerReadyDeps({
      credentials: { ...deps.credentials, list: () => Promise.resolve([credential]) },
    })).request('/api/credentials', { headers: ownerHeaders });

    await expect(listResponse.json()).resolves.toMatchObject({
      ok: true,
      data: [{ id: credential.id, name: credential.name }],
    });

    const revokeResponse = await buildApp(ownerReadyDeps()).request(`/api/credentials/${credential.id}/revoke`, {
      method: 'POST',
      headers: ownerHeaders,
    });

    expect(revokeResponse.status).toBe(404);
    await expect(revokeResponse.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('serves project lifecycle route envelopes for an agent bearer', async () => {
    const project: Project = {
      id: '00000000-0000-4000-8000-000000000010',
      name: 'batch',
      credentialId: credential.id,
      connectionId: credential.connectionId,
      status: 'draft',
      note: null,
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
    };
    const operation: OperationRecordPlaintext = {
      id: '00000000-0000-4000-8000-000000000011',
      projectId: project.id,
      sequence: null,
      operationId: 'gmail.messages.modify',
      kind: 'write',
      clientRef: null,
      input: { id: 'message-1' },
      inputHash: 'hash',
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
      boundRegistryVersion: null,
      proposedAt: now,
      decidedAt: null,
      startedAt: null,
      finishedAt: null,
    };
    const routeCredential: Credential = {
      ...credential,
      grants: [{ operationId: operation.operationId, constraints: { id: { kind: 'pattern', regex: '.+' } } }],
    };
    const writeMeta = {
      id: operation.operationId,
      provider: 'gmail',
      version: '1',
      title: 'Modify message',
      scopes: ['gmail.modify'],
      input: z.strictObject({ id: z.string() }),
      constrainable: [{ path: 'id' }],
      idempotent: true,
      custody: 'google',
      readOnly: false,
      reversible: true,
      undoReversible: true,
      riskClass: 'medium',
    } satisfies ConnectionOperationMeta;
    const routeDeps: AppDeps = {
      ...deps,
      credentials: { ...deps.credentials, findById: () => Promise.resolve(routeCredential) },
      connections: {
        ...deps.connections,
        findById: () =>
          Promise.resolve({
            id: z.uuid().parse(routeCredential.connectionId),
            label: 'personal',
            accountEmail: 'owner@example.com',
            providers: ['gmail'],
            grantedScopes: ['gmail.modify'],
            refreshToken: 'refresh',
            accessToken: null,
            accessTokenExpiresAt: null,
            status: 'active',
            createdAt: now,
            lastRefreshedAt: now,
            lastUsedAt: now,
          }),
      },
      auditEvents: {
        ...deps.auditEvents,
        append: (event) =>
          Promise.resolve({
            ...event,
            seq: 1,
            payloadHash: 'payload-hash',
            prevHash: 'prev-hash',
            hash: 'hash',
          }),
      },
      registry: {
        ...deps.registry,
        get: (id) =>
          id === operation.operationId
            ? ({
                meta: writeMeta,
                handlers: {
                  resourceSelector: () => [],
                  execute: () => Promise.resolve(ok({})),
                  preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
                  captureState: () => Promise.resolve(ok({})),
                  undo: () => Promise.resolve(ok({})),
                },
              } satisfies ConnectionOperationDescriptor)
            : null,
      },
      projects: {
        ...deps.projects,
        create: (value) => Promise.resolve({ ...value, id: project.id }),
        findById: () => Promise.resolve(project),
        listByCredentialId: () => Promise.resolve([project]),
        freezeAndSubmit: () =>
          Promise.resolve({
            ok: true,
            project: { ...project, status: 'submitted', submittedAt: now, expiresAt: now, projectHash: 'hash' },
          }),
        cancel: () => Promise.resolve({ ok: true, project: { ...project, status: 'cancelled' } }),
      },
      operationRecords: {
        ...deps.operationRecords,
        createProposed: () => Promise.resolve({ record: operation, created: true }),
        findById: () => Promise.resolve(operation),
        listByProjectId: () => Promise.resolve([operation]),
      },
    };
    const app = buildApp(routeDeps);
    const headers = { authorization: `Bearer ${token}` };

    const create = await app.request('/api/projects', {
      method: 'POST',
      headers: { ...headers, ...jsonType },
      body: JSON.stringify({ name: 'batch' }),
    });
    await expect(create.json()).resolves.toMatchObject({ ok: true, data: { project: { id: project.id } } });

    const list = await app.request('/api/projects', { headers });
    await expect(list.json()).resolves.toMatchObject({ ok: true, data: [{ id: project.id }] });

    const show = await app.request(`/api/projects/${project.id}`, { headers });
    await expect(show.json()).resolves.toMatchObject({ ok: true, data: { operations: [{ id: operation.id }] } });

    const showOperation = await app.request(`/api/operations/${operation.id}`, { headers });
    await expect(showOperation.json()).resolves.toMatchObject({ ok: true, data: { id: operation.id } });

    const propose = await app.request(`/api/projects/${project.id}/operations`, {
      method: 'POST',
      headers: { ...headers, ...jsonType },
      body: JSON.stringify({ operationId: operation.operationId, input: { id: 'message-1' } }),
    });
    await expect(propose.json()).resolves.toMatchObject({
      ok: true,
      data: { records: [{ id: operation.id }], created: true },
    });

    const submit = await app.request(`/api/projects/${project.id}/submit`, { method: 'POST', headers });
    await expect(submit.json()).resolves.toMatchObject({ ok: true, data: { executorEnqueued: false } });

    const emptySubmitBody = await app.request(`/api/projects/${project.id}/submit`, {
      method: 'POST',
      headers: { ...headers, ...jsonType },
      body: JSON.stringify({}),
    });
    await expect(emptySubmitBody.json()).resolves.toMatchObject({ ok: true, data: { executorEnqueued: false } });

    const staleSubmit = await app.request(`/api/projects/${project.id}/submit`, {
      method: 'POST',
      headers: { ...headers, ...jsonType },
      body: JSON.stringify({ allowStale: true }),
    });
    await expect(staleSubmit.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Invalid project submit request' },
    });

    const cancel = await app.request(`/api/projects/${project.id}/cancel`, { method: 'POST', headers });
    await expect(cancel.json()).resolves.toMatchObject({ ok: true, data: { project: { status: 'cancelled' } } });
  });

  it('serves immediate read route envelopes for an agent bearer', async () => {
    const readOperation: OperationRecordPlaintext = {
      id: '00000000-0000-4000-8000-000000000012',
      projectId: null,
      sequence: null,
      operationId: 'gmail.messages.list',
      kind: 'read',
      clientRef: null,
      input: {},
      inputHash: 'hash',
      status: 'executed',
      preState: null,
      preStateHash: null,
      preStatePurgedAt: null,
      preview: null,
      previewedAt: null,
      resultPreview: null,
      result: { messages: [] },
      error: null,
      attempts: 1,
      undoesOperationId: null,
      undoneByOperationId: null,
      boundRegistryVersion: '1',
      proposedAt: now,
      decidedAt: null,
      startedAt: now,
      finishedAt: now,
    };
    const response = await buildApp({
      ...deps,
      credentials: { ...deps.credentials, findById: () => Promise.resolve(credential) },
      connections: {
        ...deps.connections,
        findById: () =>
          Promise.resolve({
            id: z.uuid().parse(credential.connectionId),
            label: 'personal',
            accountEmail: 'owner@example.com',
            providers: ['gmail'],
            grantedScopes: ['gmail.readonly'],
            refreshToken: 'refresh',
            accessToken: null,
            accessTokenExpiresAt: null,
            status: 'active',
            createdAt: now,
            lastRefreshedAt: now,
            lastUsedAt: now,
          }),
      },
      auditEvents: {
        ...deps.auditEvents,
        append: (event) =>
          Promise.resolve({
            ...event,
            seq: 1,
            payloadHash: 'payload-hash',
            prevHash: 'prev-hash',
            hash: 'hash',
          }),
      },
      registry: {
        ...warningRegistry,
        get: (id) =>
          id === messagesListMeta.id
            ? ({
                meta: messagesListMeta,
                handlers: {
                  resourceSelector: () => [],
                  execute: () => Promise.resolve(ok({ messages: [] })),
                  preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
                },
              } satisfies ConnectionOperationDescriptor)
            : warningRegistry.get(id),
      },
      operationRecords: {
        ...deps.operationRecords,
        create: () => Promise.resolve({ ...readOperation, status: 'executing', result: null, finishedAt: null }),
        finishExecution: () => Promise.resolve(readOperation),
      },
    }).request('/api/read', {
      method: 'POST',
      headers: { ...jsonType, authorization: `Bearer ${token}` },
      body: JSON.stringify({ operationId: 'gmail.messages.list', input: {} }),
    });

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({
      ok: true,
      data: { operationId: 'gmail.messages.list', operationRecordId: readOperation.id, result: { messages: [] } },
    });
  });

  it('requires a bearer on agent-only routes', async () => {
    const app = buildApp(deps);
    const projectId = '00000000-0000-4000-8000-000000000010';
    const responses = await Promise.all([
      app.request('/api/read', {
        method: 'POST',
        headers: jsonType,
        body: JSON.stringify({ operationId: 'gmail.messages.list', input: {} }),
      }),
      app.request('/api/projects', {
        method: 'POST',
        headers: jsonType,
        body: JSON.stringify({ name: 'batch' }),
      }),
      app.request(`/api/projects/${projectId}/operations`, {
        method: 'POST',
        headers: jsonType,
        body: JSON.stringify({ operationId: 'gmail.messages.modify', input: { id: 'msg-1' } }),
      }),
      app.request(`/api/projects/${projectId}/submit`, { method: 'POST' }),
    ]);

    for (const response of responses) {
      expect(response.status).toBe(401);
      await expect(response.json()).resolves.toMatchObject({
        ok: false,
        error: { code: 'unauthorized', message: 'Authentication required' },
      });
    }
  });

  it('uses the same unauthorized envelope for missing malformed and unknown agent bearers', async () => {
    const app = buildApp(deps);
    const requests = [
      {},
      { authorization: 'Basic nope' },
      { authorization: `Bearer ${token}` },
    ];
    const responses: Response[] = [];
    for (const headers of requests) {
      responses.push(
        await app.request('/api/read', {
          method: 'POST',
          headers: { ...jsonType, ...headers },
          body: JSON.stringify({ operationId: 'gmail.messages.list', input: {} }),
        }),
      );
    }
    const envelopes: unknown[] = [];
    for (const response of responses) {
      envelopes.push(await response.json());
    }

    expect(responses.map((response) => response.status)).toEqual([401, 401, 401]);
    expect(envelopes).toEqual([
      { ok: false, error: { code: 'unauthorized', message: 'Authentication required' } },
      { ok: false, error: { code: 'unauthorized', message: 'Authentication required' } },
      { ok: false, error: { code: 'unauthorized', message: 'Authentication required' } },
    ]);
  });

  it('returns agent denial taxonomy through project operation routes', async () => {
    const project: Project = {
      id: '00000000-0000-4000-8000-000000000010',
      name: 'denials',
      credentialId: credential.id,
      connectionId: credential.connectionId,
      status: 'draft',
      note: null,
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
    };
    const writeMeta = {
      id: 'gmail.messages.modify',
      provider: 'gmail',
      version: '1',
      title: 'Modify message',
      scopes: ['gmail.modify'],
      input: z.strictObject({ id: z.string(), label: z.string().optional() }),
      constrainable: [{ path: 'id' }, { path: 'label' }],
      idempotent: true,
      custody: 'google',
      readOnly: false,
      reversible: true,
      undoReversible: true,
      riskClass: 'medium',
    } satisfies ConnectionOperationMeta;
    const irreversibleMeta = {
      ...writeMeta,
      id: 'gmail.messages.send',
      title: 'Send message',
      idempotent: false,
      custody: 'google',
      reversible: false,
      riskClass: 'irreversible',
    } satisfies ConnectionOperationMeta;
    const routeDeps: AppDeps = {
      ...deps,
      credentials: { ...deps.credentials, findById: () => Promise.resolve(credential) },
      connections: {
        ...deps.connections,
        findById: () =>
          Promise.resolve({
            id: z.uuid().parse(credential.connectionId),
            label: 'personal',
            accountEmail: 'owner@example.com',
            providers: ['gmail'],
            grantedScopes: ['gmail.modify'],
            refreshToken: 'refresh',
            accessToken: null,
            accessTokenExpiresAt: null,
            status: 'active',
            createdAt: now,
            lastRefreshedAt: now,
            lastUsedAt: now,
          }),
      },
      auditEvents: {
        ...deps.auditEvents,
        append: (event) =>
          Promise.resolve({
            ...event,
            seq: 1,
            payloadHash: 'payload-hash',
            prevHash: 'prev-hash',
            hash: 'hash',
          }),
      },
      projects: { ...deps.projects, findById: () => Promise.resolve(project) },
      registry: {
        ...deps.registry,
        get: (id) => {
          const meta = id === writeMeta.id ? writeMeta : id === irreversibleMeta.id ? irreversibleMeta : null;
          return meta === null ? null : descriptor(meta);
        },
      },
    };
    const app = buildApp(routeDeps);
    const headers = { ...jsonType, authorization: `Bearer ${token}` };

    const forbiddenResponse = await app.request(`/api/projects/${project.id}/operations`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ operationId: writeMeta.id, input: { id: 'msg-1' } }),
    });

    const constrainedCredential = {
      ...credential,
      grants: [{ operationId: writeMeta.id, constraints: { id: { kind: 'pattern', regex: '.+' } } }],
    } satisfies Credential;
    const constraintResponse = await buildApp({
      ...routeDeps,
      credentials: { ...deps.credentials, findById: () => Promise.resolve(constrainedCredential) },
    }).request(`/api/projects/${project.id}/operations`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ operationId: writeMeta.id, input: { id: 'msg-1', label: 'unconstrained' } }),
    });

    const autoCredential = {
      ...credential,
      executionMode: 'auto',
      grants: [{ operationId: irreversibleMeta.id, constraints: { id: { kind: 'pattern', regex: '.+' } } }],
    } satisfies Credential;
    const approvalRequiredResponse = await buildApp({
      ...routeDeps,
      credentials: { ...deps.credentials, findById: () => Promise.resolve(autoCredential) },
    }).request(`/api/projects/${project.id}/operations`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ operationId: irreversibleMeta.id, input: { id: 'msg-1' } }),
    });

    expect(forbiddenResponse.status).toBe(403);
    expect(constraintResponse.status).toBe(403);
    expect(approvalRequiredResponse.status).toBe(409);
    await expect(forbiddenResponse.json()).resolves.toMatchObject({ ok: false, error: { code: 'forbidden' } });
    await expect(constraintResponse.json()).resolves.toMatchObject({ ok: false, error: { code: 'constraint_violation' } });
    await expect(approvalRequiredResponse.json()).resolves.toMatchObject({ ok: false, error: { code: 'approval_required' } });
  });

  it('validates operation proposal request bodies at the route edge', async () => {
    const response = await buildApp({
      ...deps,
      credentials: { ...deps.credentials, findById: () => Promise.resolve(credential) },
    }).request('/api/projects/00000000-0000-4000-8000-000000000010/operations', {
      method: 'POST',
      headers: { ...jsonType, authorization: `Bearer ${token}` },
      body: JSON.stringify({ operationId: 'fixture.write', input: [] }),
    });

    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
  });

  it('validates project create bodies and operation proposal JSON before use-cases', async () => {
    const headers = { authorization: `Bearer ${token}` };
    const app = buildApp({
      ...deps,
      credentials: { ...deps.credentials, findById: () => Promise.resolve(credential) },
    });

    const invalidProject = await app.request('/api/projects', {
      method: 'POST',
      headers: { ...headers, ...jsonType },
      body: JSON.stringify({ note: 'missing name' }),
    });
    const malformedProject = await app.request('/api/projects', {
      method: 'POST',
      headers: { ...headers, ...jsonType },
      body: 'nope',
    });
    const malformedOperation = await app.request('/api/projects/00000000-0000-4000-8000-000000000010/operations', {
      method: 'POST',
      headers: { ...headers, ...jsonType },
      body: 'nope',
    });

    await expect(invalidProject.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Invalid project create request' },
    });
    await expect(malformedProject.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Request body must be JSON' },
    });
    await expect(malformedOperation.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Request body must be JSON' },
    });
  });

  it('rejects invalid connection path ids before use-cases', async () => {
    const app = buildApp(ownerReadyDeps());
    const completed = await app.request('/api/connect/not-a-uuid/complete', {
      method: 'POST',
      headers: { ...ownerHeaders, ...jsonType },
      body: JSON.stringify({ code: 'code', state: 'state' }),
    });
    const reconnected = await app.request('/api/connections/not-a-uuid/reconnect', {
      method: 'POST',
      headers: ownerHeaders,
    });

    expect(completed.status).toBe(404);
    expect(reconnected.status).toBe(404);
    await expect(completed.json()).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
    await expect(reconnected.json()).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
  });

  it('returns unauthorized envelopes before mutating project and credential routes', async () => {
    const app = buildApp(deps);
    const headers = { authorization: 'Bearer ztab_unknown_secret' };

    const show = await app.request('/api/projects/00000000-0000-4000-8000-000000000010', { headers });
    const propose = await app.request('/api/projects/00000000-0000-4000-8000-000000000010/operations', {
      method: 'POST',
      headers: { ...headers, ...jsonType },
      body: JSON.stringify({}),
    });
    const submit = await app.request('/api/projects/00000000-0000-4000-8000-000000000010/submit', {
      method: 'POST',
      headers,
    });
    const preview = await app.request('/api/projects/00000000-0000-4000-8000-000000000010/preview', { headers });
    const approve = await app.request('/api/projects/00000000-0000-4000-8000-000000000010/approve', {
      method: 'POST',
      headers: { ...headers, ...jsonType },
      body: JSON.stringify({ expectedProjectHash: 'hash' }),
    });
    const reject = await app.request('/api/projects/00000000-0000-4000-8000-000000000010/reject', {
      method: 'POST',
      headers,
    });
    const cancel = await app.request('/api/projects/00000000-0000-4000-8000-000000000010/cancel', {
      method: 'POST',
      headers,
    });
    const undoProject = await app.request('/api/projects/00000000-0000-4000-8000-000000000010/undo', {
      method: 'POST',
      headers,
    });
    const createCredential = await app.request('/api/credentials', {
      method: 'POST',
      headers: { ...headers, ...jsonType },
      body: JSON.stringify({}),
    });
    const revokeCredential = await app.request('/api/credentials/00000000-0000-4000-8000-000000000002/revoke', {
      method: 'POST',
      headers,
    });
    const getOperation = await app.request('/api/operations/00000000-0000-4000-8000-000000000010', { headers });
    const undoOperation = await app.request('/api/operations/00000000-0000-4000-8000-000000000010/undo', {
      method: 'POST',
      headers,
    });
    const retryOperation = await app.request('/api/operations/00000000-0000-4000-8000-000000000010/retry', {
      method: 'POST',
      headers: { ...headers, ...jsonType },
      body: JSON.stringify({}),
    });

    await expect(show.json()).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
    await expect(propose.json()).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
    await expect(submit.json()).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
    await expect(preview.json()).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
    await expect(approve.json()).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
    await expect(reject.json()).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
    await expect(cancel.json()).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
    await expect(undoProject.json()).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
    await expect(createCredential.json()).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
    await expect(revokeCredential.json()).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
    await expect(getOperation.json()).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
    await expect(undoOperation.json()).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
    await expect(retryOperation.json()).resolves.toMatchObject({ ok: false, error: { code: 'unauthorized' } });
  });

  it('rejects invalid credential issue bodies before the use-case', async () => {
    const malformed = await buildApp(ownerReadyDeps()).request('/api/credentials', {
      method: 'POST',
      headers: { ...ownerHeaders, ...jsonType },
      body: 'nope',
    });
    expect(malformed.status).toBe(400);
    await expect(malformed.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Request body must be JSON' },
    });

    const invalid = await buildApp(ownerReadyDeps()).request('/api/credentials', {
      method: 'POST',
      headers: { ...ownerHeaders, ...jsonType },
      body: JSON.stringify({ name: 'missing fields' }),
    });
    expect(invalid.status).toBe(400);
    await expect(invalid.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Invalid credential issue request' },
    });
  });

  it('resolves valid bearers, expires revoked credentials and applies inbound rate limits', async () => {
    const validResponse = await buildApp({
      ...deps,
      credentials: { ...deps.credentials, findById: () => Promise.resolve(credential) },
    }).request('/api/registry/operations', { headers: { authorization: `Bearer ${token}` } });
    expect(validResponse.status).toBe(200);

    const revokedResponse = await buildApp({
      ...deps,
      credentials: { ...deps.credentials, findById: () => Promise.resolve({ ...credential, revokedAt: now }) },
    }).request('/api/registry/operations', { headers: { authorization: `Bearer ${token}` } });
    await expect(revokedResponse.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'credential_expired' },
    });

    const expiredResponse = await buildApp({
      ...deps,
      credentials: { ...deps.credentials, findById: () => Promise.resolve({ ...credential, expiresAt: now }) },
    }).request('/api/registry/operations', { headers: { authorization: `Bearer ${token}` } });
    await expect(expiredResponse.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'credential_expired' },
    });

    const rateLimitedResponse = await buildApp({
      ...deps,
      credentials: { ...deps.credentials, findById: () => Promise.resolve(credential) },
      rateLimits: {
        ...deps.rateLimits,
        consumeInboundRequest: () =>
          Promise.resolve({ ok: false, error: { code: 'rate_limited', message: 'Rate limit exceeded' } }),
        peekInboundBucket: () => Promise.resolve(ok(undefined)),
      },
    }).request('/api/registry/operations', { headers: { authorization: `Bearer ${token}` } });

    expect(rateLimitedResponse.status).toBe(429);
    await expect(rateLimitedResponse.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'rate_limited' },
    });
  });

  it('rejects malformed bearers and bearer access to owner credential routes', async () => {
    const malformed = await buildApp(deps).request('/api/registry/operations', {
      headers: { authorization: 'Basic nope' },
    });
    expect(malformed.status).toBe(401);
    await expect(malformed.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'unauthorized' },
    });

    const malformedToken = await buildApp(deps).request('/api/registry/operations', {
      headers: { authorization: 'Bearer ztab_not-a-real-token' },
    });
    expect(malformedToken.status).toBe(401);
    await expect(malformedToken.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'unauthorized' },
    });

    const mismatchedSecret = await buildApp({
      ...deps,
      credentials: { ...deps.credentials, findById: () => Promise.resolve(credential) },
      secretHasher: { ...deps.secretHasher, verifySecret: () => false },
      rateLimits: {
        ...deps.rateLimits,
        consumeFailedAuthentication: () => Promise.resolve(ok(undefined)),
      },
    }).request('/api/registry/operations', { headers: { authorization: `Bearer ${token}` } });
    expect(mismatchedSecret.status).toBe(401);
    await expect(mismatchedSecret.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'unauthorized' },
    });

    const forbidden = await buildApp({
      ...deps,
      credentials: { ...deps.credentials, findById: () => Promise.resolve(credential) },
    }).request('/api/credentials', { headers: { authorization: `Bearer ${token}` } });

    expect(forbidden.status).toBe(403);
    await expect(forbidden.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });

    const malformedOwnerRoute = await buildApp(deps).request('/api/credentials', {
      headers: { authorization: 'Bearer ztab_nope' },
    });
    expect(malformedOwnerRoute.status).toBe(401);
    await expect(malformedOwnerRoute.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'unauthorized' },
    });
  });

  it('spends exactly one key derivation on an unknown id and on a wrong secret', async () => {
    const derivations: string[] = [];
    const counting = {
      ...deps,
      secretHasher: {
        ...deps.secretHasher,
        verifySecret: (secret: string, secretHash: string) => {
          derivations.push(secretHash);
          return secretHash === `hash:${secret}`;
        },
      },
    };

    await buildApp(counting).request('/api/registry/operations', {
      headers: { authorization: `Bearer ${token}` },
    });
    expect(derivations).toHaveLength(1);

    derivations.length = 0;
    await buildApp({
      ...counting,
      credentials: { ...deps.credentials, findById: () => Promise.resolve(credential) },
    }).request('/api/registry/operations', {
      headers: { authorization: `Bearer ${token.slice(0, -1)}x` },
    });
    expect(derivations).toEqual([credential.secretHash]);
  });

  it('rejects browser-driven cross-site requests and rebinding hosts', async () => {
    const app = buildApp(ownerReadyDeps());

    const crossOrigin = await app.request('/api/credentials', {
      method: 'POST',
      headers: { ...jsonType, origin: 'https://evil.example' },
      body: JSON.stringify({}),
    });
    expect(crossOrigin.status).toBe(403);
    await expect(crossOrigin.json()).resolves.toMatchObject({ ok: false, error: { code: 'forbidden' } });

    const crossSite = await app.request('/api/credentials', {
      method: 'POST',
      headers: { ...jsonType, 'sec-fetch-site': 'cross-site' },
      body: JSON.stringify({}),
    });
    expect(crossSite.status).toBe(403);

    const rebound = await app.request('/api/registry/operations', { headers: { host: 'evil.example' } });
    expect(rebound.status).toBe(403);
    await expect(rebound.json()).resolves.toMatchObject({ ok: false, error: { code: 'forbidden' } });

    const simpleRequest = await app.request('/api/projects', {
      method: 'POST',
      headers: { 'content-type': 'text/plain;charset=UTF-8' },
      body: JSON.stringify({ name: 'batch' }),
    });
    expect(simpleRequest.status).toBe(400);
    await expect(simpleRequest.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Request body must be JSON' },
    });

    const sameOrigin = await app.request('/api/registry/operations', { headers: { ...ownerHeaders, host: '127.0.0.1:47310' } });
    expect(sameOrigin.status).toBe(200);
  });

  it('compares the scheme, host and port of the Origin with the server and public origins', async () => {
    const plain = buildApp(ownerReadyDeps());
    const https = buildApp(
      ownerReadyDeps({
        publicOrigin: 'https://bridge.example.test',
        allowedHosts: [...deps.allowedHosts, 'bridge.example.test'],
        allowedOrigins: [...deps.allowedOrigins, 'https://bridge.example.test'],
      }),
    );
    const verifyStatus = async (app: ReturnType<typeof buildApp>, origin: string, headers: Record<string, string>) =>
      (await app.request('/api/audit/verify', { method: 'POST', headers: { ...headers, origin } })).status;
    const httpsSession = { host: 'bridge.example.test', cookie: `__Host-ztab_session=${sessionId}` };

    await expect(verifyStatus(plain, 'http://127.0.0.1:47311', sessionHeaders)).resolves.toBe(403);
    await expect(verifyStatus(plain, 'https://127.0.0.1', sessionHeaders)).resolves.toBe(403);
    await expect(verifyStatus(plain, 'http://localhost:1', sessionHeaders)).resolves.toBe(403);
    await expect(verifyStatus(plain, 'http://127.0.0.1:47310', sessionHeaders)).resolves.toBe(200);
    await expect(verifyStatus(plain, 'http://localhost:47310', sessionHeaders)).resolves.toBe(200);
    await expect(verifyStatus(https, 'https://bridge.example.test', httpsSession)).resolves.toBe(200);
    await expect(verifyStatus(https, 'http://bridge.example.test', httpsSession)).resolves.toBe(403);
    await expect(verifyStatus(https, 'https://bridge.example.test:8443', httpsSession)).resolves.toBe(403);
  });

  it('accepts bracketed IPv6 loopback hosts and origins after normalization', async () => {
    const app = buildApp(ownerReadyDeps({ allowedHosts: ['::1'], peerAddress: () => '::1' }));

    const host = await app.request('/api/registry/operations', { headers: { ...ownerHeaders, host: '[::1]:47310' } });
    const origin = await app.request('/api/projects', {
      method: 'POST',
      headers: { ...jsonType, ...ownerHeaders, host: '[::1]:47310', origin: 'http://[::1]:47310' },
      body: JSON.stringify({ name: 'ipv6' }),
    });

    expect(host.status).toBe(200);
    expect(origin.status).not.toBe(403);
  });

  it('rejects malformed browser boundary headers and no-content-type request bodies', async () => {
    const app = buildApp(deps);

    const malformedHost = await app.request('/api/registry/operations', { headers: { host: '[' } });
    const malformedOrigin = await app.request('/api/registry/operations', { headers: { origin: 'http://[' } });
    const missingTypeWithBody = await app.request('/api/projects', {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-length': '2' },
      body: '{}',
    });
    const emptySubmit = await app.request('/api/projects/00000000-0000-4000-8000-000000000010/submit', {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-length': '0' },
    });

    expect(malformedHost.status).toBe(403);
    expect(malformedOrigin.status).toBe(403);
    expect(missingTypeWithBody.status).toBe(400);
    expect(emptySubmit.status).toBe(401);
    await expect(missingTypeWithBody.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Request body must be JSON' },
    });
  });

  it('rejects unparsable host and origin headers instead of falling through', async () => {
    const app = buildApp(deps);

    const brokenHost = await app.request('/api/registry/operations', { headers: { host: 'a b c' } });
    expect(brokenHost.status).toBe(403);

    const brokenOrigin = await app.request('/api/credentials', {
      method: 'POST',
      headers: { ...jsonType, origin: 'not a url' },
      body: JSON.stringify({}),
    });
    expect(brokenOrigin.status).toBe(403);
  });

  it('requires owner authentication for non-loopback and remote-allowed peers without a bearer', async () => {
    const remote = buildApp(ownerReadyDeps({ peerAddress: () => '203.0.113.7' }));

    for (const [path, init] of [
      ['/api/credentials', {}],
      ['/api/projects/00000000-0000-4000-8000-000000000010/approve', { method: 'POST', headers: jsonType, body: '{}' }],
      ['/api/audit/verify', { method: 'POST' }],
    ] as const) {
      const response = await remote.request(path, init);
      expect(response.status).toBe(401);
      await expect(response.json()).resolves.toMatchObject({
        ok: false,
        error: { code: 'unauthorized', details: { reason: 'owner_auth_required' } },
      });
    }

    const allowed = buildApp(ownerReadyDeps({
      peerAddress: () => '203.0.113.7',
      ownerAllowRemote: true,
      ownerPeerAllowlist: ['203.0.113.0/24'],
    }));
    const response = await allowed.request('/api/audit/verify', { method: 'POST' });
    expect(response.status).toBe(401);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'unauthorized', details: { reason: 'owner_auth_required' } },
    });
  });

  it('refuses a proposal batch over ZTAB_MAX_BATCH_ITEMS before persisting anything', async () => {
    const created: unknown[] = [];
    const draftProject: Project = {
      id: '00000000-0000-4000-8000-000000000010',
      name: 'batch',
      credentialId: credential.id,
      connectionId: credential.connectionId,
      status: 'draft',
      note: null,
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
    };
    const batched = buildApp({
      ...deps,
      maxBatchItems: 2,
      credentials: { ...deps.credentials, findById: () => Promise.resolve(credential) },
      projects: { ...deps.projects, findById: () => Promise.resolve(draftProject) },
      operationRecords: {
        ...deps.operationRecords,
        createProposed: (record) => {
          created.push(record);
          return Promise.resolve({ record, created: true });
        },
      },
    });

    const response = await batched.request(`/api/projects/${draftProject.id}/operations`, {
      method: 'POST',
      headers: { ...jsonType, authorization: `Bearer ${token}` },
      body: JSON.stringify({
        items: [
          { operationId: 'gmail.messages.modify', input: { id: 'msg-1' } },
          { operationId: 'gmail.messages.modify', input: { id: 'msg-2' } },
          { operationId: 'gmail.messages.modify', input: { id: 'msg-3' } },
        ],
      }),
    });

    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Batch exceeds ZTAB_MAX_BATCH_ITEMS' },
    });
    expect(created).toEqual([]);
  });

  it('starts and completes a connection for a loopback owner', async () => {
    const events: string[] = [];
    const app = buildApp(ownerReadyDeps({
      auditEvents: {
        ...deps.auditEvents,
        append: (event) => {
          events.push(event.action);
          return Promise.resolve({ ...event, seq: 1, payloadHash: 'p', prevHash: 'v', hash: 'h' });
        },
      },
    }));

    const started = await app.request('/api/connections/start', {
      method: 'POST',
      headers: { ...ownerHeaders, ...jsonType },
      body: JSON.stringify({ label: 'personal' }),
    });
    const startedBody = connectionStartEnvelopeSchema.parse(await started.json());

    expect(started.status).toBe(200);
    expect(startedBody.data.port).toBe(47_001);

    const authState = new URL(startedBody.data.authUrl).searchParams.get('state') ?? '';
    const completed = await app.request(`/api/connections/${startedBody.data.pendingId}/complete`, {
      method: 'POST',
      headers: { ...ownerHeaders, ...jsonType },
      body: JSON.stringify({ code: 'auth-code', state: authState }),
    });

    expect(completed.status).toBe(200);
    await expect(completed.json()).resolves.toMatchObject({
      ok: true,
      data: { connection: { label: 'personal', accountEmail: 'owner@example.com', status: 'active' } },
    });
    expect(events).toEqual(['connection.created']);
  });

  it('refuses every connection route to an agent bearer', async () => {
    const app = buildApp({ ...deps, credentials: { ...deps.credentials, findById: () => Promise.resolve(credential) } });
    const authorization = { authorization: `Bearer ${token}`, ...jsonType };

    const started = await app.request('/api/connections/start', {
      method: 'POST',
      headers: authorization,
      body: JSON.stringify({ label: 'personal' }),
    });
    const completed = await app.request('/api/connections/00000000-0000-4000-8000-000000000009/complete', {
      method: 'POST',
      headers: authorization,
      body: JSON.stringify({ code: 'auth-code', state: 'nonce' }),
    });
    const reconnected = await app.request('/api/connections/00000000-0000-4000-8000-000000000001/reconnect', {
      method: 'POST',
      headers: authorization,
    });

    expect([started.status, completed.status, reconnected.status]).toEqual([403, 403, 403]);
  });

  it('returns unauthorized before resolving connection owner routes with an invalid bearer', async () => {
    const app = buildApp(deps);
    const headers = { authorization: 'Bearer ztab_unknown_secret', ...jsonType };

    const listed = await app.request('/api/connections', { headers });
    const started = await app.request('/api/connections/start', {
      method: 'POST',
      headers,
      body: JSON.stringify({ label: 'personal' }),
    });
    const completed = await app.request('/api/connections/00000000-0000-4000-8000-000000000009/complete', {
      method: 'POST',
      headers,
      body: JSON.stringify({ code: 'auth-code', state: 'nonce' }),
    });
    const reconnected = await app.request('/api/connections/00000000-0000-4000-8000-000000000001/reconnect', {
      method: 'POST',
      headers,
    });
    const revoked = await app.request('/api/connections/00000000-0000-4000-8000-000000000001', {
      method: 'DELETE',
      headers,
    });

    expect([listed.status, started.status, completed.status, reconnected.status, revoked.status]).toEqual([401, 401, 401, 401, 401]);
  });

  it('validates connection request bodies and unknown connection ids', async () => {
    const app = buildApp(ownerReadyDeps());

    const badStart = await app.request('/api/connections/start', {
      method: 'POST',
      headers: { ...ownerHeaders, ...jsonType },
      body: JSON.stringify({ label: '' }),
    });
    const malformedStart = await app.request('/api/connections/start', {
      method: 'POST',
      headers: { ...ownerHeaders, ...jsonType },
      body: '{',
    });
    const badComplete = await app.request('/api/connections/00000000-0000-4000-8000-000000000009/complete', {
      method: 'POST',
      headers: { ...ownerHeaders, ...jsonType },
      body: JSON.stringify({ code: 'auth-code' }),
    });
    const malformedComplete = await app.request('/api/connections/00000000-0000-4000-8000-000000000009/complete', {
      method: 'POST',
      headers: { ...ownerHeaders, ...jsonType },
      body: '{',
    });
    const invalidCompletePath = await app.request('/api/connections/not-a-uuid/complete', {
      method: 'POST',
      headers: { ...ownerHeaders, ...jsonType },
      body: JSON.stringify({ code: 'auth-code', state: 'nonce' }),
    });
    const unknownReconnect = await app.request('/api/connections/00000000-0000-4000-8000-000000000001/reconnect', {
      method: 'POST',
      headers: ownerHeaders,
    });
    const invalidRevokePath = await app.request('/api/connections/not-a-uuid', {
      method: 'DELETE',
      headers: ownerHeaders,
    });

    expect(badStart.status).toBe(400);
    expect(malformedStart.status).toBe(400);
    expect(badComplete.status).toBe(400);
    expect(malformedComplete.status).toBe(400);
    expect(invalidCompletePath.status).toBe(404);
    expect(unknownReconnect.status).toBe(404);
    expect(invalidRevokePath.status).toBe(404);
  });

  it('refuses a request body over ZTAB_MAX_BODY_BYTES', async () => {
    const response = await buildApp({ ...deps, maxBodyBytes: 64 }).request('/api/projects', {
      method: 'POST',
      headers: jsonType,
      body: JSON.stringify({ name: 'x'.repeat(256) }),
    });

    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Request body too large' },
    });
  });
});

const withLedgerDb = async (run: (db: DbHandle) => Promise<void>): Promise<void> => {
  const dataDir = await mkdtemp(join(tmpdir(), 'ztab-global-limit-'));
  const masterKey = Buffer.alloc(32).toString('base64');
  const db = await createDb(
    serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir }),
    createAesGcmEncryptor(masterKey),
    sha256Hasher,
  );
  try {
    await db.migrate();
    await run(db);
  } finally {
    await db.close();
    await rm(dataDir, { recursive: true, force: true });
  }
};

const steppedClock = (startIso: string) => {
  let current = startIso;
  return {
    clock: { nowIso: () => current },
    at: (iso: string) => {
      current = iso;
    },
  };
};

const statusesOf = async (app: ReturnType<typeof buildApp>, count: number, init: RequestInit = {}): Promise<number[]> => {
  const statuses: number[] = [];
  for (let index = 0; index < count; index += 1) statuses.push((await app.request('/api/health', init)).status);
  return statuses;
};

const recordingGlobalRateLimits = (): GlobalRateLimitPort & { calls: { bucket: string; limit: number }[] } => {
  const calls: { bucket: string; limit: number }[] = [];
  return {
    calls,
    consume: (input) => {
      calls.push({ bucket: input.bucket, limit: input.limit });
      return Promise.resolve(ok(undefined));
    },
  };
};

describe('shared global request limiter', () => {
  it('never spends the exhausted agent bucket on liveness or readiness probes', async () => {
    const consume = vi.fn<GlobalRateLimitPort['consume']>()
      .mockResolvedValueOnce(ok(undefined))
      .mockResolvedValue(err(rateLimited('Global request rate limit exceeded')));
    const app = buildApp({ ...deps, globalRateLimits: { consume }, globalRequestsPerMinute: 1 }, 'agent');

    expect((await app.request('/api/health')).status).toBe(200);
    expect((await app.request('/api/health/live')).status).toBe(200);
    expect(consume).toHaveBeenCalledTimes(1);
    expect((await app.request('/api/health/ready')).status).toBe(200);
    expect((await app.request('/api/registry/operations')).status).toBe(429);
    expect(consume).toHaveBeenCalledTimes(2);
  });
  it('does not spend the global bucket on forbidden browser-source requests', async () => {
    const globalRateLimits = recordingGlobalRateLimits();
    const app = buildApp({
      ...deps,
      credentials: { ...deps.credentials, findById: (id) => Promise.resolve(id === credential.id ? credential : null) },
      globalRateLimits,
      globalRequestsPerMinute: 1,
    });

    for (let index = 0; index < 6; index += 1) {
      expect((await app.request('/api/health', { headers: { 'sec-fetch-site': 'cross-site' } })).status).toBe(403);
      expect((await app.request('/api/health', { headers: { host: 'evil.example.test' } })).status).toBe(403);
    }
    const valid = await app.request('/api/registry/operations', { headers: { authorization: `Bearer ${token}` } });

    expect(globalRateLimits.calls).toHaveLength(1);
    expect(valid.status).toBe(200);
  });

  it('applies the global limit before route authentication', async () => {
    await withLedgerDb(async (db) => {
      const app = buildApp({ ...deps, globalRateLimits: db.globalRateLimits, globalRequestsPerMinute: 1 });

      expect((await app.request('/api/health')).status).toBe(200);
      const limited = await app.request('/api/registry/operations', { headers: { authorization: `Bearer ${token}` } });

      expect(limited.status).toBe(429);
      await expect(limited.json()).resolves.toMatchObject({
        ok: false,
        error: {
          code: 'rate_limited',
          message: 'Global request rate limit exceeded',
          details: { bucket: 'global_requests_per_minute', limit: 1 },
        },
      });
    });
  }, 30_000);

  it('reports owner initialisation done through another app instance on the same database', async () => {
    await withLedgerDb(async (db) => {
      const time = steppedClock('2026-09-22T08:00:10.000Z');
      const setupCode = 'ztabs_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
      await db.repositories.ownerAuth.replaceSetupCode({ codeHash: setupCode, createdAt: now });
      const shared = {
        ...deps,
        clock: time.clock,
        auditEvents: db.repositories.auditEvents,
        ownerAuth: db.repositories.ownerAuth,
        ownerAuthStatus: 'not_initialised' as const,
        ownerSetupCodeFile: join(tmpdir(), 'ztab-two-instances-missing-setup-code'),
      };
      const first = buildApp({ ...shared });
      const second = buildApp({ ...shared });
      const ownerAuthOf = async (path: string) =>
        z.object({ data: z.looseObject({ ownerAuth: z.string() }) }).parse(await (await second.request(path)).json()).data.ownerAuth;

      await expect(ownerAuthOf('/api/owner/whoami')).resolves.toBe('not_initialised');
      const initialised = await first.request('/api/owner/init', {
        method: 'POST',
        headers: jsonType,
        body: JSON.stringify({ setupCode }),
      });
      expect(initialised.status).toBe(200);
      time.at('2026-09-22T08:00:16.000Z');

      await expect(ownerAuthOf('/api/owner/whoami')).resolves.toBe('initialised');
      await expect((await second.request('/api/credentials')).json()).resolves.toMatchObject({
        ok: false,
        error: { code: 'unauthorized', details: { reason: 'owner_auth_required' } },
      });
    });
  }, 30_000);

  it('shares one bucket between two app instances on the same database', async () => {
    await withLedgerDb(async (db) => {
      const time = steppedClock('2026-09-22T08:00:10.000Z');
      const first = buildApp({ ...deps, clock: time.clock, globalRateLimits: db.globalRateLimits, globalRequestsPerMinute: 2 });
      const second = buildApp({ ...deps, clock: time.clock, globalRateLimits: db.globalRateLimits, globalRequestsPerMinute: 2 });

      expect((await first.request('/api/health')).status).toBe(200);
      expect((await second.request('/api/health')).status).toBe(200);
      expect((await first.request('/api/health')).status).toBe(429);
      expect((await second.request('/api/health')).status).toBe(429);
    });
  }, 30_000);

  it('bounds the minute-boundary burst by the limit instead of twice the limit', async () => {
    await withLedgerDb(async (db) => {
      const time = steppedClock('2026-09-22T08:00:59.000Z');
      const app = buildApp({ ...deps, clock: time.clock, globalRateLimits: db.globalRateLimits, globalRequestsPerMinute: 4 });

      const beforeBoundary = await statusesOf(app, 5);
      time.at('2026-09-22T08:01:00.000Z');
      const afterBoundary = await statusesOf(app, 5);
      time.at('2026-09-22T08:01:45.000Z');
      const laterInWindow = await statusesOf(app, 5);

      expect(beforeBoundary).toEqual([200, 200, 200, 200, 429]);
      expect(afterBoundary).toEqual([429, 429, 429, 429, 429]);
      expect([...beforeBoundary, ...afterBoundary].filter((status) => status === 200)).toHaveLength(4);
      expect(laterInWindow).toEqual([200, 200, 200, 429, 429]);
    });
  }, 30_000);

  it('reports database down through a bounded health fallback only when the limiter store is unavailable', async () => {
    const time = steppedClock('2026-09-22T08:00:10.000Z');
    const app = buildApp({
      ...deps,
      clock: time.clock,
      globalRateLimits: { consume: () => Promise.reject(new Error('Database is unavailable')) },
      globalRequestsPerMinute: 1,
      health: { pingDatabase: () => Promise.resolve(false) },
    }, 'agent');
    const health = await app.request('/api/health');
    expect(health.status).toBe(200);
    await expect(health.json()).resolves.toMatchObject({ ok: true, data: { database: 'down' } });
    expect((await app.request('/api/health')).status).toBe(429);
    time.at('2026-09-22T08:01:00.000Z');
    expect((await app.request('/api/health')).status).toBe(200);
    expect((await app.request('/api/health/live')).status).toBe(200);
  });

  it.each([
    ['token', ownerHeaders],
    ['session', sessionHeaders],
  ])('reports database down to an owner whose %s cannot be verified while the database is unavailable', async (_name, headers) => {
    const unavailable = (): Promise<never> => Promise.reject(new Error('Database is unavailable'));
    const app = buildApp(ownerReadyDeps({
      ownerAuth: { ...ownerAuthRepository(), findActiveTokenById: unavailable, findSessionByHash: unavailable },
      globalRateLimits: { consume: unavailable },
      globalRequestsPerMinute: 1,
      globalOwnerRequestsPerMinute: 5,
      health: { pingDatabase: () => Promise.resolve(false) },
    }));
    const stderr = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);

    const health = await app.request('/api/health', { headers });
    const refused = await app.request('/api/health', { headers });
    const ownerRoute = await app.request('/api/owner/health', { headers });

    expect(health.status).toBe(200);
    await expect(health.json()).resolves.toMatchObject({ ok: true, data: { database: 'down' } });
    expect([refused.status, ownerRoute.status]).toEqual([429, 429]);
    await expect(refused.json()).resolves.toMatchObject({ ok: false, error: { code: 'rate_limited', details: { bucket: 'global_requests_per_minute', limit: 1 } } });
    stderr.mockRestore();
  });

  it('fails closed with rate_limited when the counter write fails', async () => {
    await withLedgerDb(async (db) => {
      const app = buildApp({ ...deps, globalRateLimits: db.globalRateLimits });
      expect((await app.request('/api/health/live')).status).toBe(200);
      await db.execute(sql`drop table rate_limit_counters`);
      const stderr = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);

      expect((await app.request('/api/health/ready')).status).toBe(200);
      const response = await app.request('/api/registry/operations');

      expect(response.status).toBe(429);
      await expect(response.json()).resolves.toMatchObject({
        ok: false,
        error: { code: 'rate_limited', details: { bucket: 'global_requests_per_minute' } },
      });
      expect(stderr.mock.calls.map(([line]) => String(line)).join('')).toContain('global_limiter.unavailable');
      stderr.mockRestore();
    });
  }, 30_000);

  it('keeps liveness and readiness probes answering after an unauthenticated flood exhausts the global bucket', async () => {
    await withLedgerDb(async (db) => {
      const time = steppedClock('2026-09-22T08:00:10.000Z');
      const app = buildApp({ ...deps, clock: time.clock, globalRateLimits: db.globalRateLimits, globalRequestsPerMinute: 3 });

      expect(await statusesOf(app, 5)).toEqual([200, 200, 200, 429, 429]);
      expect((await app.request('/api/registry/operations', { headers: { authorization: `Bearer ${token}` } })).status).toBe(429);
      for (let index = 0; index < 10; index += 1) {
        time.at(`2026-09-22T08:00:${String(11 + index)}.000Z`);
        const ready = await app.request('/api/health/ready');
        expect(ready.status).toBe(200);
        await expect(ready.json()).resolves.toMatchObject({ ok: true, data: { status: 'ok', database: 'up' } });
        expect((await app.request('/api/health/live')).status).toBe(200);
      }
      expect((await app.request('/api/health')).status).toBe(429);
    });
  }, 30_000);

  it('never charges probes to the global bucket', async () => {
    const globalRateLimits = recordingGlobalRateLimits();
    const app = buildApp({ ...deps, globalRateLimits, globalRequestsPerMinute: 1 });

    for (let index = 0; index < 5; index += 1) {
      expect((await app.request('/api/health/ready')).status).toBe(200);
      expect((await app.request('/api/health/live')).status).toBe(200);
    }
    expect((await app.request('/api/health/ready', { method: 'POST' })).status).not.toBe(200);

    expect(globalRateLimits.calls).toEqual([{ bucket: 'global_requests_per_minute', limit: 1 }]);
  });

  it('bounds database pings from a readiness flood to one per second and shares an in-flight ping', async () => {
    const time = steppedClock('2026-09-22T08:00:10.000Z');
    let pings = 0;
    let settle: (up: boolean) => void = () => undefined;
    const app = buildApp({
      ...deps,
      clock: time.clock,
      health: {
        pingDatabase: () => {
          pings += 1;
          return new Promise<boolean>((resolve) => {
            settle = resolve;
          });
        },
      },
    });

    const concurrent = Array.from({ length: 20 }, async () => app.request('/api/health/ready'));
    await vi.waitFor(() => {
      expect(pings).toBe(1);
    });
    settle(true);
    expect((await Promise.all(concurrent)).map(({ status }) => status)).toEqual(Array(20).fill(200));
    time.at('2026-09-22T08:00:10.999Z');
    expect((await app.request('/api/health/ready')).status).toBe(200);
    expect(pings).toBe(1);

    time.at('2026-09-22T08:00:11.000Z');
    const down = Promise.resolve(app.request('/api/health/ready'));
    await vi.waitFor(() => {
      expect(pings).toBe(2);
    });
    settle(false);
    expect((await down).status).toBe(500);

    time.at('2026-09-22T08:00:09.000Z');
    const recovered = Promise.resolve(app.request('/api/health/ready'));
    await vi.waitFor(() => {
      expect(pings).toBe(3);
    });
    settle(true);
    expect((await recovered).status).toBe(200);
  });

  it('counts only verified owner requests in the owner bucket and everything else in the global bucket', async () => {
    const globalRateLimits = recordingGlobalRateLimits();
    const limits = { globalRateLimits, globalRequestsPerMinute: 7, globalOwnerRequestsPerMinute: 3 };
    const app = buildApp(ownerReadyDeps(limits));
    const expiredSessionApp = buildApp(ownerReadyDeps({ ...limits, ownerAuth: ownerAuthRepository({ session: { ...activeOwnerSession, idleExpiresAt: now } }) }));
    const otherPeerApp = buildApp(ownerReadyDeps({ ...limits, peerAddress: () => '::1' }));
    const forgedOwnerToken = 'ztabo_00000000-0000-4000-8000-000000000102_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

    await app.request('/api/health');
    await app.request('/api/health', { headers: ownerHeaders });
    await app.request('/api/health', { headers: sessionHeaders });
    await app.request('/api/health', { headers: { cookie: `ztab_session=forged; ztab_session=${sessionId}` } });
    await app.request('/api/health', { headers: { authorization: `Bearer ${token}`, ...sessionHeaders } });
    await app.request('/api/health', { headers: { authorization: 'Bearer not-a-token', ...sessionHeaders } });
    await app.request('/api/health', { headers: { cookie: 'unrelated=1' } });
    await app.request('/api/health', { headers: { authorization: `Bearer ${forgedOwnerToken}` } });
    await app.request('/api/health', { headers: { cookie: 'ztab_session=forged' } });
    await expiredSessionApp.request('/api/health', { headers: sessionHeaders });
    await otherPeerApp.request('/api/health', { headers: sessionHeaders });

    const owner = { bucket: 'global_owner_requests_per_minute', limit: 3 };
    const general = { bucket: 'global_requests_per_minute', limit: 7 };
    expect(globalRateLimits.calls).toEqual([general, owner, owner, owner, general, general, general, general, general, general, general]);
  });

  it('keeps a valid owner token and session usable after a flood of forged owner-shaped requests', async () => {
    await withLedgerDb(async (db) => {
      const time = steppedClock('2026-09-22T08:00:10.000Z');
      const app = buildApp(
        ownerReadyDeps({
          clock: time.clock,
          globalRateLimits: db.globalRateLimits,
          globalRequestsPerMinute: 1000,
          globalOwnerRequestsPerMinute: 2,
        }),
      );
      const forgedOwnerToken = 'ztabo_00000000-0000-4000-8000-00000000f102_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

      for (let index = 0; index < 20; index += 1) {
        expect((await app.request('/api/health/live', { headers: { cookie: `ztab_session=forged-${String(index)}` } })).status).toBe(200);
        expect((await app.request('/api/health/live', { headers: { authorization: `Bearer ${forgedOwnerToken}` } })).status).toBe(200);
      }

      expect((await app.request('/api/registry/operations', { headers: ownerHeaders })).status).toBe(200);
      expect((await app.request('/api/owner/whoami', { headers: sessionHeaders })).status).toBe(200);
    });
  }, 30_000);

  it('keeps owner requests available after an agent flood exhausts the global bucket', async () => {
    await withLedgerDb(async (db) => {
      const time = steppedClock('2026-09-22T08:00:10.000Z');
      const app = buildApp(
        ownerReadyDeps({ clock: time.clock, globalRateLimits: db.globalRateLimits, globalRequestsPerMinute: 2, globalOwnerRequestsPerMinute: 2 }),
      );
      const agentHeaders = { authorization: `Bearer ${token}` };

      expect(await statusesOf(app, 3, { headers: agentHeaders })).toEqual([200, 200, 429]);
      expect((await app.request('/api/owner/whoami', { headers: ownerHeaders })).status).toBe(200);
      expect((await app.request('/api/owner/whoami', { headers: sessionHeaders })).status).toBe(200);
      const ownerLimited = await app.request('/api/owner/whoami', { headers: ownerHeaders });
      expect(ownerLimited.status).toBe(429);
      await expect(ownerLimited.json()).resolves.toMatchObject({
        error: { code: 'rate_limited', details: { bucket: 'global_owner_requests_per_minute', limit: 2 } },
      });
    });
  }, 30_000);
});
