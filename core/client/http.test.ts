import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { createApiClient } from './http.js';
import { isTransientReadError } from './transport.js';

const healthPayload = { sha: 'local', brokerSha: null, migrationsHead: null, database: 'up', broker: 'down', lastVerifiedBackupAt: null };
const credentialPayload = {
  id: '00000000-0000-4000-8000-000000000002',
  name: 'agent',
  connectionId: '00000000-0000-4000-8000-000000000001',
  executionMode: 'approval',
  grants: [{ operationId: 'gmail.labels.list', constraints: {} }],
  expiresAt: null,
  rateLimit: {
    requestsPerMinute: 600,
    googleCallsPerMinute: 1200,
    googleCallsPerDay: 20000,
  },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: '2026-09-22T08:00:00.000Z',
  lastUsedAt: '2026-09-22T08:00:00.000Z',
};

const connectionPayload = {
  id: '00000000-0000-4000-8000-000000000001',
  label: 'personal',
  accountEmail: 'owner@example.com',
  providers: ['gmail'],
  grantedScopes: ['gmail.modify'],
  status: 'active',
  createdAt: '2026-09-22T08:00:00.000Z',
  lastRefreshedAt: '2026-09-22T08:00:00.000Z',
  lastUsedAt: '2026-09-22T08:00:00.000Z',
};

const auditPayload = {
  id: '00000000-0000-4000-8000-000000000030',
  seq: 7,
  at: '2026-09-22T08:00:00.000Z',
  actor: { kind: 'owner', authId: null },
  action: 'credential.issued',
  subject: { credentialId: credentialPayload.id },
  callKind: null,
  payload: { name: 'agent' },
  payloadHash: 'payload-hash',
  prevHash: 'prev-hash',
  hash: 'hash',
};

const backupPayload = {
  directory: '/tmp/ztab-backups/ztab-backup-2026-09-22T08-00-00-000Z',
  manifest: {
    format: 'ztab-backup/1',
    createdAt: '2026-09-22T08:00:00.000Z',
    appVersion: '0.1.0',
    commit: 'local',
    dbDriver: 'pglite',
    archiveFile: 'pgdata.tar.gz',
    archiveSha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    archiveBytes: 12,
    auditHead: { seq: 7, hash: 'audit-head' },
    migrationsHead: 'migration-head',
    masterKeyKid: 'kid',
    anchorFile: 'audit.anchor',
    anchorSha256: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
  },
};

const projectPayload = {
  id: '00000000-0000-4000-8000-000000000010',
  name: 'batch',
  credentialId: credentialPayload.id,
  connectionId: credentialPayload.connectionId,
  status: 'draft',
  note: null,
  createdAt: '2026-09-22T08:00:00.000Z',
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

const operationPayload = {
  id: '00000000-0000-4000-8000-000000000011',
  projectId: projectPayload.id,
  sequence: null,
  operationId: 'gmail.messages.modify',
  kind: 'write',
  clientRef: 'item-1',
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
  proposedAt: '2026-09-22T08:00:00.000Z',
  decidedAt: null,
  startedAt: null,
  finishedAt: null,
};

const inputUrl = (input: RequestInfo | URL): string =>
  typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;

const secretPoolPayload = {
  id: '00000000-0000-4000-8000-000000000031',
  name: 'personal-apis',
  description: '',
  createdAt: '2026-11-13T08:00:00.000Z',
  updatedAt: '2026-11-13T08:00:00.000Z',
};

const secretPayload = {
  id: '00000000-0000-4000-8000-000000000032',
  pool: 'personal-apis',
  name: 'todoist',
  description: '',
  placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
  hosts: [{ host: 'api.todoist.com', scheme: 'https' }],
  extraRequestHeaders: [],
  approvalPolicy: 'batch',
  rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
  graceSeconds: 0,
  configVersion: 1,
  currentVersion: 1,
  versions: [
    { version: 1, valueLength: 40, createdAt: '2026-11-13T08:00:00.000Z', supersededAt: null, usableUntil: null, destroyedAt: null },
  ],
  createdAt: '2026-11-13T08:00:00.000Z',
  updatedAt: '2026-11-13T08:00:00.000Z',
  lastUsedAt: null,
  revokedAt: null,
};

const secretUsagePayload = {
  secretId: secretPayload.id,
  records: [],
  nextCursor: null,
  credentials: [],
  buckets: { callsPerMinute: { limit: 60, used: 0 }, callsPerDay: { limit: 2000, used: 0 } },
};

describe('createApiClient', () => {
  it('applies the configured redirect mode to JSON requests', async () => {
    const fetchImpl = vi.fn<typeof fetch>(() => Promise.resolve(Response.json({ ok: true, data: healthPayload })));
    const options = { baseUrl: 'http://127.0.0.1:47311', fetchImpl, redirect: 'error' } as const;
    await expect(createApiClient(options).health()).resolves.toMatchObject({ ok: true });
    expect(fetchImpl).toHaveBeenCalledExactlyOnceWith('http://127.0.0.1:47311/api/health', expect.objectContaining({ redirect: 'error' }));
  });

  it('calls every owner secret route with its contract method, path and body', async () => {
    const calls: { method: string | undefined; url: string; body: unknown }[] = [];
    const responses: Readonly<Record<string, unknown>> = {
      'GET /api/secret-pools': [{ ...secretPoolPayload, secretCount: 1 }],
      'POST /api/secret-pools': secretPoolPayload,
      [`DELETE /api/secret-pools/${secretPoolPayload.id}`]: { pool: secretPoolPayload },
      'GET /api/secrets': [secretPayload],
      'POST /api/secrets': { secret: secretPayload, warnings: [] },
      [`GET /api/secrets/${secretPayload.id}`]: secretPayload,
      [`PATCH /api/secrets/${secretPayload.id}`]: { secret: secretPayload, warnings: [] },
      [`POST /api/secrets/${secretPayload.id}/rotate`]: { secret: secretPayload },
      [`POST /api/secrets/${secretPayload.id}/rollback`]: { secret: secretPayload },
      [`POST /api/secrets/${secretPayload.id}/revoke`]: { secret: secretPayload },
      [`GET /api/secrets/${secretPayload.id}/usage?cursor=4&limit=10`]: secretUsagePayload,
      [`GET /api/secrets/${secretPayload.id}/usage?limit=100`]: secretUsagePayload,
      [`POST /api/secrets/${secretPayload.id}/probe`]: {
        secret: { id: secretPayload.id, version: 1, configVersion: 1, approvalPolicy: 'batch' },
        request: { method: 'HEAD', url: 'https://api.todoist.com/api/v1/projects', headers: { authorization: '[ztab-secret:personal-apis/todoist]' } },
        response: { status: 200, headers: {}, body: null, bodyOmitted: null, scrubbed: 0 },
        egress: { address: '192.0.43.10', port: 443, tls: 'TLSv1.3', durationMs: 3 },
      },
    };
    const client = createApiClient({
      baseUrl: 'http://example.test',
      fetchImpl: (input, init) => {
        const url = inputUrl(input).replace('http://example.test', '');
        calls.push({ method: init?.method, url, body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined });
        return Promise.resolve(new Response(JSON.stringify({ ok: true, data: responses[`${init?.method ?? 'GET'} ${url}`] })));
      },
    });
    const create = {
      poolId: secretPoolPayload.id,
      name: 'todoist',
      value: 'planted-secret-value-0123456789',
      placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
      hosts: [{ host: 'api.todoist.com', scheme: 'https' }],
    } as const;

    const results = [
      await client.secretPoolsList(),
      await client.secretPoolCreate({ name: 'personal-apis' }),
      await client.secretPoolDelete(secretPoolPayload.id),
      await client.secretsList(),
      await client.secretCreate({ ...create, hosts: [...create.hosts] }),
      await client.secretGet(secretPayload.id),
      await client.secretUpdate(secretPayload.id, { approvalPolicy: 'auto' }),
      await client.secretRotate(secretPayload.id, { value: 'another-planted-value-0123456789', graceSeconds: 60 }),
      await client.secretRollback(secretPayload.id),
      await client.secretRevoke(secretPayload.id),
      await client.secretUsage(secretPayload.id, { cursor: 4, limit: 10 }),
      await client.secretUsage(secretPayload.id),
      await client.secretProbe(secretPayload.id, { method: 'HEAD', path: '/api/v1/projects' }),
    ];

    expect(results.every((result) => result.ok)).toBe(true);
    expect(calls.map((call) => `${call.method ?? ''} ${call.url}`)).toEqual(Object.keys(responses));
    expect(calls[1]?.body).toEqual({ name: 'personal-apis' });
    expect(calls[6]?.body).toEqual({ approvalPolicy: 'auto' });
    expect(calls[7]?.body).toEqual({ value: 'another-planted-value-0123456789', graceSeconds: 60 });
    expect(calls[12]?.body).toEqual({ method: 'HEAD', path: '/api/v1/projects' });
  });

  it('calls every release profile and grant route with its contract method, path and body', async () => {
    const profileId = '00000000-0000-4000-8000-000000000061';
    const credentialId = '00000000-0000-4000-8000-000000000071';
    const profile = {
      id: profileId,
      name: 'kube-test-1',
      description: '',
      secret: { id: secretPayload.id, pool: 'fleet-test', name: 'kube-agent' },
      target: { kind: 'kubectl_exec_credential', expirySeconds: 600 },
      command: null,
      argvAcknowledged: false,
      configVersion: 1,
      createdAt: '2026-11-20T08:00:00.000Z',
      updatedAt: '2026-11-20T08:00:00.000Z',
      deletedAt: null,
      grants: [],
    };
    const grant = {
      credentialId,
      credential: 'node-exec',
      mode: 'approval',
      leaseSeconds: null,
      releasesPerDay: 500,
      leaseUntil: null,
      leaseConfigVersion: null,
      leaseLive: false,
      createdAt: '2026-11-20T08:00:00.000Z',
      removedAt: null,
    };
    const grantPath = `/api/release-profiles/${profileId}/grants/${credentialId}`;
    const responses: Readonly<Record<string, unknown>> = {
      'GET /api/release-profiles': [profile],
      'POST /api/release-profiles': { profile, warnings: [] },
      [`GET /api/release-profiles/${profileId}`]: { profile, releases: [] },
      [`PATCH /api/release-profiles/${profileId}`]: { profile, warnings: [] },
      [`DELETE /api/release-profiles/${profileId}`]: { profile, warnings: [] },
      [`PUT ${grantPath}`]: { profile, grant },
      [`DELETE ${grantPath}`]: { profile, grant },
      [`POST ${grantPath}/end-lease`]: { profile, grant },
    };
    const calls: { method: string | undefined; url: string; body: unknown }[] = [];
    const client = createApiClient({
      baseUrl: 'http://example.test',
      fetchImpl: (input, init) => {
        const url = inputUrl(input).replace('http://example.test', '');
        calls.push({ method: init?.method, url, body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined });
        return Promise.resolve(new Response(JSON.stringify({ ok: true, data: responses[`${init?.method ?? 'GET'} ${url}`] })));
      },
    });
    const create = { name: 'kube-test-1', secretId: secretPayload.id, target: { kind: 'kubectl_exec_credential', expirySeconds: 600 }, command: null } as const;

    const results = [
      await client.releaseProfilesList(),
      await client.releaseProfileCreate(create),
      await client.releaseProfileGet(profileId),
      await client.releaseProfileUpdate(profileId, { description: 'kubectl on test-1' }),
      await client.releaseProfileDelete(profileId),
      await client.releaseGrantPut(profileId, credentialId, { mode: 'approval' }),
      await client.releaseGrantDelete(profileId, credentialId),
      await client.releaseGrantEndLease(profileId, credentialId),
    ];

    expect(results.map((result) => result.ok)).toEqual(results.map(() => true));
    expect(calls.map((call) => `${call.method ?? ''} ${call.url}`)).toEqual(Object.keys(responses));
    expect(calls.map((call) => call.body)).toEqual([undefined, create, undefined, { description: 'kubectl on test-1' }, undefined, { mode: 'approval' }, undefined, undefined]);
  });

  it('calls every release lifecycle route with its contract method, path, query and body', async () => {
    const releaseId = '00000000-0000-4000-8000-000000000081';
    const profileId = '00000000-0000-4000-8000-000000000061';
    const credentialId = '00000000-0000-4000-8000-000000000071';
    const at = '2026-11-20T08:00:00.000Z';
    const claim = { freeArgs: [], hostname: 'node-exec', cwd: '/home/user', cliVersion: '0.1.0', subcommand: 'print' } as const;
    const release = {
      id: releaseId,
      credential: { id: credentialId, name: 'node-exec' },
      profile: { id: profileId, name: 'kube-test-1' },
      secret: { id: secretPayload.id, pool: 'fleet-test', name: 'kube-agent' },
      profileConfigVersion: 1,
      status: 'pending',
      clientRef: null,
      claim,
      peer: '127.0.0.1',
      bindingHash: 'c'.repeat(64),
      decidedBy: null,
      openedLease: false,
      createdAt: at,
      decidedAt: null,
      collectableUntil: null,
      collectedAt: null,
      expiresAt: at,
      secretVersion: null,
      refusal: null,
      report: null,
    };
    const detail = {
      release,
      profile: { description: '', target: { kind: 'stdout' }, command: null, configVersion: 1, deletedAt: null },
      secret: { releaseMode: 'approval', currentVersion: 1, revoked: false },
      grant: { mode: 'approval', leaseSeconds: null, leaseUntil: null, leaseLive: false },
      effectiveMode: 'approval',
      leaseWouldOpen: null,
      bindingCurrent: true,
    };
    const agentProfile = { id: profileId, name: 'kube-test-1', description: '', secret: { pool: 'fleet-test', name: 'kube-agent' }, target: { kind: 'stdout' }, command: null, grantMode: 'approval', leaseUntil: null };
    const responses: Readonly<Record<string, unknown>> = {
      [`GET /api/releases?status=pending&profile=${profileId}`]: [release],
      'GET /api/releases': [release],
      [`GET /api/releases/${releaseId}`]: detail,
      [`POST /api/releases/${releaseId}/approve`]: detail,
      [`POST /api/releases/${releaseId}/reject`]: release,
      [`POST /api/releases/${releaseId}/cancel`]: release,
      'GET /api/registry/releases': [agentProfile],
      'POST /api/releases': release,
      [`POST /api/releases/${releaseId}/collect`]: { release, profile: agentProfile, secret: { pool: 'fleet-test', name: 'kube-agent', version: 1 }, value: { kind: 'token', value: 'v' }, leaseUntil: null },
      [`POST /api/releases/${releaseId}/report`]: release,
    };
    const calls: { method: string | undefined; url: string; body: unknown }[] = [];
    const client = createApiClient({
      baseUrl: 'http://example.test',
      fetchImpl: (input, init) => {
        const url = inputUrl(input).replace('http://example.test', '');
        calls.push({ method: init?.method, url, body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined });
        return Promise.resolve(new Response(JSON.stringify({ ok: true, data: responses[`${init?.method ?? 'GET'} ${url}`] })));
      },
    });

    const results = [
      await client.releasesList({ status: 'pending', profile: profileId }),
      await client.releasesList(),
      await client.releaseGet(releaseId),
      await client.releaseApprove(releaseId, { expectedReleaseHash: 'c'.repeat(64), openLease: false }),
      await client.releaseReject(releaseId),
      await client.releaseCancel(releaseId),
      await client.registryReleases(),
      await client.releaseRequest({ profile: 'kube-test-1', claim: { ...claim, freeArgs: [] } }),
      await client.releaseCollect(releaseId),
      await client.releaseReport(releaseId, { exitCode: 0, signal: null, durationMs: 1 }),
    ];

    expect(results.map((result) => result.ok)).toEqual(results.map(() => true));
    expect(calls.map((call) => `${call.method ?? ''} ${call.url}`)).toEqual(Object.keys(responses));
    expect(calls[3]?.body).toEqual({ expectedReleaseHash: 'c'.repeat(64), openLease: false });
    expect(calls[7]?.body).toEqual({ profile: 'kube-test-1', claim });

    const agentDetail = { release, profile: null };
    const statusClient = createApiClient({ baseUrl: 'http://example.test', fetchImpl: () => Promise.resolve(new Response(JSON.stringify({ ok: true, data: agentDetail }))) });
    expect(await statusClient.releaseStatus(releaseId)).toEqual({ ok: true, value: agentDetail });
    expect(await statusClient.releaseGet(releaseId)).toMatchObject({ ok: false });
  });

  it('parses a health response envelope', async () => {
    const client = createApiClient({
      baseUrl: 'http://example.test',
      fetchImpl: () => Promise.resolve(new Response(JSON.stringify({ ok: true, data: healthPayload }))),
    });

    await expect(client.health()).resolves.toEqual({ ok: true, value: healthPayload });
  });

  it('sends the configured headers and same-origin credentials to the contract path', async () => {
    const seen: { url: string; headers: HeadersInit | undefined; credentials: RequestCredentials | undefined } = {
      url: '',
      headers: undefined,
      credentials: undefined,
    };
    const client = createApiClient({
      baseUrl: 'http://example.test',
      headers: () => ({ authorization: 'Bearer token' }),
      fetchImpl: (input, init) => {
        seen.url = inputUrl(input);
        seen.headers = init?.headers;
        seen.credentials = init?.credentials;
        return Promise.resolve(new Response(JSON.stringify({ ok: true, data: healthPayload })));
      },
    });

    await client.healthLive();
    expect(seen.url).toBe('http://example.test/api/health/live');
    expect(seen.headers).toEqual({ authorization: 'Bearer token' });
    expect(seen.credentials).toBe('same-origin');
  });

  it('parses an operations catalog response envelope', async () => {
    const client = createApiClient({
      baseUrl: 'http://example.test',
      fetchImpl: () => Promise.resolve(new Response(JSON.stringify({ ok: true, data: [] }))),
    });

    await expect(client.operationsCatalog()).resolves.toEqual({ ok: true, value: [] });
  });

  it('posts to the audit verification route', async () => {
    const seen: { url: string; method: string | undefined } = { url: '', method: undefined };
    const client = createApiClient({
      baseUrl: 'http://example.test',
      fetchImpl: (input, init) => {
        seen.url = inputUrl(input);
        seen.method = init?.method;
        return Promise.resolve(new Response(JSON.stringify({ ok: true, data: { seq: 7, hash: 'head' } })));
      },
    });

    await expect(client.auditVerify()).resolves.toEqual({ ok: true, value: { seq: 7, hash: 'head' } });
    expect(seen).toEqual({ url: 'http://example.test/api/audit/verify', method: 'POST' });
  });

  it('calls audit list with pagination query parameters', async () => {
    const seen: { url: string; method: string | undefined } = { url: '', method: undefined };
    const client = createApiClient({
      baseUrl: 'http://example.test',
      fetchImpl: (input, init) => {
        seen.url = inputUrl(input);
        seen.method = init?.method;
        return Promise.resolve(new Response(JSON.stringify({ ok: true, data: { events: [auditPayload], nextCursor: null } })));
      },
    });

    await expect(client.auditList({ since: auditPayload.at, cursor: 5, limit: 10 })).resolves.toEqual({
      ok: true,
      value: { events: [auditPayload], nextCursor: null },
    });
    expect(seen).toEqual({
      url: 'http://example.test/api/audit?since=2026-09-22T08%3A00%3A00.000Z&cursor=5&limit=10',
      method: 'GET',
    });
  });

  it('omits absent audit query options while applying the default limit', async () => {
    const seen: { url: string; method: string | undefined } = { url: '', method: undefined };
    const client = createApiClient({
      baseUrl: 'http://example.test',
      fetchImpl: (input, init) => {
        seen.url = inputUrl(input);
        seen.method = init?.method;
        return Promise.resolve(new Response(JSON.stringify({ ok: true, data: { events: [], nextCursor: null } })));
      },
    });

    await expect(client.auditList({ since: undefined, cursor: undefined, limit: undefined })).resolves.toEqual({
      ok: true,
      value: { events: [], nextCursor: null },
    });
    expect(seen).toEqual({ url: 'http://example.test/api/audit?limit=100', method: 'GET' });
  });

  it('posts key rotation requests', async () => {
    const seen: { url: string; method: string | undefined; body: unknown } = { url: '', method: undefined, body: null };
    const client = createApiClient({
      baseUrl: 'http://example.test',
      fetchImpl: (input, init) => {
        seen.url = inputUrl(input);
        seen.method = init?.method;
        seen.body = z.unknown().parse(JSON.parse(z.string().parse(init?.body)));
        return Promise.resolve(
          new Response(
            JSON.stringify({
              ok: true,
              data: {
                dryRun: true,
                kid: 'kid-new',
                counts: {
                  googleConnectionRefreshTokens: 1,
                  googleConnectionAccessTokens: 0,
                  operationInputs: 0,
                  operationPreStates: 0,
                  operationPreviews: 0,
                  operationResultPreviews: 0,
                  operationResults: 0,
                  auditPayloads: 0,
                  secretValues: 0,
                  total: 1,
                },
              },
            }),
          ),
        );
      },
    });

    const newKey = Buffer.alloc(32).toString('base64');
    await expect(client.keysRotate({ newKey, dryRun: true })).resolves.toMatchObject({
      ok: true,
      value: { dryRun: true, kid: 'kid-new', counts: { total: 1 } },
    });
    expect(seen).toEqual({
      url: 'http://example.test/api/keys/rotate',
      method: 'POST',
      body: { newKey, dryRun: true },
    });
  });

  it('calls the notification test route', async () => {
    const seen: { urls: string[]; methods: string[] } = { urls: [], methods: [] };
    const data = { deliveryId: '00000000-0000-4000-8000-0000000000f1', event: 'test' };
    const client = createApiClient({
      baseUrl: 'http://example.test',
      fetchImpl: (input, init) => {
        seen.urls.push(inputUrl(input));
        seen.methods.push(init?.method ?? '');
        return Promise.resolve(new Response(JSON.stringify({ ok: true, data })));
      },
    });

    await expect(client.notificationTest()).resolves.toEqual({ ok: true, value: data });
    expect(seen).toEqual({ urls: ['http://example.test/api/owner/notifications/test'], methods: ['POST'] });
  });

  it('calls backup create and list routes', async () => {
    const seen: { urls: string[]; methods: string[] } = { urls: [], methods: [] };
    const client = createApiClient({
      baseUrl: 'http://example.test',
      fetchImpl: (input, init) => {
        seen.urls.push(inputUrl(input));
        seen.methods.push(init?.method ?? '');
        if (init?.method === 'POST') return Promise.resolve(new Response(JSON.stringify({ ok: true, data: backupPayload })));
        return Promise.resolve(new Response(JSON.stringify({ ok: true, data: { backups: [backupPayload] } })));
      },
    });

    await expect(client.backupCreate()).resolves.toEqual({ ok: true, value: backupPayload });
    await expect(client.backupsList()).resolves.toEqual({ ok: true, value: { backups: [backupPayload] } });
    expect(seen).toEqual({
      urls: ['http://example.test/api/owner/backups', 'http://example.test/api/owner/backups'],
      methods: ['POST', 'GET'],
    });
  });

  it('calls owner session helper routes', async () => {
    const seen: { urls: string[]; methods: string[] } = { urls: [], methods: [] };
    const sessionList = {
      sessions: [
        {
          idPrefix: 'abcd',
          createdAt: '2026-09-22T08:00:00.000Z',
          lastSeenAt: '2026-09-22T08:00:00.000Z',
          idleExpiresAt: '2026-09-22T08:30:00.000Z',
          absoluteExpiresAt: '2026-09-23T08:00:00.000Z',
          peer: '127.0.0.1',
          current: true,
        },
      ],
    };
    const client = createApiClient({
      baseUrl: 'http://example.test',
      fetchImpl: (input, init) => {
        const url = inputUrl(input);
        seen.urls.push(url);
        seen.methods.push(init?.method ?? '');
        if (url.endsWith('/whoami')) {
          return Promise.resolve(new Response(JSON.stringify({ ok: true, data: { actor: 'owner', via: 'session', ownerAuth: 'initialised' } })));
        }
        if (url.endsWith('/current')) {
          return Promise.resolve(new Response(JSON.stringify({ ok: true, data: { revoked: true } })));
        }
        if (url.endsWith('/revoke-all')) {
          return Promise.resolve(new Response(JSON.stringify({ ok: true, data: { revoked: 1 } })));
        }
        return Promise.resolve(new Response(JSON.stringify({ ok: true, data: sessionList })));
      },
    });

    await expect(client.ownerWhoami()).resolves.toEqual({
      ok: true,
      value: { actor: 'owner', via: 'session', ownerAuth: 'initialised' },
    });
    await expect(client.ownerSessionsList()).resolves.toEqual({ ok: true, value: sessionList });
    await expect(client.ownerSessionDelete()).resolves.toEqual({ ok: true, value: { revoked: true } });
    await expect(client.ownerSessionsRevokeAll()).resolves.toEqual({ ok: true, value: { revoked: 1 } });
    expect(seen).toEqual({
      urls: [
        'http://example.test/api/owner/whoami',
        'http://example.test/api/owner/sessions',
        'http://example.test/api/owner/sessions/current',
        'http://example.test/api/owner/sessions/revoke-all',
      ],
      methods: ['GET', 'GET', 'DELETE', 'POST'],
    });
  });

  it('calls credential list, issue and revoke routes', async () => {
    const seen: { urls: string[]; methods: string[]; bodies: unknown[] } = { urls: [], methods: [], bodies: [] };
    const client = createApiClient({
      baseUrl: 'http://example.test',
      fetchImpl: (input, init) => {
        seen.urls.push(inputUrl(input));
        seen.methods.push(init?.method ?? '');
        if (init?.body !== undefined) seen.bodies.push(z.unknown().parse(JSON.parse(z.string().parse(init.body))));
        if (seen.urls.at(-1)?.endsWith('/api/credentials') && init?.method === 'GET') {
          return Promise.resolve(new Response(JSON.stringify({ ok: true, data: [credentialPayload] })));
        }
        if (seen.urls.at(-1)?.endsWith('/api/credentials') && init?.method === 'POST') {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                ok: true,
                data: {
                  credential: credentialPayload,
                  token:
                    'ztab_00000000-0000-4000-8000-000000000002_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12',
                  warnings: [],
                },
              }),
            ),
          );
        }
        return Promise.resolve(new Response(JSON.stringify({ ok: true, data: { credential: credentialPayload } })));
      },
    });

    await expect(client.credentialsList()).resolves.toEqual({ ok: true, value: [credentialPayload] });
    await expect(
      client.credentialIssue({
        name: 'agent',
        connectionId: '00000000-0000-4000-8000-000000000001',
        executionMode: 'approval',
        grants: [{ operationId: 'gmail.labels.list', constraints: {} }],
      }),
    ).resolves.toMatchObject({ ok: true, value: { credential: credentialPayload } });
    await expect(client.credentialRevoke(credentialPayload.id)).resolves.toEqual({
      ok: true,
      value: { credential: credentialPayload },
    });
    expect(seen.urls).toEqual([
      'http://example.test/api/credentials',
      'http://example.test/api/credentials',
      'http://example.test/api/credentials/00000000-0000-4000-8000-000000000002/revoke',
    ]);
    expect(seen.methods).toEqual(['GET', 'POST', 'POST']);
    expect(seen.bodies).toEqual([
      {
        name: 'agent',
        connectionId: '00000000-0000-4000-8000-000000000001',
        executionMode: 'approval',
        grants: [{ operationId: 'gmail.labels.list', constraints: {} }],
      },
    ]);
  });

  it('calls connection list and revoke routes', async () => {
    const seen: { urls: string[]; methods: string[] } = { urls: [], methods: [] };
    const client = createApiClient({
      baseUrl: 'http://example.test',
      fetchImpl: (input, init) => {
        seen.urls.push(inputUrl(input));
        seen.methods.push(init?.method ?? '');
        if (init?.method === 'GET') {
          return Promise.resolve(new Response(JSON.stringify({ ok: true, data: [connectionPayload] })));
        }
        return Promise.resolve(new Response(JSON.stringify({ ok: true, data: { connection: { ...connectionPayload, status: 'revoked' } } })));
      },
    });

    await expect(client.connectionsList()).resolves.toEqual({ ok: true, value: [connectionPayload] });
    await expect(client.connectionRevoke(connectionPayload.id)).resolves.toMatchObject({
      ok: true,
      value: { connection: { id: connectionPayload.id, status: 'revoked' } },
    });
    expect(seen).toEqual({
      urls: [
        'http://example.test/api/connections',
        'http://example.test/api/connections/00000000-0000-4000-8000-000000000001',
      ],
      methods: ['GET', 'DELETE'],
    });
  });

  it('calls project lifecycle routes', async () => {
    const seen: { urls: string[]; methods: string[]; bodies: unknown[] } = { urls: [], methods: [], bodies: [] };
    const projectDetail = { project: projectPayload, operations: [] };
    const client = createApiClient({
      baseUrl: 'http://example.test',
      fetchImpl: (input, init) => {
        const url = inputUrl(input);
        seen.urls.push(url);
        seen.methods.push(init?.method ?? '');
        if (init?.body !== undefined) seen.bodies.push(z.unknown().parse(JSON.parse(z.string().parse(init.body))));
        if (url.endsWith('/api/projects') && init?.method === 'GET') {
          return Promise.resolve(new Response(JSON.stringify({ ok: true, data: [{ ...projectPayload, secretCall: null }] })));
        }
        if (url.endsWith('/api/projects') && init?.method === 'POST') {
          return Promise.resolve(new Response(JSON.stringify({ ok: true, data: projectDetail })));
        }
        if (url.endsWith('/operations')) {
          return Promise.resolve(
            new Response(JSON.stringify({ ok: true, data: { records: [operationPayload], created: true } })),
          );
        }
        if (url.endsWith('/submit')) {
          return Promise.resolve(
            new Response(JSON.stringify({ ok: true, data: { ...projectDetail, executorEnqueued: false } })),
          );
        }
        if (url.endsWith('/approve')) {
          return Promise.resolve(
            new Response(JSON.stringify({ ok: true, data: { ...projectDetail, executorEnqueued: true } })),
          );
        }
        return Promise.resolve(new Response(JSON.stringify({ ok: true, data: projectDetail })));
      },
    });

    await expect(client.projectsList()).resolves.toEqual({ ok: true, value: [{ ...projectPayload, secretCall: null }] });
    await expect(client.projectCreate({ name: 'batch' })).resolves.toEqual({ ok: true, value: projectDetail });
    await expect(client.projectGet(projectPayload.id)).resolves.toEqual({ ok: true, value: projectDetail });
    await expect(
      client.projectOperationPropose(projectPayload.id, {
        operationId: operationPayload.operationId,
        input: { id: 'message-1' },
        clientRef: 'item-1',
      }),
    ).resolves.toEqual({ ok: true, value: { records: [operationPayload], created: true } });
    await expect(client.projectSubmit(projectPayload.id)).resolves.toMatchObject({
      ok: true,
      value: { executorEnqueued: false },
    });
    await expect(client.projectPreview(projectPayload.id)).resolves.toEqual({ ok: true, value: projectDetail });
    await expect(
      client.projectApprove(projectPayload.id, { expectedProjectHash: 'project-hash', rejectItemIds: [operationPayload.id], allowStale: true }),
    ).resolves.toMatchObject({ ok: true, value: { executorEnqueued: true } });
    await expect(client.projectReject(projectPayload.id)).resolves.toEqual({ ok: true, value: projectDetail });
    await expect(client.projectCancel(projectPayload.id)).resolves.toEqual({ ok: true, value: projectDetail });
    expect(seen.urls).toEqual([
      'http://example.test/api/projects',
      'http://example.test/api/projects',
      `http://example.test/api/projects/${projectPayload.id}`,
      `http://example.test/api/projects/${projectPayload.id}/operations`,
      `http://example.test/api/projects/${projectPayload.id}/submit`,
      `http://example.test/api/projects/${projectPayload.id}/preview`,
      `http://example.test/api/projects/${projectPayload.id}/approve`,
      `http://example.test/api/projects/${projectPayload.id}/reject`,
      `http://example.test/api/projects/${projectPayload.id}/cancel`,
    ]);
    expect(seen.methods).toEqual(['GET', 'POST', 'GET', 'POST', 'POST', 'GET', 'POST', 'POST', 'POST']);
    expect(seen.bodies).toEqual([
      { name: 'batch' },
      { operationId: operationPayload.operationId, input: { id: 'message-1' }, clientRef: 'item-1' },
      { expectedProjectHash: 'project-hash', rejectItemIds: [operationPayload.id], allowStale: true },
    ]);
  });

  it('passes an error envelope through untouched', async () => {
    const client = createApiClient({
      baseUrl: '',
      fetchImpl: () =>
        Promise.resolve(new Response(
          JSON.stringify({ ok: false, error: { code: 'provider_error', message: 'Google failed' } }),
          { status: 502 },
        )),
    });

    await expect(client.healthReady()).resolves.toEqual({
      ok: false,
      error: { code: 'provider_error', message: 'Google failed' },
    });
  });

  it('keeps every route under the base path given as baseUrl', async () => {
    const seen: string[] = [];
    const client = createApiClient({
      baseUrl: '/ztab',
      fetchImpl: (input) => {
        seen.push(inputUrl(input));
        return Promise.resolve(new Response(JSON.stringify({ ok: true, data: healthPayload })));
      },
    });

    await expect(client.health()).resolves.toMatchObject({ ok: true });
    expect(seen).toEqual(['/ztab/api/health']);
  });

  it('returns internal for contract drift', async () => {
    const client = createApiClient({
      baseUrl: 'http://example.test',
      fetchImpl: () => Promise.resolve(new Response(JSON.stringify({ ok: true, data: { status: 'broken' } }))),
    });

    await expect(client.health()).resolves.toMatchObject({
      ok: false,
      error: { code: 'internal' },
    });
  });

  it('returns internal for a non-JSON response', async () => {
    const client = createApiClient({
      baseUrl: '',
      fetchImpl: () => Promise.resolve(new Response('<html>oops</html>', { status: 500 })),
    });

    await expect(client.health()).resolves.toMatchObject({ ok: false, error: { code: 'internal' } });
  });

  it('returns internal for an envelope the contract does not know', async () => {
    const client = createApiClient({
      baseUrl: '',
      fetchImpl: () => Promise.resolve(new Response(JSON.stringify({ status: 'ok' }))),
    });

    await expect(client.health()).resolves.toMatchObject({ ok: false, error: { code: 'internal' } });
  });

  it('returns internal when the network rejects', async () => {
    const client = createApiClient({
      baseUrl: '',
      fetchImpl: () => Promise.reject(new Error('ECONNREFUSED')),
    });
    const remote = createApiClient({
      baseUrl: 'http://127.0.0.1:47310',
      fetchImpl: () => Promise.reject(new Error('ECONNREFUSED')),
    });

    await expect(client.health()).resolves.toMatchObject({
      ok: false,
      error: { code: 'internal', details: { remedy: 'check that the bridge is running at this origin' } },
    });
    await expect(remote.health()).resolves.toMatchObject({
      ok: false,
      error: { code: 'internal', details: { remedy: 'check that the bridge is running at http://127.0.0.1:47310' } },
    });
  });

  it('marks a transport failure as bridge_unreachable and as transient, and keeps every other error final', async () => {
    const answering = (response: () => Response | Promise<never>) => createApiClient({ baseUrl: '', fetchImpl: () => Promise.resolve().then(response) });
    const outcomes = await Promise.all([
      answering(() => Promise.reject(new Error('ECONNREFUSED'))).health(),
      answering(() => new Response('<html>bad gateway</html>', { status: 502 })).health(),
      answering(() => new Response('<html>unavailable</html>', { status: 503 })).health(),
      answering(() => new Response(JSON.stringify({ message: 'upstream timeout' }), { status: 504 })).health(),
      answering(() => new Response('<html>oops</html>', { status: 500 })).health(),
      answering(() => new Response(JSON.stringify({ ok: false, error: { code: 'internal', message: 'boom' } }), { status: 503 })).health(),
      answering(() => new Response(JSON.stringify({ ok: false, error: { code: 'rate_limited', message: 'slow down' } }), { status: 429 })).health(),
      answering(() => new Response(JSON.stringify({ ok: false, error: { code: 'not_found', message: 'gone' } }), { status: 404 })).health(),
    ]);

    expect(outcomes.map((outcome) => (outcome.ok ? 'ok' : `${outcome.error.code}:${String(isTransientReadError(outcome.error))}`))).toEqual([
      'internal:true',
      'internal:true',
      'internal:true',
      'internal:true',
      'internal:false',
      'internal:false',
      'rate_limited:true',
      'not_found:false',
    ]);
    expect(outcomes[1]).toMatchObject({ ok: false, error: { message: 'No bridge answer from /api/health (HTTP 502)', details: { reason: 'bridge_unreachable' } } });
  });
});
