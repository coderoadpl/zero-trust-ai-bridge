import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { expect, it } from 'vitest';
import { z } from 'zod';

import { migrate } from '#adapters/db/migrate.js';
import { ok } from '#core/domain/index.js';
import { executeProject, serverEnvSchema } from '#core/server/index.js';

import { buildApp } from './app.js';
import { compose, type AppDeps } from './composition.js';

const proposedData = z.object({ records: z.array(z.object({ id: z.uuid() })) });
const responseData = z.object({ ok: z.literal(true), data: z.unknown() });
const tokenData = z.object({ credential: z.object({ id: z.uuid() }), token: z.string() });
const projectData = z.object({ project: z.object({ id: z.uuid(), projectHash: z.string().nullable() }) });
const callerToken = 'fake-broker-caller-token-0123456789abcdef';
const decoded = async (response: Response) => responseData.parse(await response.json()).data;

const withBrokerRoutes = async (exercise: (fixture: {
  deps: AppDeps;
  owner: ReturnType<typeof buildApp>;
  agent: ReturnType<typeof buildApp>;
  observed: { body: unknown; authorization: string | undefined }[];
}) => Promise<void>) => {
  const observed: { body: unknown; authorization: string | undefined }[] = [];
  const broker = createServer((req, res) => {
    if (req.method === 'GET' && req.url === '/health') { res.writeHead(200).end(JSON.stringify({ commit: 'b'.repeat(40) })); return; }
    req.setEncoding('utf8');
    let text = '';
    req.on('data', (chunk: string) => { text += chunk; });
    req.on('end', () => {
      if (req.method !== 'POST' || req.url !== '/call') { res.writeHead(404).end(); return; }
      observed.push({ body: JSON.parse(text), authorization: req.headers.authorization });
      res.writeHead(200, { 'content-type': 'application/json' }).end('{"state":"idle"}');
    });
  });
  await new Promise<void>((resolve) => { broker.listen(0, '127.0.0.1', resolve); });
  const address = broker.address();
  if (address === null || typeof address === 'string') throw new Error('Missing stub address');
  const dir = await mkdtemp(join(tmpdir(), 'ztab-broker-routes-'));
  try {
    const tokenFile = join(dir, 'broker-caller-token');
    await writeFile(tokenFile, callerToken, { mode: 0o600 });
    const env = serverEnvSchema.parse({
      ZTAB_MASTER_KEY: Buffer.alloc(32).toString('base64'), ZTAB_DB_PATH: join(dir, 'data'),
      ZTAB_BROKER_URL: `http://127.0.0.1:${address.port}`, ZTAB_BROKER_TOKEN_FILE: tokenFile, ZTAB_GMAIL_ADAPTER: 'fake', ZTAB_DRIVE_ADAPTER: 'fake',
    });
    await migrate(env);
    const composed = await compose(env);
    try {
      const deps: AppDeps = { ...composed, peerAddress: () => '127.0.0.1', executorQueue: { enqueueProject: () => Promise.resolve(ok(undefined)) } };
      const owner = buildApp(deps, 'owner');
      const agent = buildApp(deps, 'agent');
      await exercise({ deps, owner, agent, observed });
    } finally { await composed.close(); }
  } finally {
    await Promise.all([rm(dir, { recursive: true, force: true }), new Promise<void>((resolve) => { broker.close(() => { resolve(); }); })]);
  }
};

const request = (app: ReturnType<typeof buildApp>, path: string, token: string, body?: unknown, method = 'POST') => app.request(path, {
  method, headers: { authorization: `Bearer ${token}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
  ...(body === undefined ? {} : { body: JSON.stringify(body) }),
});

const issueOwner = async (deps: AppDeps, owner: ReturnType<typeof buildApp>) => {
  const setupCode = (await readFile(deps.ownerSetupCodeFile, 'utf8')).trim();
  return z.object({ ownerToken: z.string() }).parse(await decoded(await request(owner, '/api/owner/init', '', { setupCode }))).ownerToken;
};

const grant = { operationId: 'broker.call', constraints: { operation: { kind: 'exact', value: 'ha.state.get', required: true } } };
const input = { operation: 'ha.state.get', parameters: { entityId: 'camera.front' } };
const project = async (agent: ReturnType<typeof buildApp>, token: string) => projectData.parse(await decoded(await request(agent, '/api/projects', token, { name: 'broker-request' }))).project.id;
const propose = (agent: ReturnType<typeof buildApp>, token: string, id: string, call = input) => request(agent, `/api/projects/${id}/operations`, token, { operationId: 'broker.call', input: call });
const approve = (owner: ReturnType<typeof buildApp>, token: string, id: string, projectHash: string | null) => request(owner, `/api/projects/${id}/approve`, token, { expectedProjectHash: projectHash });
const preview = async (owner: ReturnType<typeof buildApp>, token: string, id: string) =>
  projectData.parse(await decoded(await request(owner, `/api/projects/${id}/preview`, token, undefined, 'GET'))).project.projectHash;

it('sends exactly one broker request, only for the named grant after owner approval', () => withBrokerRoutes(async ({ deps, owner, agent, observed }) => {
  const health = await decoded(await agent.request('/api/health'));
  expect(deps.migrationsHead).toMatch(/^[0-9a-f]{64}$/u);
  expect(health).toEqual({ sha: 'local', brokerSha: 'b'.repeat(40), migrationsHead: deps.migrationsHead, database: 'up', broker: 'up', lastVerifiedBackupAt: null });
  const ownerToken = await issueOwner(deps, owner);
  const issue = (name: string, grants: unknown[]) => request(owner, '/api/credentials', ownerToken, { name, grants, executionMode: 'approval' });
  expect((await issue('agent-one', [{ ...grant, constraints: {} }])).status).toBe(400);
  expect((await issue('agent-one', [{ ...grant, constraints: { operation: { kind: 'pattern', regex: '.*', required: true } } }])).status).toBe(400);
  const one = tokenData.parse(await decoded(await issue('agent-one', [grant])));
  const two = tokenData.parse(await decoded(await issue('agent-two', [])));
  const denied = await propose(agent, two.token, await project(agent, two.token));
  expect(z.object({ error: z.object({ code: z.literal('forbidden') }) }).safeParse(await denied.json()).success).toBe(true);
  expect(observed).toEqual([]);
  const approvedId = await project(agent, one.token);
  const approvedOperation = proposedData.parse(await decoded(await propose(agent, one.token, approvedId))).records[0];
  if (approvedOperation === undefined) throw new Error('No proposed operation');
  await decoded(await request(agent, `/api/projects/${approvedId}/submit`, one.token));
  await decoded(await approve(owner, ownerToken, approvedId, await preview(owner, ownerToken, approvedId)));
  const revokedId = await project(agent, one.token);
  await decoded(await propose(agent, one.token, revokedId));
  await decoded(await request(owner, `/api/credentials/${one.credential.id}/revoke`, ownerToken));
  expect((await request(agent, `/api/projects/${revokedId}/submit`, one.token)).ok).toBe(false);
  await executeProject(deps, approvedId);
  expect(observed).toEqual([]);
  expect(await decoded(await request(owner, `/api/operations/${approvedOperation.id}`, ownerToken, undefined, 'GET'))).toMatchObject({ status: 'failed' });
  let now = Date.now();
  const timedDeps = { ...deps, clock: { nowIso: () => new Date(now).toISOString() } };
  const timedOwner = buildApp(timedDeps, 'owner');
  const timedAgent = buildApp(timedDeps, 'agent');
  const expiring = tokenData.parse(await decoded(await request(timedOwner, '/api/credentials', ownerToken, {
    name: 'expiring', grants: [grant], executionMode: 'approval', expiresAt: new Date(now + 3_600_000).toISOString(),
  })));
  const expiringId = await project(timedAgent, expiring.token);
  const expiringOperation = proposedData.parse(await decoded(await propose(timedAgent, expiring.token, expiringId))).records[0];
  if (expiringOperation === undefined) throw new Error('No proposed operation');
  await decoded(await request(timedAgent, `/api/projects/${expiringId}/submit`, expiring.token));
  await decoded(await approve(timedOwner, ownerToken, expiringId, await preview(timedOwner, ownerToken, expiringId)));
  now += 7_200_000;
  await executeProject(timedDeps, expiringId);
  expect(observed).toEqual([]);
  expect(await decoded(await request(timedOwner, `/api/operations/${expiringOperation.id}`, ownerToken, undefined, 'GET'))).toMatchObject({
    status: 'failed', error: { code: 'credential_expired' },
  });
  const reissued = tokenData.parse(await decoded(await issue('agent-one', [grant])));
  const id = await project(agent, reissued.token);
  expect((await propose(agent, reissued.token, id, { operation: 'ha.state.list', parameters: { entityId: 'camera.front' } })).ok).toBe(false);
  await decoded(await propose(agent, reissued.token, id));
  await decoded(await request(agent, `/api/projects/${id}/submit`, reissued.token));
  const projectHash = await preview(owner, ownerToken, id);
  await executeProject(deps, id);
  expect(observed).toEqual([]);
  await decoded(await approve(owner, ownerToken, id, projectHash));
  expect((await executeProject(deps, id)).ok).toBe(true);
  expect(observed).toEqual([{ body: input, authorization: `Bearer ${callerToken}` }]);
}), 30_000);

it('charges the credential outbound bucket for each approved broker operation', () => withBrokerRoutes(async ({ deps, observed }) => {
  const fixedClockDeps = { ...deps, clock: { nowIso: () => '2026-11-29T07:00:00.000Z' } };
  const fixedOwner = buildApp(fixedClockDeps, 'owner');
  const fixedAgent = buildApp(fixedClockDeps, 'agent');
  const ownerToken = await issueOwner(fixedClockDeps, fixedOwner);
  const { token } = tokenData.parse(await decoded(await request(fixedOwner, '/api/credentials', ownerToken, {
    name: 'limited', grants: [grant], executionMode: 'approval', rateLimit: { googleCallsPerMinute: 1 },
  })));
  const id = await project(fixedAgent, token);
  await decoded(await propose(fixedAgent, token, id));
  const secondInput = { ...input, parameters: { entityId: 'camera.back' } };
  const second = proposedData.parse(await decoded(await propose(fixedAgent, token, id, secondInput))).records[0];
  if (second === undefined) throw new Error('No proposed operation');
  await decoded(await request(fixedAgent, `/api/projects/${id}/submit`, token));
  await decoded(await approve(fixedOwner, ownerToken, id, await preview(fixedOwner, ownerToken, id)));
  expect((await executeProject(fixedClockDeps, id)).ok).toBe(true);
  expect(observed).toEqual([{ body: input, authorization: `Bearer ${callerToken}` }]);
  expect(await decoded(await request(fixedOwner, `/api/operations/${second.id}`, ownerToken, undefined, 'GET'))).toMatchObject({
    status: 'failed', error: { code: 'rate_limited', details: { bucket: 'google_calls_per_minute', requestSent: false } },
  });
}), 30_000);
