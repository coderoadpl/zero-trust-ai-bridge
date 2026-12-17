import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';

import { afterEach, describe, expect, it } from 'vitest';
import { z } from 'zod';

import { migrate } from '#adapters/db/migrate.js';
import {
  API_ROUTES,
  createStreamDecoder,
  credentialIssueOutputSchema,
  releaseDetailOutputSchema,
  releaseProfileChangeOutputSchema,
  releasePublicSchema,
  type StreamEvent,
} from '#core/contract/index.js';
import { CredentialSchema, isoPlusSeconds, ok, projectStatusEvent, type JsonValue } from '#core/domain/index.js';
import { serverEnvSchema, type AuditAppendInput } from '#core/server/index.js';

import { buildApp } from './app.js';
import { compose, type AppDeps } from './composition.js';

const masterKey = Buffer.alloc(32).toString('base64');
const start = '2026-11-20T08:00:00.000Z';
const plantedName = 'PLANTED-project-name-4711';
const plantedNote = 'PLANTED-project-note-4712';
const plantedClaim = '/home/PLANTED-claim-cwd-4713';
const plantedValue = 'PLANTED-secret-value-4714-abcdef';
const bearer = { kind: 'header', name: 'Authorization', scheme: 'bearer' };
const claim = { freeArgs: [], hostname: 'node-exec', cwd: plantedClaim, cliVersion: '0.1.0', subcommand: 'print' };

const envelopeSchema = z.discriminatedUnion('ok', [
  z.object({ ok: z.literal(true), data: z.unknown() }),
  z.object({ ok: z.literal(false), error: z.object({ code: z.string(), message: z.string(), details: z.unknown().optional() }) }),
]);
const idSchema = z.looseObject({ id: z.uuid() });
const projectSchema = z.looseObject({ project: z.looseObject({ id: z.uuid(), status: z.string(), projectHash: z.string().nullable() }) });
const submitSchema = z.looseObject({ awaiting: z.string().optional(), executorEnqueued: z.boolean() });
const availableSchema = z.looseObject({ pool: z.string(), name: z.string(), effectiveApproval: z.string().optional() }).array();

interface Call {
  status: number;
  text: string;
  envelope: z.output<typeof envelopeSchema>;
}

type Headers = Record<string, string>;

const data = <Schema extends z.ZodType>(result: Call, schema: Schema): z.output<Schema> => {
  if (!result.envelope.ok) throw new Error(`expected ok, got ${result.text}`);
  return schema.parse(result.envelope.data);
};

const failure = (result: Call): { status: number; code: string; details: unknown } => {
  if (result.envelope.ok) throw new Error(`expected an error, got ${result.text}`);
  return { status: result.status, code: result.envelope.error.code, details: result.envelope.error.details };
};

interface StreamReader {
  status: number;
  contentType: string | null;
  next: () => Promise<StreamEvent | 'closed' | 'dropped'>;
  raw: () => string;
  cancel: () => Promise<void>;
}

const cleanups: (() => Promise<void>)[] = [];

afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

const manualTimer = () => {
  const ticks = new Set<() => void>();
  return {
    timer: {
      every: (_milliseconds: number, tick: () => void) => {
        ticks.add(tick);
        return {
          cancel: () => {
            ticks.delete(tick);
          },
        };
      },
    },
    fire: () => {
      for (const tick of [...ticks]) tick();
    },
  };
};

const harness = async (extraEnv: Record<string, string> = {}) => {
  const dataDir = await mkdtemp(join(tmpdir(), 'ztab-live-approval-'));
  const stateFile = join(dataDir, 'http-state.json');
  await writeFile(stateFile, JSON.stringify({ hosts: { 'echo.fake.test': { addresses: ['192.0.43.11'], behaviour: { kind: 'echo' } } } }), { mode: 0o600 });
  const env = serverEnvSchema.parse({
    ZTAB_MASTER_KEY: masterKey,
    ZTAB_DB_PATH: dataDir,
    ZTAB_GMAIL_ADAPTER: 'fake',
    ZTAB_DRIVE_ADAPTER: 'fake',
    ZTAB_HTTP_ADAPTER: 'fake',
    ZTAB_FAKE_HTTP_STATE_FILE: stateFile,
    ZTAB_GLOBAL_OWNER_REQUESTS_PER_MINUTE: '100000',
    ZTAB_GLOBAL_REQUESTS_PER_MINUTE: '100000',
    ZTAB_RELEASE_ENABLED: 'true',
    ...extraEnv,
  });
  await migrate(env);
  const composed = await compose(env);
  cleanups.push(async () => {
    await composed.close();
    await rm(dataDir, { recursive: true, force: true });
  });
  let now = start;
  const counts = { inbound: 0, touches: 0 };
  const clock = manualTimer();
  const deps: AppDeps = {
    ...composed,
    clock: { nowIso: () => now },
    peerAddress: () => '127.0.0.1',
    executorQueue: { enqueueProject: () => Promise.resolve(ok(undefined)) },
    timer: clock.timer,
    rateLimits: {
      ...composed.rateLimits,
      consumeInboundRequest: (...input) => {
        counts.inbound += 1;
        return composed.rateLimits.consumeInboundRequest(...input);
      },
    },
    ownerAuth: {
      ...composed.ownerAuth,
      touchSession: (input) => {
        counts.touches += 1;
        return composed.ownerAuth.touchSession(input);
      },
    },
  };
  const app = buildApp(deps);
  const setupCode = (await readFile(deps.ownerSetupCodeFile, 'utf8')).trim();
  const init = await app.request('/api/owner/init', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ setupCode }) });
  let ownerToken = z.object({ data: z.object({ ownerToken: z.string() }) }).parse(await init.json()).data.ownerToken;
  const send = async (target: ReturnType<typeof buildApp>, headers: Headers, method: string, path: string, body?: unknown): Promise<Call> => {
    const response = await target.request(path, {
      method,
      headers: { ...headers, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const text = await response.text();
    return { status: response.status, text, envelope: envelopeSchema.parse(JSON.parse(text)) };
  };
  const auth = (token: string): Headers => ({ authorization: `Bearer ${token}` });
  const stream = async (headers: Headers, path: string, target = app): Promise<StreamReader> => {
    const response = await target.request(path, { headers: { ...headers, accept: 'text/event-stream' } });
    const body = response.body;
    if (body === null) throw new Error('stream answered without a body');
    const reader = body.getReader();
    const text = new TextDecoder();
    const decoder = createStreamDecoder();
    const queued: StreamEvent[] = [];
    let raw = '';
    return {
      status: response.status,
      contentType: response.headers.get('content-type'),
      next: async () => {
        while (queued.length === 0) {
          let chunk: ReadableStreamReadResult<Uint8Array>;
          try {
            chunk = await reader.read();
          } catch {
            return 'dropped';
          }
          if (chunk.done) return 'closed';
          const decoded = text.decode(chunk.value, { stream: true });
          raw += decoded;
          queued.push(...decoder.push(decoded).events);
        }
        return queued.shift() ?? 'closed';
      },
      raw: () => raw,
      cancel: () => reader.cancel(),
    };
  };
  const owner = (method: string, path: string, body?: unknown) => send(app, auth(ownerToken), method, path, body);
  const issue = async (name: string) => data(await owner('POST', '/api/credentials', { name, executionMode: 'approval', grants: [] }), credentialIssueOutputSchema);
  const createProject = async (token: string, name = plantedName) =>
    data(await send(app, auth(token), 'POST', '/api/projects', { name, note: plantedNote }), projectSchema).project.id;
  return {
    deps,
    app,
    counts,
    send,
    auth,
    stream,
    owner,
    issue,
    createProject,
    ownerToken: () => ownerToken,
    setOwnerToken: (token: string) => {
      ownerToken = token;
    },
    tick: clock.fire,
    advance: (seconds: number) => {
      now = isoPlusSeconds(now, seconds);
    },
  };
};

type Harness = Awaited<ReturnType<typeof harness>>;

const releaseWorld = async (h: Harness) => {
  const pool = data(await h.owner('POST', '/api/secret-pools', { name: 'fleet' }), idSchema);
  const secretId = data(
    await h.owner('POST', '/api/secrets', { poolId: pool.id, name: 'kube', value: plantedValue, placement: bearer, hosts: [{ host: 'api.example.com', scheme: 'https' }] }),
    z.looseObject({ secret: idSchema }),
  ).secret.id;
  data(await h.owner('PATCH', `/api/secrets/${secretId}`, { releaseMode: 'approval' }), z.unknown());
  const device = await h.issue('device');
  const profile = data(await h.owner('POST', '/api/release-profiles', { name: 'print-kube', secretId, target: { kind: 'stdout' } }), releaseProfileChangeOutputSchema).profile;
  data(await h.owner('PUT', `/api/release-profiles/${profile.id}/grants/${device.credential.id}`, { mode: 'approval' }), z.unknown());
  const request = async () => data(await h.send(h.app, h.auth(device.token), 'POST', '/api/releases', { profile: profile.name, claim }), releasePublicSchema);
  const approve = async (id: string) => {
    const shown = data(await h.owner('GET', `/api/releases/${id}`), releaseDetailOutputSchema);
    return data(await h.owner('POST', `/api/releases/${id}/approve`, { expectedReleaseHash: shown.release.bindingHash }), releaseDetailOutputSchema);
  };
  return { device, profile, request, approve };
};

const projectFrame = (projectId: string, credentialId: string, status: string) => ({ name: 'project.status', data: { projectId, credentialId, status } });

const releaseFrame = (releaseId: string, credentialId: string, status: string) => ({ name: 'release.status', data: { releaseId, credentialId, status } });

const ready = (scope: 'agent' | 'owner') => ({ name: 'ready', data: { scope, heartbeatSeconds: 15, idleSeconds: 300 } });

describe('the agent event stream', () => {
  it('tells a waiting agent the owner decision live: subscribe, then read, without losing a decision that lands in between', async () => {
    const h = await harness();
    const agent = await h.issue('waiting-agent');
    const projectId = await h.createProject(agent.token);
    const submitted = data(await h.send(h.app, h.auth(agent.token), 'POST', `/api/projects/${projectId}/submit`), submitSchema);
    expect(submitted).toMatchObject({ awaiting: 'owner', executorEnqueued: false });

    const events = await h.stream(h.auth(agent.token), API_ROUTES.agentEvents.path);
    expect([events.status, events.contentType]).toEqual([200, 'text/event-stream; charset=utf-8']);
    expect(await events.next()).toEqual(ready('agent'));
    const decidedAt = performance.now();
    data(await h.owner('POST', `/api/projects/${projectId}/reject`), z.unknown());
    const read = data(await h.send(h.app, h.auth(agent.token), 'GET', `/api/projects/${projectId}`), projectSchema);
    expect(read.project.status).toBe('rejected');
    expect(await events.next()).toEqual(projectFrame(projectId, agent.credential.id, 'rejected'));
    expect(performance.now() - decidedAt).toBeLessThan(1000);
    await events.cancel();
  }, 120_000);

  it('needs no replay on reconnect: a decision taken while no stream is open is in the read after the next ready', async () => {
    const h = await harness();
    const agent = await h.issue('reconnecting-agent');
    const projectId = await h.createProject(agent.token);
    data(await h.send(h.app, h.auth(agent.token), 'POST', `/api/projects/${projectId}/submit`), z.unknown());
    const first = await h.stream(h.auth(agent.token), API_ROUTES.agentEvents.path);
    expect(await first.next()).toEqual(ready('agent'));
    await first.cancel();

    data(await h.owner('POST', `/api/projects/${projectId}/reject`), z.unknown());
    const again = await h.stream(h.auth(agent.token), API_ROUTES.agentEvents.path);
    expect(await again.next()).toEqual(ready('agent'));
    expect(data(await h.send(h.app, h.auth(agent.token), 'GET', `/api/projects/${projectId}`), projectSchema).project.status).toBe('rejected');
    const cancelled = await h.createProject(agent.token);
    expect(await again.next()).toEqual(projectFrame(cancelled, agent.credential.id, 'draft'));
    await again.cancel();
  }, 120_000);

  it('scopes each agent to its own items, withholds releases while releases are off, gives the owner every item and carries no agent text', async () => {
    const h = await harness();
    const world = await releaseWorld(h);
    const other = await h.issue('other-agent');
    const releasesOff = buildApp({ ...h.deps, releaseEnabled: false });
    const device = await h.stream(h.auth(world.device.token), API_ROUTES.agentEvents.path);
    const deviceOff = await h.stream(h.auth(world.device.token), API_ROUTES.agentEvents.path, releasesOff);
    const otherEvents = await h.stream(h.auth(other.token), API_ROUTES.agentEvents.path);
    const ownerEvents = await h.stream(h.auth(h.ownerToken()), API_ROUTES.ownerEvents.path);
    for (const [reader, scope] of [[device, 'agent'], [deviceOff, 'agent'], [otherEvents, 'agent'], [ownerEvents, 'owner']] as const) {
      expect(await reader.next()).toEqual(ready(scope));
    }

    const pending = await world.request();
    const otherProject = await h.createProject(other.token);
    const deviceProject = await h.createProject(world.device.token);
    await world.approve(pending.id);

    const deviceId = world.device.credential.id;
    expect([await device.next(), await device.next(), await device.next()]).toEqual([
      releaseFrame(pending.id, deviceId, 'pending'),
      projectFrame(deviceProject, deviceId, 'draft'),
      releaseFrame(pending.id, deviceId, 'approved'),
    ]);
    const deviceOffNext = await deviceOff.next();
    expect(deviceOffNext).toEqual(projectFrame(deviceProject, deviceId, 'draft'));
    expect(await otherEvents.next()).toEqual(projectFrame(otherProject, other.credential.id, 'draft'));
    expect([await ownerEvents.next(), await ownerEvents.next(), await ownerEvents.next(), await ownerEvents.next()]).toEqual([
      releaseFrame(pending.id, deviceId, 'pending'),
      projectFrame(otherProject, other.credential.id, 'draft'),
      projectFrame(deviceProject, deviceId, 'draft'),
      releaseFrame(pending.id, deviceId, 'approved'),
    ]);
    const afterApproval = await h.createProject(world.device.token);
    expect(await deviceOff.next()).toEqual(projectFrame(afterApproval, deviceId, 'draft'));
    expect(await device.next()).toEqual(projectFrame(afterApproval, deviceId, 'draft'));

    for (const reader of [device, deviceOff, otherEvents, ownerEvents]) {
      for (const planted of [plantedName, plantedNote, plantedClaim, plantedValue, 'node-exec', other.credential.name]) {
        expect(reader.raw()).not.toContain(planted);
      }
      await reader.cancel();
    }
  }, 120_000);

  it('answers every refusal of §3.64 in order through the envelope, and polling keeps working when the stream is off', async () => {
    const h = await harness();
    const agent = await h.issue('refused-agent');
    const agentHeaders = h.auth(agent.token);
    const ownerHeaders = h.auth(h.ownerToken());
    const answer = async (target: ReturnType<typeof buildApp>, headers: Headers, route: 'agentEvents' | 'ownerEvents') => {
      const result = await h.send(target, headers, 'GET', API_ROUTES[route].path);
      return { ...failure(result), status: result.status };
    };
    const off = buildApp({ ...h.deps, eventsEnabled: false, killSwitch: 'all' });
    const killed = buildApp({ ...h.deps, killSwitch: 'all' });

    expect(await answer(off, {}, 'agentEvents')).toMatchObject({ status: 401, code: 'unauthorized' });
    expect(await answer(off, { authorization: 'Bearer ztab_not-a-token' }, 'ownerEvents')).toMatchObject({ status: 401, code: 'unauthorized' });
    expect(await answer(off, ownerHeaders, 'agentEvents')).toMatchObject({ status: 403, code: 'forbidden' });
    expect(await answer(off, agentHeaders, 'ownerEvents')).toMatchObject({ status: 403, code: 'forbidden' });
    expect(await answer(off, agentHeaders, 'agentEvents')).toEqual({ status: 404, code: 'not_found', details: { reason: 'events_disabled' } });
    expect(await answer(off, ownerHeaders, 'ownerEvents')).toEqual({ status: 404, code: 'not_found', details: { reason: 'events_disabled' } });
    expect(await answer(killed, agentHeaders, 'agentEvents')).toEqual({ status: 403, code: 'forbidden', details: { reason: 'kill_switch' } });
    const ownerDuringKill = await h.stream(ownerHeaders, API_ROUTES.ownerEvents.path, killed);
    expect(await ownerDuringKill.next()).toEqual(ready('owner'));
    await ownerDuringKill.cancel();
    const projectId = await h.createProject(agent.token);
    expect(data(await h.send(off, agentHeaders, 'GET', `/api/projects/${projectId}`), projectSchema).project.status).toBe('draft');

    const open: StreamReader[] = [];
    for (let index = 0; index < 4; index += 1) open.push(await h.stream(agentHeaders, API_ROUTES.agentEvents.path));
    expect(await answer(h.app, agentHeaders, 'agentEvents')).toEqual({ status: 429, code: 'rate_limited', details: { reason: 'event_stream_cap', scope: 'credential', limit: 4 } });
    const small = buildApp({ ...h.deps, eventStreamLimits: { ...h.deps.eventStreamLimits, maxStreams: 5 } });
    open.push(await h.stream(ownerHeaders, API_ROUTES.ownerEvents.path, small));
    expect(await answer(small, ownerHeaders, 'ownerEvents')).toEqual({ status: 429, code: 'rate_limited', details: { reason: 'event_stream_cap', scope: 'server', limit: 5 } });
    for (const reader of open.splice(0, 1)) await reader.cancel();
    const reopened = await h.stream(agentHeaders, API_ROUTES.agentEvents.path);
    expect(await reopened.next()).toEqual(ready('agent'));
    for (const reader of [...open, reopened]) await reader.cancel();

    data(await h.owner('POST', `/api/credentials/${agent.credential.id}/revoke`), z.unknown());
    expect(await answer(h.app, agentHeaders, 'agentEvents')).toMatchObject({ status: 401, code: 'credential_expired' });
  }, 120_000);
});

describe('stream lifetime', () => {
  it('beats without consuming a bucket, touching the session or writing a row, and ends with revoked within one heartbeat of each principal ending', async () => {
    const h = await harness();
    const agent = await h.issue('lapsing-agent');
    const session = async () => {
      const response = await h.app.request(API_ROUTES.ownerSessionCreate.path, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ ownerToken: h.ownerToken() }),
      });
      const cookie = response.headers.get('set-cookie')?.split(';')[0];
      if (cookie === undefined) throw new Error('no session cookie');
      return { cookie };
    };
    const rows = async () => ({
      audit: (await h.deps.auditEvents.list()).length,
      projects: (await h.deps.projects.list()).length,
      sessions: (await h.deps.ownerAuth.listActiveSessions()).map(({ id, lastSeenAt, idleExpiresAt }) => ({ id, lastSeenAt, idleExpiresAt })),
      credentials: (await h.deps.credentials.list()).length,
    });

    const agentStream = await h.stream(h.auth(agent.token), API_ROUTES.agentEvents.path);
    const sessionStream = await h.stream(await session(), API_ROUTES.ownerEvents.path);
    const expiringStream = await h.stream(await session(), API_ROUTES.ownerEvents.path);
    const tokenStream = await h.stream(h.auth(h.ownerToken()), API_ROUTES.ownerEvents.path);
    const streams = [agentStream, sessionStream, expiringStream, tokenStream];
    for (const reader of streams) expect(await reader.next()).toMatchObject({ name: 'ready' });
    const before = { ...h.counts, ...(await rows()) };
    expect(before.sessions).toHaveLength(2);
    for (let beat = 0; beat < 5; beat += 1) {
      h.advance(15);
      h.tick();
      for (const reader of streams) expect(await reader.next()).toEqual({ name: 'heartbeat', data: {} });
    }
    expect({ ...h.counts, ...(await rows()) }).toEqual(before);

    data(await h.owner('POST', `/api/credentials/${agent.credential.id}/revoke`), z.unknown());
    h.advance(15);
    h.tick();
    expect(await agentStream.next()).toEqual({ name: 'end', data: { reason: 'revoked' } });
    expect(await agentStream.next()).toBe('closed');
    for (const reader of [sessionStream, expiringStream, tokenStream]) expect(await reader.next()).toEqual({ name: 'heartbeat', data: {} });

    data(await h.owner('POST', API_ROUTES.ownerSessionsRevokeAll.path), z.unknown());
    h.advance(15);
    h.tick();
    expect(await sessionStream.next()).toEqual({ name: 'end', data: { reason: 'revoked' } });
    expect(await expiringStream.next()).toEqual({ name: 'end', data: { reason: 'revoked' } });
    expect(await tokenStream.next()).toEqual({ name: 'heartbeat', data: {} });

    const rotated = data(await h.owner('POST', API_ROUTES.ownerTokenRotate.path), z.object({ ownerToken: z.string() }));
    h.setOwnerToken(rotated.ownerToken);
    h.advance(15);
    h.tick();
    expect(await tokenStream.next()).toEqual({ name: 'end', data: { reason: 'revoked' } });
    expect(await tokenStream.next()).toBe('closed');
  }, 120_000);

  it('ends an owner session stream with revoked once the session passes its idle expiry, before the stream idle limit', async () => {
    const h = await harness();
    const response = await h.app.request(API_ROUTES.ownerSessionCreate.path, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ownerToken: h.ownerToken() }),
    });
    const cookie = response.headers.get('set-cookie')?.split(';')[0] ?? '';
    const reader = await h.stream({ cookie }, API_ROUTES.ownerEvents.path);
    expect(await reader.next()).toEqual(ready('owner'));
    h.advance(h.deps.sessionIdleMinutes * 60 + 1);
    h.tick();
    expect(await reader.next()).toEqual({ name: 'end', data: { reason: 'revoked' } });
  }, 120_000);

  it('keeps no owner session alive by reopening the stream after each idle end: the open reads the session and never touches it', async () => {
    const h = await harness();
    const response = await h.app.request(API_ROUTES.ownerSessionCreate.path, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ownerToken: h.ownerToken() }),
    });
    const cookie = response.headers.get('set-cookie')?.split(';')[0] ?? '';
    const [session] = await h.deps.ownerAuth.listActiveSessions();
    expect(session).toBeDefined();
    const { heartbeatSeconds, idleSeconds } = h.deps.eventStreamLimits;
    const ends: unknown[] = [];
    for (let round = 0; round < 10 && !ends.includes('revoked'); round += 1) {
      const reader = await h.stream({ cookie }, API_ROUTES.ownerEvents.path);
      expect([reader.status, await reader.next()]).toEqual([200, ready('owner')]);
      for (let beat = 0; beat < idleSeconds / heartbeatSeconds; beat += 1) {
        h.advance(heartbeatSeconds);
        h.tick();
        const frame = await reader.next();
        if (frame !== 'closed' && frame !== 'dropped' && frame.name === 'end') {
          ends.push(frame.data.reason);
          break;
        }
      }
    }

    expect(ends).toEqual([...Array<string>((h.deps.sessionIdleMinutes * 60) / idleSeconds - 1).fill('idle'), 'revoked']);
    expect(h.counts.touches).toBe(0);
    const sessionRow = ({ id, lastSeenAt, idleExpiresAt }: { id: string; lastSeenAt: string; idleExpiresAt: string }) => ({ id, lastSeenAt, idleExpiresAt });
    expect((await h.deps.ownerAuth.listActiveSessions()).map(sessionRow)).toEqual(session === undefined ? [] : [sessionRow(session)]);
    expect(session?.lastSeenAt).toBe(start);
    expect(failure(await h.send(h.app, { cookie }, 'GET', API_ROUTES.ownerEvents.path))).toMatchObject({ status: 401, code: 'unauthorized' });
  }, 120_000);

  it('ends idle after ZTAB_EVENTS_IDLE_SECONDS without a status frame and with shutdown when the server stops', async () => {
    const h = await harness({ ZTAB_EVENTS_HEARTBEAT_SECONDS: '5', ZTAB_EVENTS_IDLE_SECONDS: '30' });
    const agent = await h.issue('idle-agent');
    const idle = await h.stream(h.auth(agent.token), API_ROUTES.agentEvents.path);
    expect(await idle.next()).toEqual({ name: 'ready', data: { scope: 'agent', heartbeatSeconds: 5, idleSeconds: 30 } });
    const projectId = await h.createProject(agent.token);
    expect(await idle.next()).toMatchObject({ name: 'project.status', data: { projectId } });
    h.advance(29);
    h.tick();
    expect(await idle.next()).toEqual({ name: 'heartbeat', data: {} });
    h.advance(1);
    h.tick();
    expect(await idle.next()).toEqual({ name: 'end', data: { reason: 'idle' } });
    expect(await idle.next()).toBe('closed');

    const agentStream = await h.stream(h.auth(agent.token), API_ROUTES.agentEvents.path);
    const ownerStream = await h.stream(h.auth(h.ownerToken()), API_ROUTES.ownerEvents.path);
    for (const reader of [agentStream, ownerStream]) expect(await reader.next()).toMatchObject({ name: 'ready' });
    h.deps.eventBus.shutdown();
    for (const reader of [agentStream, ownerStream]) {
      expect(await reader.next()).toEqual({ name: 'end', data: { reason: 'shutdown' } });
      expect(await reader.next()).toBe('closed');
    }
  }, 120_000);

  it('answers HEAD with the stream headers and no body after the open checks, and subscribes nothing', async () => {
    const h = await harness();
    const agent = await h.issue('head-agent');
    const head = (headers: Headers, path: string, target = h.app) => target.request(path, { method: 'HEAD', headers });
    for (const [headers, path] of [[h.auth(agent.token), API_ROUTES.agentEvents.path], [h.auth(h.ownerToken()), API_ROUTES.ownerEvents.path]] as const) {
      for (let index = 0; index < 4; index += 1) {
        const answer = await head(headers, path);
        expect([answer.status, answer.headers.get('content-type'), await answer.text()]).toEqual([200, 'text/event-stream; charset=utf-8', '']);
      }
    }
    expect(h.deps.eventBus.openStreams(`credential:${agent.credential.id}`)).toEqual({ openForPrincipal: 0, openInProcess: 0 });

    const killed = buildApp({ ...h.deps, killSwitch: 'all' });
    const off = buildApp({ ...h.deps, eventsEnabled: false });
    expect([(await head(h.auth(agent.token), API_ROUTES.agentEvents.path, killed)).status, (await head(h.auth(agent.token), API_ROUTES.agentEvents.path, off)).status]).toEqual([403, 404]);
    expect([(await head({}, API_ROUTES.agentEvents.path)).status, (await head(h.auth(agent.token), API_ROUTES.ownerEvents.path)).status]).toEqual([401, 403]);

    const readers = [await h.stream(h.auth(agent.token), API_ROUTES.agentEvents.path), await h.stream(h.auth(h.ownerToken()), API_ROUTES.ownerEvents.path)];
    expect([await readers[0]?.next(), await readers[1]?.next()]).toEqual([ready('agent'), ready('owner')]);
    expect(h.deps.eventBus.openStreams(`credential:${agent.credential.id}`)).toEqual({ openForPrincipal: 1, openInProcess: 2 });
    for (const reader of readers) await reader.cancel();
  }, 120_000);

  it('drops a reader that leaves more than 64 KiB unread, without an end frame, and frees its slot', async () => {
    const h = await harness();
    const slow = await h.stream(h.auth(h.ownerToken()), API_ROUTES.ownerEvents.path);
    const event = projectStatusEvent({ id: '00000000-0000-4000-8000-000000000003', credentialId: '00000000-0000-4000-8000-000000000001', status: 'approved' });
    for (let index = 0; index < 1000; index += 1) h.deps.eventBus.publish(event);
    expect(await slow.next()).toBe('dropped');
    expect(h.deps.eventBus.openStreams('owner').openInProcess).toBe(0);
  }, 120_000);
});

describe('publishing after commit', () => {
  it('publishes nothing for a rolled-back transaction and the committed change after it', async () => {
    const h = await harness();
    const world = await releaseWorld(h);
    const pending = await world.request();
    await world.approve(pending.id);
    const watcher = await h.stream(h.auth(h.ownerToken()), API_ROUTES.ownerEvents.path);
    expect(await watcher.next()).toEqual(ready('owner'));
    const taken = (await h.deps.auditEvents.list()).at(-1)?.id ?? '';
    const colliding = (at: string) => (event: Pick<AuditAppendInput, 'action' | 'subject' | 'payload'>): AuditAppendInput => ({
      id: taken,
      at,
      actor: { kind: 'system' },
      callKind: null,
      ...event,
    });
    const releases = h.deps.releases;
    if (releases === undefined) throw new Error('releases are not composed');
    await expect(
      releases.collect({
        releaseId: pending.id,
        credentialId: world.device.credential.id,
        clock: h.deps.clock,
        verdict: () => ({ kind: 'collect' }),
        audit: colliding,
        systemAudit: colliding,
      }),
    ).rejects.toThrow();
    expect(data(await h.owner('GET', `/api/releases/${pending.id}`), releaseDetailOutputSchema).release.status).toBe('approved');

    const projectId = await h.createProject(world.device.token);
    expect(await watcher.next()).toEqual(projectFrame(projectId, world.device.credential.id, 'draft'));
    await watcher.cancel();
  }, 120_000);
});

describe('effective approval (G22)', () => {
  const secretToken = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';

  it('lists for each credential the outcome its real propose and submit then meet, for every mode, high-risk flag and policy', async () => {
    const h = await harness();
    const pool = data(await h.owner('POST', '/api/secret-pools', { name: 'apis' }), idSchema);
    const secret = data(
      await h.owner('POST', '/api/secrets', { poolId: pool.id, name: 'echo', value: plantedValue, placement: bearer, hosts: [{ host: 'echo.fake.test', scheme: 'https' }] }),
      z.looseObject({ secret: idSchema }),
    ).secret;
    const grant = {
      operationId: 'http.request',
      constraints: {
        pool: { kind: 'exact', value: 'apis', required: true },
        secret: { kind: 'exact', value: 'echo', required: true },
        method: { kind: 'pattern', regex: '.+' },
        host: { kind: 'pattern', regex: '.+' },
        path: { kind: 'pattern', regex: '.+' },
      },
    };
    const credentialFor = async (executionMode: 'approval' | 'auto', allowHighRiskAuto: boolean) => {
      const id = h.deps.ids.nextId();
      await h.deps.credentials.create(
        CredentialSchema.parse({
          id,
          name: `${executionMode}-${String(allowHighRiskAuto)}`,
          connectionId: null,
          secretHash: h.deps.secretHasher.hashSecret(secretToken),
          executionMode,
          grants: [grant],
          expiresAt: null,
          rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 600, googleCallsPerDay: 10_000 },
          allowHighRiskAuto,
          revokedAt: null,
          createdAt: start,
          lastUsedAt: start,
        }),
      );
      return `ztab_${id}_${secretToken}`;
    };
    const outcome = async (token: string): Promise<JsonValue> => {
      const headers = h.auth(token);
      const projectId = data(await h.send(h.app, headers, 'POST', '/api/projects', { name: 'call' }), projectSchema).project.id;
      const input = { pool: 'apis', secret: 'echo', method: 'GET', host: 'echo.fake.test', path: '/echo' };
      const proposed = await h.send(h.app, headers, 'POST', `/api/projects/${projectId}/operations`, { operationId: 'http.request', input });
      const refused = (result: Call) => {
        const error = failure(result);
        return { decision: 'refused', code: error.code, reason: z.looseObject({ reason: z.string() }).safeParse(error.details).data?.reason ?? null };
      };
      if (!proposed.envelope.ok) return refused(proposed);
      const submitted = await h.send(h.app, headers, 'POST', `/api/projects/${projectId}/submit`);
      if (!submitted.envelope.ok) return refused(submitted);
      const answer = data(submitted, submitSchema);
      return { decision: answer.executorEnqueued ? 'auto' : answer.awaiting === 'owner' ? 'owner' : 'unknown' };
    };
    const combinations = [
      ['approval', false],
      ['approval', true],
      ['auto', false],
      ['auto', true],
    ] as const;
    const tokens = await Promise.all(combinations.map(async ([mode, highRisk]) => credentialFor(mode, highRisk)));
    const table: { mode: string; highRisk: boolean; policy: string; listed: string | undefined; met: JsonValue }[] = [];
    for (const policy of ['auto', 'batch'] as const) {
      data(await h.owner('PATCH', `/api/secrets/${secret.id}`, { approvalPolicy: policy }), z.unknown());
      for (const [index, [mode, highRisk]] of combinations.entries()) {
        const token = tokens[index] ?? '';
        const listed = data(await h.send(h.app, h.auth(token), 'GET', '/api/registry/secrets'), availableSchema).find((item) => item.name === 'echo')?.effectiveApproval;
        table.push({ mode, highRisk, policy, listed, met: await outcome(token) });
      }
    }

    for (const row of table) expect([row.mode, row.highRisk, row.policy, row.listed]).toEqual([row.mode, row.highRisk, row.policy, z.object({ decision: z.string() }).parse(row.met).decision]);
    expect(table.map((row) => [row.mode, row.highRisk, row.policy, row.met])).toEqual([
      ['approval', false, 'auto', { decision: 'owner' }],
      ['approval', true, 'auto', { decision: 'owner' }],
      ['auto', false, 'auto', { decision: 'refused', code: 'approval_required', reason: null }],
      ['auto', true, 'auto', { decision: 'auto' }],
      ['approval', false, 'batch', { decision: 'owner' }],
      ['approval', true, 'batch', { decision: 'owner' }],
      ['auto', false, 'batch', { decision: 'refused', code: 'approval_required', reason: null }],
      ['auto', true, 'batch', { decision: 'refused', code: 'approval_required', reason: 'secret_policy_batch' }],
    ]);
  }, 120_000);
});
