import { generateKeyPairSync, randomUUID, sign, verify } from 'node:crypto';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import Ws, { WebSocketServer, type RawData } from 'ws';
import { z } from 'zod';

import { migrate } from '#adapters/db/migrate.js';
import { publicAddressPolicy } from '#adapters/http/address-policy.js';
import { createWebsocketEgress } from '#adapters/http/websocket-egress.js';
import { createApiClient } from '#core/client/index.js';
import { API_PATHS, looseEnvelopeSchema, canonicalAgentRequest, websocketPendingSchema, websocketUpgradeSchema } from '#core/contract/index.js';
import { compose, type AppDeps } from '../apps/server/src/composition.js';
import { runCli } from '../apps/cli/src/cli.js';
import { waitForProject } from '../apps/cli/src/live-waits.js';
import { proxyWebsocket, sendWebsocket } from '../apps/cli/src/websocket-command.js';
import { createBridgeListener } from '../apps/server/src/listener.node.js';
import { err, notFound, ok, unauthorized } from '#core/domain/index.js';
import { serverEnvSchema } from '#core/server/index.js';
import { exposedForms } from './scrub-oracle.js';

const token = 'planted-ha-token-with-distinct-payload-1234567890';
const placeholder = 'arbitrary-dummy-token';
const version = '2026.12.0';
const localAddress = { address: '127.0.0.1', family: 4 } as const;
const replySchema = z.object({ id: z.number(), type: z.string(), success: z.boolean() }).loose();
const actorSchema = z.object({ token: z.string(), credential: z.object({ id: z.uuid() }) });
const device = generateKeyPairSync('ed25519');
const wrongDevice = generateKeyPairSync('ed25519');
const nonces = new Set<string>();
const signed = (canonical: string, key = device.privateKey, timestamp = Date.now()) => {
  const nonce = randomUUID();
  return {
    'x-test-device-nonce': nonce,
    'x-test-device-time': String(timestamp),
    'x-test-device-signature': sign(null, Buffer.from(JSON.stringify([canonical, timestamp, nonce])), key).toString('base64url'),
  };
};
const signRequest = (canonical: string) => Promise.resolve(signed(canonical));
const closeCode = z.tuple([z.number(), z.unknown()]);
const allPeers = new Set<Ws>();
const upstreamFrames: string[] = [];
const upstreamHttp = createServer((_request, response) => { response.writeHead(426).end(); });
let upstream: WebSocketServer | undefined;
let bridge: ReturnType<typeof createBridgeListener> | undefined;
let deps: AppDeps;
let temp = '';
let serverUrl: string;
let origin: string;
let acceptsAuth = true;
let greeting: string | Buffer | null = null;
let secondHandshake: string | null = null;
let bypassPolicy = true;
let upstreamTcpConnections = 0;
let owner: string;
let secretId: string;

const addressPort = (address: string | null | { port: number }): number => {
  if (address === null || typeof address === 'string') throw new Error('Expected TCP listener');
  return address.port;
};

const textOf = (data: RawData): string => (Array.isArray(data) ? Buffer.concat(data) : Buffer.isBuffer(data) ? data : Buffer.from(data)).toString('utf8');

const track = (ws: Ws): void => {
  allPeers.add(ws);
  ws.on('error', () => undefined);
  ws.once('close', () => allPeers.delete(ws));
};

const rpc = async <Schema extends z.ZodType>(path: string, method: string, auth: string | null, schema: Schema, body?: unknown): Promise<z.output<Schema>> => {
  const response = await fetch(`${serverUrl}${path}`, {
    method, headers: { 'content-type': 'application/json', ...(auth === null ? {} : { authorization: `Bearer ${auth}` }) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const envelope = looseEnvelopeSchema.parse(await response.json());
  if (!envelope.ok) throw new Error(`${response.status}: ${JSON.stringify(envelope.error)}`);
  return schema.parse(envelope.data);
};

const issue = (name: string, executionMode: 'auto' | 'approval' = 'auto', messageTypes?: string[]) => rpc('/api/credentials', 'POST', owner, actorSchema, {
  name, executionMode, allowHighRiskAuto: executionMode === 'auto', grants: [{
    operationId: 'http.websocket',
    constraints: Object.fromEntries(Object.entries({ pool: 'apis', secret: 'ha', origin }).map(([key, value]) => [key, { kind: 'exact', value, required: true }])),
    ...(messageTypes === undefined ? {} : { messageTypes }),
  }],
});

const wsUrl = (projectId?: string, mounted = false, path = '/api/websocket'): string => {
  const query = new URLSearchParams({ pool: 'apis', secret: 'ha', origin, path, ...(projectId === undefined ? {} : { projectId }) });
  return `${serverUrl.replace('http:', 'ws:')}${mounted ? '/ztab' : ''}${API_PATHS.websocket}?${query.toString()}`;
};

const proofFor = (url: string): string => canonicalAgentRequest({ method: 'GET', path: API_PATHS.websocket, parameters: websocketUpgradeSchema.parse(Object.fromEntries(new URL(url).searchParams)) });
const credentialHeaders = (auth: string, url = wsUrl(), proof: Record<string, string> = signed(proofFor(url))) => ({ authorization: `Bearer ${auth}`, ...proof });

const refusal = (auth: string | null, url = wsUrl(), originHeader?: string, proof?: Record<string, string>) => new Promise<{ status: number | undefined; envelope: z.output<typeof looseEnvelopeSchema> }>((resolve, reject) => {
  const ws = new Ws(url, { headers: { ...(auth === null ? {} : credentialHeaders(auth, url, proof)), ...(originHeader === undefined ? {} : { origin: originHeader }) } });
  track(ws);
  ws.once('open', () => {
    ws.terminate();
    reject(new Error('Upgrade unexpectedly succeeded'));
  });
  ws.once('unexpected-response', (_request, response) => {
    let body = '';
    response.setEncoding('utf8');
    response.on('data', (data: unknown) => { body += String(data); });
    response.once('end', () => {
      ws.terminate();
      try {
        expect(body).not.toContain(token);
        resolve({ status: response.statusCode, envelope: looseEnvelopeSchema.parse(JSON.parse(body)) });
      } catch (cause) {
        reject(cause instanceof Error ? cause : new Error('Unexpected upgrade response'));
      }
    });
  });
});

const open = async (url: string, auth?: string, headers = auth === undefined ? {} : credentialHeaders(auth, url)) => {
  const ws = new Ws(url, { headers });
  track(ws);
  const seen: string[] = [];
  ws.on('message', (raw) => {
    seen.push(textOf(raw));
  });
  const read = async (index: number): Promise<unknown> => {
    await vi.waitFor(() => { expect(seen[index]).toBeDefined(); });
    const text = seen[index] ?? '';
    expect(exposedForms(text, [token])).toEqual([]);
    return JSON.parse(text);
  };
  expect(await read(0)).toEqual({ type: 'auth_required', ha_version: version });
  ws.send(JSON.stringify({ type: 'auth', access_token: placeholder }));
  expect(await read(1)).toEqual({ type: 'auth_ok', ha_version: version });
  return { ws, read };
};

beforeAll(async () => {
  upstream = new WebSocketServer({ server: upstreamHttp });
  upstreamHttp.on('connection', () => { upstreamTcpConnections += 1; });
  upstreamHttp.listen(0, localAddress.address);
  await once(upstreamHttp, 'listening');
  upstream.on('connection', (ws) => {
    track(ws);
    ws.send(greeting ?? JSON.stringify({ type: 'auth_required', ha_version: version }));
    let authenticated = false;
    let coalesce = false;
    let batch: unknown[] = [];
    ws.on('message', (raw) => {
      const text = textOf(raw);
      upstreamFrames.push(text);
      const payload = z.object({ type: z.string(), id: z.number().optional(), access_token: z.string().optional(), features: z.object({ coalesce_messages: z.number() }).optional() }).parse(JSON.parse(text));
      if (!authenticated) {
        authenticated = payload.access_token === token && acceptsAuth;
        ws.send(secondHandshake ?? JSON.stringify(authenticated ? { type: 'auth_ok', ha_version: version } : { type: 'auth_invalid', message: token }));
        return;
      }
      if (payload.type === 'get_states' && payload.id === undefined) {
        ws.send(JSON.stringify({ id: null, type: 'result', success: false, error: { code: 'invalid_format', message: `id required (bound to ${token})` } }));
        return;
      }
      if (payload.type === 'binary') {
        ws.send(Buffer.from(token));
        return;
      }
      if (payload.type === 'amplify') {
        ws.send(JSON.stringify({ type: 'result', payload: 'alt-token '.repeat(60) }));
        return;
      }
      if (payload.type === 'numeric') {
        ws.send('{"type":"result","payload":901234567890}');
        return;
      }
      if (payload.type === 'malformed') {
        ws.send('{');
        return;
      }
      const response = { id: payload.id, type: 'result', success: true, result: { raw: token, encoded: Buffer.from(token).toString('base64') } };
      if (!coalesce) {
        ws.send(JSON.stringify(response));
        coalesce = payload.type === 'supported_features' && payload.features?.coalesce_messages === 1;
        return;
      }
      batch.push(response);
      if (batch.length === 1) setTimeout(() => {
        if (ws.readyState === Ws.OPEN) ws.send(JSON.stringify(batch));
        batch = [];
      }, 20);
    });
  });
}, 45_000);

const startBridge = async (mode?: 'bearer') => {
  const port = addressPort(upstreamHttp.address());
  origin = `ws://ha.example.test:${String(port)}`;
  temp = await mkdtemp(join(tmpdir(), 'ztab-websocket-'));
  const env = serverEnvSchema.parse({
    ZTAB_MASTER_KEY: Buffer.alloc(32).toString('base64'), ZTAB_DB_PATH: temp, ZTAB_PUBLIC_BASE_PATH: '/ztab',
    ZTAB_RELEASE_ENABLED: 'true', ZTAB_WS_AGENT_AUTH: mode, ZTAB_WS_MAX_PER_CREDENTIAL: '1', ZTAB_WS_MAX_SESSIONS: '2',
    ZTAB_GMAIL_ADAPTER: 'fake', ZTAB_DRIVE_ADAPTER: 'fake',
  });
  await migrate(env);
  deps = await compose(env, { websocketNetwork: { resolver: { resolve: () => Promise.resolve([localAddress]) }, addressPolicy: { allows: (address) => bypassPolicy || publicAddressPolicy.allows(address) } } });
  bridge = createBridgeListener(deps, 'combined');
  bridge.listen(0, localAddress.address);
  await once(bridge, 'listening');
  serverUrl = `http://${localAddress.address}:${String(addressPort(bridge.address()))}`;
  const setupCode = (await readFile(deps.ownerSetupCodeFile, 'utf8')).trim();
  owner = (await rpc('/api/owner/init', 'POST', null, z.object({ ownerToken: z.string() }), { setupCode })).ownerToken;
  const pool = await rpc('/api/secret-pools', 'POST', owner, z.object({ id: z.uuid() }), { name: 'apis' });
  const created = await rpc('/api/secrets', 'POST', owner, z.object({ secret: z.object({ id: z.uuid() }) }), {
    poolId: pool.id, name: 'ha', value: token, placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
    hosts: [{ host: 'not-granted.example.test', scheme: 'http', port }, { host: 'ha.example.test', scheme: 'http', port }], approvalPolicy: 'auto',
  });
  secretId = created.secret.id;
};

const stopBridge = async () => {
  for (const peer of allPeers) peer.terminate();
  const server = bridge;
  if (server !== undefined) {
    await new Promise<void>((resolve) => { server.close(() => { resolve(); }); });
    await deps.close();
    bridge = undefined;
  }
  if (temp !== '') {
    await rm(temp, { recursive: true, force: true });
    temp = '';
  }
};

afterAll(async () => {
  const fake = upstream;
  try {
    await stopBridge();
  } finally {
    if (fake !== undefined) await new Promise<void>((resolve) => { fake.close(() => { resolve(); }); });
    await new Promise<void>((resolve) => {
      upstreamHttp.close(() => { resolve(); });
      upstreamHttp.closeAllConnections();
    });
  }
});

const startCli = (auth: string, ...args: string[]) => {
  const entry = fileURLToPath(new URL('../apps/cli/src/main.ts', import.meta.url));
  const env = { ...process.env, ZTAB_SERVER: serverUrl, ZTAB_TOKEN: auth, ZTAB_TOKEN_FILE: '' };
  const child = spawn(process.execPath, ['--import', 'tsx', entry, '--json', 'ws', ...args], { env });
  let output = '';
  child.stdout.on('data', (chunk) => { output += String(chunk); });
  return { child, output: () => output, closed: once(child, 'close') };
};

it('counts upstream TCP contact without a WebSocket upgrade', async () => {
  const connections = upstreamTcpConnections;
  const port = addressPort(upstreamHttp.address());
  const response = await fetch(`http://${localAddress.address}:${String(port)}`, { headers: { connection: 'close' } });
  expect(response.status).toBe(426);
  await response.text();
  expect(upstreamTcpConnections).toBe(connections + 1);
});

describe('Home Assistant WebSocket with default auth', () => {
  beforeAll(() => startBridge(), 45_000);
  afterAll(stopBridge);

  it('refuses a valid bearer before creating a project or contacting upstream', async () => {
    const credential = await issue('unsigned-cli');
    const connections = upstreamTcpConnections;
    const upgrade = await refusal(credential.token, wsUrl(), undefined, {});
    expect(upgrade.status).toBe(403);
    expect(upstreamTcpConnections).toBe(connections);
    const cli = startCli(credential.token, 'send', '--secret', 'apis/ha', '--message', '{"id":42,"type":"get_states"}');
    expect((await cli.closed)[0]).not.toBe(0);
    const cliEnvelope = looseEnvelopeSchema.parse(JSON.parse(cli.output()));
    for (const envelope of [upgrade.envelope, cliEnvelope]) {
      if (envelope.ok) throw new Error('Expected the default auth mode to refuse the upgrade');
      expect(envelope.error.code).toBe('forbidden');
      expect(envelope.error.message).toContain('Device request proof is unavailable');
    }
    expect(await deps.projects.listByCredentialId(credential.credential.id)).toEqual([]);
    expect(upstreamTcpConnections).toBe(connections);
  });
});

const verifyTestDeviceProof: NonNullable<AppDeps['agentRequestProof']> = ({ credentialId, canonical, headers }) => {
  const timestamp = Number(headers.get('x-test-device-time'));
  const nonce = headers.get('x-test-device-nonce');
  const signature = headers.get('x-test-device-signature');
  const identity = `${credentialId}/${nonce ?? ''}`;
  if (!Number.isSafeInteger(timestamp) || Math.abs(Date.now() - timestamp) > 10_000 || nonce === null || signature === null || nonces.has(identity) ||
    !verify(null, Buffer.from(JSON.stringify([canonical, timestamp, nonce])), device.publicKey, Buffer.from(signature, 'base64url'))) return Promise.resolve(err(unauthorized()));
  nonces.add(identity);
  return Promise.resolve(ok(undefined));
};

describe('Home Assistant WebSocket relay', () => {
  beforeAll(async () => {
    await startBridge();
    deps.agentRequestProof = verifyTestDeviceProof;
  }, 45_000);

  afterAll(stopBridge);

  it('authenticates upstream, scrubs coalesced replies, refuses ungranted types, and closes on auth in an array', async () => {
    const credential = await issue('types', 'auto', ['get_states', 'config/', 'supported_features']);
    const socket = await open(wsUrl(undefined, true), credential.token);
    socket.ws.send(JSON.stringify({ id: 0, type: 'supported_features', features: { coalesce_messages: 1 } }));
    expect(await socket.read(2)).toMatchObject({ id: 0, success: true });
    socket.ws.send(JSON.stringify([{ id: 1, type: 'get_states' }, { id: 2, type: 'call_service' }, { id: 3, type: 'config/device_registry/list' }]));
    expect(await socket.read(3)).toMatchObject({ id: 2, success: false, error: { code: 'ztab_forbidden' } });
    const replies = replySchema.array().parse(await socket.read(4));
    expect(replies.map((reply) => reply.id)).toEqual([1, 3]);
    expect(replies[0]).toMatchObject({ result: { raw: '[ztab-secret:apis/ha]', encoded: '[ztab-secret:apis/ha]' } });
    socket.ws.send(JSON.stringify({ type: 'call_service' }));
    expect(await socket.read(5)).toMatchObject({ id: null, error: { code: 'ztab_forbidden' } });
    const closed = once(socket.ws, 'close');
    socket.ws.send(JSON.stringify([{ id: 4, type: 'get_states' }, { type: 'auth', access_token: 'never-forward' }]));
    expect(closeCode.parse(await closed)[0]).toBe(1008);
    expect(upstreamFrames.some((frame) => frame.includes(token))).toBe(true);
    expect(upstreamFrames.join('\n')).not.toMatch(/arbitrary-dummy-token|never-forward|call_service|"id":4/u);
    await vi.waitFor(async () => {
      const events = (await deps.auditEvents.list()).filter((event) => event.subject.credentialId === credential.credential.id && event.action.startsWith('websocket.'));
      expect(events.map((event) => event.action).sort()).toEqual(['websocket.closed', 'websocket.opened']);
      expect(JSON.stringify(events)).not.toContain(token);
    });
  });

  it('relays a scrubbed upstream null-id error but rejects a null-id client command', async () => {
    const credential = await issue('null-id', 'auto', ['get_states']);
    const socket = await open(wsUrl(), credential.token);
    socket.ws.send(JSON.stringify({ type: 'get_states' }));
    expect(await socket.read(2)).toEqual({
      id: null, type: 'result', success: false,
      error: { code: 'invalid_format', message: 'id required (bound to [ztab-secret:apis/ha])' },
    });
    socket.ws.send(JSON.stringify({ id: 1, type: 'get_states' }));
    expect(await socket.read(3)).toMatchObject({ id: 1, success: true });
    const start = upstreamFrames.length;
    const closed = once(socket.ws, 'close');
    socket.ws.send(JSON.stringify({ id: null, type: 'get_states' }));
    const [code, reason] = closeCode.parse(await closed);
    expect([code, String(reason)]).toEqual([1008, 'invalid_client_frame']);
    expect(upstreamFrames).toHaveLength(start);
  });

  it.each([{ types: undefined }, { types: ['auth/long_lived_access_token', 'auth/sign_path', 'get_states'] }])('refuses credential issuance with grants %j without forwarding any issuance', async ({ types }) => {
    const credential = await issue(types === undefined ? 'issue-unrestricted' : 'issue-allowlisted', 'auto', types);
    const socket = await open(wsUrl(), credential.token);
    const start = upstreamFrames.length;
    socket.ws.send(JSON.stringify({ id: 10, type: 'auth/long_lived_access_token' }));
    socket.ws.send(JSON.stringify([{ id: 11, type: 'auth/sign_path' }, { id: 12, type: 'get_states' }]));
    expect(await socket.read(2)).toMatchObject({ id: 10, error: { code: 'ztab_forbidden' } });
    expect(await socket.read(3)).toMatchObject({ id: 11, error: { code: 'ztab_forbidden' } });
    expect(await socket.read(4)).toMatchObject({ id: 12, success: true });
    socket.ws.send(JSON.stringify({ type: 'auth/sign_path' }));
    expect(await socket.read(5)).toMatchObject({ id: null, error: { code: 'ztab_forbidden' } });
    expect(upstreamFrames.slice(start).map((text) => z.object({ id: z.number(), type: z.string() }).parse(JSON.parse(text)))).toEqual([{ id: 12, type: 'get_states' }]);
    socket.ws.close();
  });

  it('audits known and explicitly granted types but not arbitrary payload strings', async () => {
    const credential = await issue('count-types', 'auto', ['subscribe_entities', 'get_panels', 'fixture-command', 'config/']);
    const socket = await open(wsUrl(), credential.token);
    const mystery = 'config/client-private-value';
    socket.ws.send(JSON.stringify(['subscribe_entities', 'get_panels', 'fixture-command', mystery].map((type, id) => ({ id, type }))));
    expect(await socket.read(5)).toMatchObject({ id: 3, success: true });
    socket.ws.close();
    await vi.waitFor(async () => {
      const audit = (await deps.auditEvents.list()).find((event) => event.subject.credentialId === credential.credential.id && event.action === 'websocket.closed');
      expect(audit?.payload).toMatchObject({ detail: { client: { types: { subscribe_entities: 1, get_panels: 1, 'fixture-command': 1, other: 1 } } } });
      expect(JSON.stringify(audit)).not.toContain(mystery);
    });
  });

  it('holds a slot until an unresponsive closing transport is terminated', async () => {
    const credential = await issue('close-slot');
    const socket = await open(wsUrl(), credential.token);
    const otherSide = [...(upstream?.clients ?? [])].at(-1);
    if (otherSide === undefined) throw new Error('Expected upstream peer');
    const upstreamClosed = once(otherSide, 'close');
    socket.ws.pause();
    try {
      socket.ws.send(JSON.stringify({ type: 'auth', access_token: placeholder }));
      await upstreamClosed;
      expect(await refusal(credential.token)).toMatchObject({ status: 429 });
      await vi.waitFor(async () => {
        expect((await deps.auditEvents.list()).some((event) => event.subject.credentialId === credential.credential.id && event.action === 'websocket.closed')).toBe(true);
      });
      const replacement = await open(wsUrl(), credential.token);
      replacement.ws.close();
    } finally {
      socket.ws.terminate();
    }
  });

  it.each([0, 3])('keeps the selected token live only during the %is rotation grace period', async (graceSeconds) => {
    const credential = await issue(`rotation-${String(graceSeconds)}`);
    const socket = await open(wsUrl(), credential.token);
    const ended = once(socket.ws, 'close');
    try {
      await rpc(`/api/secrets/${secretId}/rotate`, 'POST', owner, z.unknown(), { value: 'replacement-rotation-token', graceSeconds });
      if (graceSeconds > 0) {
        await new Promise((resolve) => setTimeout(resolve, 1200));
        socket.ws.send(JSON.stringify({ id: 1, type: 'get_states' }));
        expect(await socket.read(2)).toMatchObject({ id: 1, success: true });
      }
      expect(closeCode.parse(await ended)[0]).toBe(1008);
    } finally {
      await rpc(`/api/secrets/${secretId}/rotate`, 'POST', owner, z.unknown(), { value: token, graceSeconds: 0 });
    }
  }, 8000);

  it('returns authentication, origin, exact path, auth_invalid and forbidden address errors before upgrade', async () => {
    const credential = await issue('refusals');
    expect(await refusal(null)).toMatchObject({ status: 401, envelope: { error: { code: 'unauthorized' } } });
    expect(await refusal(credential.token, wsUrl(), 'https://outside.example')).toMatchObject({ status: 403 });
    expect(await refusal(credential.token, wsUrl(undefined, false, '/wrong'))).toMatchObject({ envelope: { error: { code: 'constraint_violation' } } });
    bypassPolicy = false;
    try {
      expect(await refusal(credential.token)).toMatchObject({ envelope: { error: { code: 'egress_refused', details: { reason: 'blocked_address' } } } });
    } finally {
      bypassPolicy = true;
    }
    acceptsAuth = false;
    try {
      expect(await refusal(credential.token)).toMatchObject({ status: 502, envelope: { error: { code: 'provider_error', details: { reason: 'auth_invalid' } } } });
      expect((await deps.auditEvents.list()).filter((event) => event.action === 'websocket.closed' && event.subject.credentialId === credential.credential.id)).toHaveLength(2);
    } finally {
      acceptsAuth = true;
    }
  });

  it('binds one owner approval to the credential, destination and a single upgrade', async () => {
    const first = await issue('approval', 'approval');
    const other = await issue('other-approval', 'approval');
    const waiting = await refusal(first.token);
    expect(waiting).toMatchObject({ status: 409, envelope: { error: { code: 'approval_required', details: { awaiting: 'owner' } } } });
    if (waiting.envelope.ok) throw new Error('Expected approval');
    const { projectId } = websocketPendingSchema.parse(waiting.envelope.error.details);
    expect(await refusal(first.token, wsUrl(projectId))).toMatchObject({ envelope: { error: { code: 'approval_required' } } });
    expect(await refusal(other.token, wsUrl(projectId))).toMatchObject({ status: 404 });
    const preview = await rpc(`/api/projects/${projectId}/preview`, 'GET', owner, z.object({ project: z.object({ projectHash: z.string() }) }));
    await rpc(`/api/projects/${projectId}/approve`, 'POST', owner, z.unknown(), { expectedProjectHash: preview.project.projectHash });
    expect(await refusal(first.token, wsUrl(projectId, false, '/wrong'))).toMatchObject({ envelope: { error: { code: 'approval_invalid' } } });
    const socket = await open(wsUrl(projectId), first.token);
    const closed = once(socket.ws, 'close');
    socket.ws.close();
    await closed;
    await vi.waitFor(async () => { expect(await refusal(first.token, wsUrl(projectId))).toMatchObject({ envelope: { error: { code: 'approval_invalid' } } }); });
  });

  it('enforces both caps and revokes live sessions on credential revocation and release switch-off', async () => {
    const first = await issue('session-one');
    const second = await issue('session-two');
    const third = await issue('session-three');
    const one = await open(wsUrl(), first.token);
    expect(await refusal(first.token)).toMatchObject({ status: 429 });
    const two = await open(wsUrl(), second.token);
    expect(await refusal(third.token)).toMatchObject({ status: 429 });
    const revoked = once(one.ws, 'close');
    await rpc(`/api/credentials/${first.credential.id}/revoke`, 'POST', owner, z.unknown());
    expect(closeCode.parse(await revoked)[0]).toBe(1008);
    const disabled = once(two.ws, 'close');
    deps.releaseEnabled = false;
    try {
      expect(closeCode.parse(await disabled)[0]).toBe(1008);
      expect(await refusal(third.token)).toMatchObject({ status: 403 });
    } finally {
      deps.releaseEnabled = true;
    }
  });

  it('refuses binary frames in both directions', async () => {
    const first = await issue('binary-client');
    const second = await issue('binary-upstream');
    const client = await open(wsUrl(), first.token);
    const clientClosed = once(client.ws, 'close');
    client.ws.send(Buffer.from('client binary'));
    expect(closeCode.parse(await clientClosed)[0]).toBe(1003);
    const server = await open(wsUrl(), second.token);
    const serverClosed = once(server.ws, 'close');
    server.ws.send(JSON.stringify({ id: 1, type: 'binary' }));
    expect(closeCode.parse(await serverClosed)[0]).toBe(1003);
  });

  it('rejects payload floods and deep JSON without affecting other sessions', async () => {
    const credential = await issue('large-frame');
    const first = await open(wsUrl(), credential.token);
    const overflow = once(first.ws, 'close');
    first.ws.send('x'.repeat(1_048_577));
    expect(closeCode.parse(await overflow)[0]).toBe(1009);
    const second = await open(wsUrl(), credential.token);
    const tooDeep = once(second.ws, 'close');
    second.ws.send(`{"id":1,"type":"get_states","value":${'['.repeat(4000)}0${']'.repeat(4000)}}`);
    expect(closeCode.parse(await tooDeep)[0]).toBe(1008);
  });

  it('fails pre-upgrade on binary, malformed and unexpected Home Assistant greetings', async () => {
    const credential = await issue('invalid-greetings');
    const cases = [
      { initial: Buffer.from('binary'), second: null, reason: 'binary_frame' },
      { initial: '{', second: null, reason: 'expected_auth_required' },
      { initial: null, second: '{"type":"unknown"}', reason: 'expected_auth_ok' },
      { initial: null, second: '{', reason: 'expected_auth_ok' },
    ];
    try {
      for (const { initial, second, reason } of cases) {
        greeting = initial;
        secondHandshake = second;
        expect(await refusal(credential.token)).toMatchObject({ status: 502, envelope: { error: { code: 'provider_error', details: { reason } } } });
      }
    } finally {
      greeting = null;
      secondHandshake = null;
    }
  });

  it('refuses data before client auth and malformed upstream frames after authentication', async () => {
    const credential = await issue('invalid-protocol');
    const headers = credentialHeaders(credential.token);
    const unauthenticated = new Ws(wsUrl(), { headers });
    track(unauthenticated);
    await once(unauthenticated, 'message');
    const noAuth = once(unauthenticated, 'close');
    unauthenticated.send('{"type":"get_states"}');
    expect(closeCode.parse(await noAuth)[0]).toBe(1008);
    const wrongUpstream = new Ws(wsUrl(), { headers: credentialHeaders(credential.token) });
    track(wrongUpstream);
    await once(wrongUpstream, 'message');
    const premature = once(wrongUpstream, 'close');
    const peer = [...(upstream?.clients ?? [])].at(-1);
    if (peer === undefined) throw new Error('Expected upstream fixture connection');
    peer.send('{"type":"event"}');
    expect(closeCode.parse(await premature)[0]).toBe(1002);
    const client = await open(wsUrl(), credential.token);
    const invalid = once(client.ws, 'close');
    client.ws.send('{"id":9,"type":"malformed"}');
    expect(closeCode.parse(await invalid)[0]).toBe(1002);
  });

  it('rejects unknown upgrade paths, unsupported WebSocket versions, and missing grants', async () => {
    const credential = await issue('upgrade-protocol');
    const inject = (url: string, protocolVersion = 13): Promise<number | undefined> => new Promise((resolve) => {
      const peer = new Ws(url, { protocolVersion, headers: { authorization: `Bearer ${credential.token}` } });
      track(peer);
      peer.once('unexpected-response', (_request, response) => {
        response.resume();
        resolve(response.statusCode);
        peer.terminate();
      });
    });
    expect(await inject(wsUrl().replace('/api/websocket?', '/api/absent-websocket?'))).toBe(404);
    expect(await inject(wsUrl(), 8)).toBe(400);
    expect(await refusal(credential.token, `${wsUrl()}&path=%2Fother`)).toMatchObject({ status: 400 });
    const ungranted = await rpc('/api/credentials', 'POST', owner, actorSchema, {
      name: 'ungated-http', executionMode: 'approval', grants: [{
        operationId: 'http.request', constraints: Object.fromEntries(Object.entries({ pool: 'apis', secret: 'ha', host: 'ha.example.test' }).map(([key, value]) => [key, { kind: 'exact', value, required: true }])),
      }],
    });
    expect(await refusal(ungranted.token)).toMatchObject({ status: 403, envelope: { error: { code: 'forbidden' } } });
  });

  it('ends a live session on the write kill switch and refuses new upgrades', async () => {
    const credential = await issue('kill-switch');
    const client = await open(wsUrl(), credential.token);
    const closed = once(client.ws, 'close');
    deps.killSwitch = 'agent-writes';
    try {
      expect(closeCode.parse(await closed)[0]).toBe(1008);
      expect(await refusal(credential.token)).toMatchObject({ status: 403 });
    } finally {
      deps.killSwitch = 'off';
    }
  });

  it('requires fresh device proof for the canonical target and approval before creating a project', async () => {
    const credential = await issue('device-proof');
    const url = wsUrl();
    const proof = signed(proofFor(url));
    expect(await refusal(credential.token, url, undefined, {})).toMatchObject({ status: 401 });
    expect(await refusal(credential.token, url, undefined, signed(proofFor(url), wrongDevice.privateKey))).toMatchObject({ status: 401 });
    expect(await refusal(credential.token, url, undefined, signed(proofFor(url), device.privateKey, Date.now() - 20_000))).toMatchObject({ status: 401 });
    expect(await refusal(credential.token, wsUrl(undefined, false, '/different'), undefined, proof)).toMatchObject({ status: 401 });
    expect(await refusal(credential.token, wsUrl(randomUUID()), undefined, proof)).toMatchObject({ status: 401 });
    expect(await deps.projects.listByCredentialId(credential.credential.id)).toEqual([]);
    const socket = await open(url, credential.token, credentialHeaders(credential.token, url, proof));
    expect(await refusal(credential.token, url, undefined, proof)).toMatchObject({ status: 401 });
    expect(await deps.projects.listByCredentialId(credential.credential.id)).toHaveLength(1);
    socket.ws.close();
  });

  it('lets the CLI wait for the owner and then redeem the same project over the WebSocket bridge', async () => {
    const signer = vi.fn(signRequest);
    const credential = await issue('cli-approval', 'approval');
    const api = createApiClient({ baseUrl: serverUrl, headers: () => ({ authorization: `Bearer ${credential.token}` }), signAgentRequest: signer });
    const notice = vi.fn();
    const write = vi.fn();
    const result = await sendWebsocket(api, { secret: 'ha', message: '{"id":9,"type":"get_states"}', count: 1, timeout: 10 }, async (client, id, seconds) => {
      const preview = await rpc(`/api/projects/${id}/preview`, 'GET', owner, z.object({ project: z.object({ projectHash: z.string() }) }));
      await rpc(`/api/projects/${id}/approve`, 'POST', owner, z.unknown(), { expectedProjectHash: preview.project.projectHash });
      return waitForProject(client, id, seconds, { principal: 'agent' });
    }, notice, write);
    expect(result).toEqual({ ok: true, value: undefined });
    expect(notice).toHaveBeenCalledWith(expect.stringContaining('waiting for the owner to approve'));
    expect(write).toHaveBeenCalledWith(expect.stringContaining('"id":9'));
    expect(signer).toHaveBeenCalledTimes(2);
    expect(signer.mock.calls[0]?.[0]).not.toContain('projectId');
    expect(signer.mock.calls[1]?.[0]).toContain('projectId');
  });

  it.each(['timeout', 'disconnect'] as const)('reuses the pending owner project after local %s', async (firstEnd) => {
    const credential = await issue(`proxy-${firstEnd}`, 'approval');
    const api = createApiClient({ baseUrl: serverUrl, headers: () => ({ authorization: `Bearer ${credential.token}` }), signAgentRequest: signRequest });
    const controller = new AbortController();
    const notice = vi.fn();
    const wait = vi.fn((client: typeof api, id: string, seconds: number, signal?: AbortSignal) => waitForProject(client, id, seconds / 40, { principal: 'agent', signal }));
    try {
      const proxy = await proxyWebsocket(api, { secret: 'apis/ha', listen: '127.0.0.1:0' }, wait, notice, controller.signal);
      if (!proxy.ok) throw new Error(proxy.error.message);
      const first = new Ws(proxy.value.url);
      track(first);
      const closed = once(first, 'close');
      await vi.waitFor(() => { expect(wait).toHaveBeenCalledOnce(); });
      expect(wait.mock.calls[0]?.[2]).toBe(30);
      if (firstEnd === 'disconnect') first.close();
      await closed;
      const projects = await deps.projects.listByCredentialId(credential.credential.id);
      expect(projects).toHaveLength(1);
      const projectId = z.uuid().parse(projects[0]?.id);
      const preview = await rpc(`/api/projects/${projectId}/preview`, 'GET', owner, z.object({ project: z.object({ projectHash: z.string() }) }));
      await rpc(`/api/projects/${projectId}/approve`, 'POST', owner, z.unknown(), { expectedProjectHash: preview.project.projectHash });
      const local = await open(proxy.value.url);
      local.ws.send(JSON.stringify({ type: 'get_panels', id: 20 }));
      expect(await local.read(2)).toMatchObject({ id: 20, success: true });
      expect((await deps.projects.listByCredentialId(credential.credential.id)).map((item) => item.id)).toEqual([projectId]);
      expect(notice.mock.calls.filter(([line]) => typeof line === 'string' && line.includes('waiting for the owner'))).toHaveLength(1);
    } finally {
      controller.abort();
    }
  });

  it('runs the CLI send action, refuses non-loopback binds, and forwards local client traffic', async () => {
    const credential = await issue('in-process-cli');
    const cliEnv = { ZTAB_TOKEN: credential.token, ZTAB_SERVER: serverUrl };
    const print = vi.spyOn(console, 'log').mockImplementation(() => undefined);
    try {
      await runCli(['node', 'ztab', 'ws', 'send', '--secret', 'apis/ha', '--message', '{"id":8,"type":"get_states"}'], { env: cliEnv, signAgentRequest: signRequest });
      expect(print).toHaveBeenCalledWith(expect.stringContaining('"id":8'));
      print.mockClear();
      await runCli(['node', 'ztab', '--json', 'ws', 'proxy', '--secret', 'apis/ha', '--listen', '0.0.0.0:0'], { env: cliEnv, signAgentRequest: signRequest });
      expect(print).toHaveBeenCalledWith(expect.stringContaining('loopback'));
    } finally {
      print.mockRestore();
      process.exitCode = 0;
    }
    const controller = new AbortController();
    const api = createApiClient({ baseUrl: serverUrl, headers: () => ({ authorization: `Bearer ${credential.token}` }), signAgentRequest: signRequest });
    const wait = vi.fn(() => Promise.resolve(err(notFound())));
    const available = await api.secretsAvailable();
    expect(available).toMatchObject({ ok: true, value: [{ hosts: [{ host: 'not-granted.example.test' }, { host: 'ha.example.test' }], websocketTargets: [{ origin, path: '/api/websocket' }] }] });
    try {
      await vi.waitFor(async () => {
        expect((await deps.auditEvents.list()).some((event) => event.action === 'websocket.closed' && event.subject.credentialId === credential.credential.id)).toBe(true);
      });
      const proxy = await proxyWebsocket(api, { secret: 'apis/ha', listen: '127.0.0.1:0', path: '/api/websocket' }, wait, vi.fn(), controller.signal);
      if (!proxy.ok) throw new Error(proxy.error.message);
      const local = await open(proxy.value.url);
      local.ws.send(JSON.stringify({ type: 'get_states', id: 12 }));
      expect(await local.read(2)).toMatchObject({ id: 12, success: true });
      expect(wait).not.toHaveBeenCalled();
    } finally {
      controller.abort();
    }
  });

  it.each([
    { scenario: 'idle', reason: 'idle_timeout', durationMs: 1200 },
    { scenario: 'lifetime', reason: 'session_timeout', durationMs: 1200 },
    { scenario: 'client-auth', reason: 'client_handshake_timeout', durationMs: 1000 },
    { scenario: 'hung-check', reason: 'authorization_unavailable', durationMs: 3000 },
    { scenario: 'failed-check', reason: 'authorization_unavailable', durationMs: 1000 },
  ])('ends the session at $scenario bounds', async ({ scenario, reason, durationMs }) => {
    const state = await deps.secrets.findById(secretId);
    if (state === null) throw new Error('Missing fixture secret');
    const relay = createWebsocketEgress({
      maxFrameBytes: 1024, lifetimeMs: scenario === 'lifetime' ? 1200 : 5000, idleMs: scenario === 'idle' || scenario === 'lifetime' ? 700 : 5000, handshakeMs: 1000,
      material: { read: () => Promise.resolve({ ok: true, value: { secret: state.secret, version: 1, pool: 'apis', value: { kind: 'token', value: token }, scrubValues: [] } }) },
      resolver: { resolve: () => Promise.resolve([localAddress]) }, addressPolicy: { allows: () => true },
    });
    const connected = await relay({ secretId, origin, path: '/api/websocket', configVersion: state.secret.configVersion }, { approvedAt: '', nowIso: '' });
    if (!connected.ok) throw new Error(connected.error.message);
    const local = new WebSocketServer({ host: localAddress.address, port: 0 });
    await once(local, 'listening');
    const closed = vi.fn();
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] });
    try {
      local.once('connection', (ws) => {
        track(ws);
        const live = (): Promise<boolean> => {
          if (scenario === 'hung-check') return new Promise(() => undefined);
          if (scenario === 'failed-check') return Promise.reject(new Error('Fixture database unavailable'));
          return Promise.resolve(true);
        };
        connected.value.relay(ws, { allows: undefined, live, ended: closed });
      });
      const peer = new Ws(`ws://${localAddress.address}:${String(addressPort(local.address()))}`);
      track(peer);
      await once(peer, 'message');
      if (scenario !== 'client-auth') {
        peer.send(JSON.stringify({ type: 'auth', access_token: placeholder }));
        await once(peer, 'message');
      }
      const ended = once(peer, 'close');
      const ping = async (): Promise<void> => {
        const pong = once(peer, 'pong');
        peer.ping();
        await pong;
        expect(closed).not.toHaveBeenCalled();
      };
      if (scenario === 'idle' || scenario === 'lifetime') {
        await vi.advanceTimersByTimeAsync(500);
        await ping();
        if (scenario === 'idle') await vi.advanceTimersByTimeAsync(700);
        else {
          await vi.advanceTimersByTimeAsync(500);
          await ping();
          await vi.advanceTimersByTimeAsync(200);
        }
      } else {
        await vi.advanceTimersByTimeAsync(durationMs);
      }
      await ended;
      await vi.waitFor(() => { expect(closed).toHaveBeenCalledOnce(); });
      expect(closed).toHaveBeenCalledWith(expect.objectContaining({ reason, durationMs }));
    } finally {
      vi.useRealTimers();
      await connected.value.cancel();
      for (const ws of local.clients) ws.terminate();
      await new Promise<void>((resolve) => { local.close(() => { resolve(); }); });
    }
  });

  it('stops at cancellation, stale binding, wrong origin, DNS failure or a material timeout without authenticating', async () => {
    const state = await deps.secrets.findById(secretId);
    if (state === null) throw new Error('Missing fixture secret');
    const fixture = {
      maxFrameBytes: 1024, lifetimeMs: 2000, idleMs: 1000, handshakeMs: 100,
      material: { read: () => Promise.resolve({ ok: true, value: { secret: state.secret, version: 1, pool: 'apis', value: { kind: 'token', value: token }, scrubValues: [] } } as const) },
      resolver: { resolve: () => Promise.resolve([]) }, addressPolicy: publicAddressPolicy,
    };
    const target = { secretId, origin, path: '/api/websocket', configVersion: state.secret.configVersion };
    const selection = { approvedAt: '', nowIso: '' };
    const relay = createWebsocketEgress(fixture);
    const count = upstreamFrames.length;
    const signal = AbortSignal.abort();
    expect(await relay(target, selection, signal)).toMatchObject({ ok: false, error: { details: { reason: 'handshake_cancelled' } } });
    expect(await relay({ ...target, configVersion: target.configVersion + 1 }, selection)).toMatchObject({ ok: false, error: { code: 'stale_target' } });
    expect(await relay({ ...target, origin: 'wss://another.example.test' }, selection)).toMatchObject({ ok: false, error: { code: 'forbidden' } });
    expect(await relay(target, selection)).toMatchObject({ ok: false, error: { details: { reason: 'dns_failed' } } });
    const slow = createWebsocketEgress({ ...fixture, material: { read: () => new Promise(() => undefined) } });
    expect(await slow(target, selection)).toMatchObject({ ok: false, error: { details: { reason: 'handshake_timeout' } } });
    expect(upstreamFrames).toHaveLength(count);
  });

  it.each([
    { type: 'amplify', close: 1009 },
    { type: 'numeric', close: 1002 },
    { type: 'ordinary-error', close: 1011 },
    { type: 'WS_ERR_UNSUPPORTED_MESSAGE_LENGTH', close: 1009 },
    { type: 'WS_ERR_TOO_MANY_BUFFERED_PARTS', close: 1009 },
  ])('closes on an unsafe $type relay event', async ({ type, close }) => {
    const state = await deps.secrets.findById(secretId);
    if (state === null) throw new Error('Missing fixture secret');
    const relay = createWebsocketEgress({
      maxFrameBytes: 1024, lifetimeMs: 2000, idleMs: 1000, handshakeMs: 1000,
      material: { read: () => Promise.resolve({ ok: true, value: {
        secret: state.secret, version: 1, pool: 'apis', value: { kind: 'token', value: token },
        scrubValues: [{ kind: 'token', value: 'alt-token' }, { kind: 'token', value: '901234567890' }],
      } }) },
      resolver: { resolve: () => Promise.resolve([localAddress]) }, addressPolicy: { allows: () => true },
    });
    const connected = await relay({ secretId, origin, path: '/api/websocket', configVersion: state.secret.configVersion }, { approvedAt: '', nowIso: '' });
    if (!connected.ok) throw new Error(connected.error.message);
    const local = new WebSocketServer({ host: localAddress.address, port: 0 });
    await once(local, 'listening');
    try {
      local.once('connection', (ws) => {
        connected.value.relay(ws, { allows: undefined, live: () => Promise.resolve(true), ended: () => undefined });
      });
      const client = await open(`ws://${localAddress.address}:${String(addressPort(local.address()))}`);
      const peer = [...local.clients][0];
      if (peer === undefined) throw new Error('Expected local fixture connection');
      const closed = once(client.ws, 'close');
      const payload = JSON.stringify({ type });
      if (type === 'amplify') peer.emit('message', [Buffer.from(payload)], false);
      else if (type === 'numeric') peer.emit('message', Uint8Array.from(Buffer.from(payload)).buffer, false);
      else if (type === 'ordinary-error') peer.emit('error', new Error('test socket closed'));
      else peer.emit('error', Object.assign(new Error('test socket limit'), { code: type }));
      peer.emit('message', Buffer.from('{"type":"late"}'), false);
      peer.emit('ping', Buffer.alloc(0));
      expect(closeCode.parse(await closed)[0]).toBe(close);
    } finally {
      await connected.value.cancel();
      for (const ws of local.clients) ws.terminate();
      await new Promise<void>((resolve) => { local.close(() => { resolve(); }); });
    }
  });

  it('does not inject if its auth frame exceeds the cap or if TLS negotiation fails', async () => {
    const state = await deps.secrets.findById(secretId);
    if (state === null) throw new Error('Missing fixture secret');
    const fixture = {
      maxFrameBytes: 64, lifetimeMs: 1000, idleMs: 900, handshakeMs: 1000,
      material: { read: () => Promise.resolve({ ok: true, value: { secret: state.secret, version: 1, pool: 'apis', value: { kind: 'token', value: token }, scrubValues: [] } } as const) },
      resolver: { resolve: () => Promise.resolve([localAddress]) }, addressPolicy: { allows: () => true },
    };
    const target = { secretId, origin, path: '/api/websocket', configVersion: state.secret.configVersion };
    const selection = { approvedAt: '', nowIso: '' };
    const count = upstreamFrames.length;
    expect(await createWebsocketEgress(fixture)(target, selection)).toMatchObject({ ok: false, error: { details: { reason: 'frame_limit' } } });
    const sslSecret = { ...state.secret, hosts: state.secret.hosts.map((host) => ({ ...host, scheme: 'https' as const })) };
    const tls = createWebsocketEgress({
      ...fixture,
      material: { read: async () => {
        const found = await fixture.material.read();
        return { ...found, value: { ...found.value, secret: sslSecret } };
      } },
    });
    expect(await tls({ ...target, origin: origin.replace('ws:', 'wss:') }, selection)).toMatchObject({ ok: false, error: { details: { reason: 'upstream_connection_failed' } } });
    const controller = new AbortController();
    const cancelled = createWebsocketEgress({ ...fixture, material: { read: () => {
      controller.abort();
      return fixture.material.read();
    } } });
    expect(await cancelled(target, selection, controller.signal)).toMatchObject({ ok: false, error: { details: { reason: 'handshake_timeout' } } });
    expect(upstreamFrames).toHaveLength(count);
  });

  it('does not dial if the secret no longer exists', async () => {
    const relay = createWebsocketEgress({
      maxFrameBytes: 1024, lifetimeMs: 2000, idleMs: 1000, handshakeMs: 1000,
      material: { read: () => Promise.resolve(err(notFound())) }, resolver: { resolve: () => Promise.reject(new Error('Must not resolve')) }, addressPolicy: publicAddressPolicy,
    });
    expect(await relay({ secretId: 'unused', origin, path: '/api/websocket', configVersion: 1 }, { approvedAt: '', nowIso: '' })).toMatchObject({ ok: false, error: { code: 'not_found' } });
  });
});

describe('Home Assistant WebSocket with bearer auth', () => {
  beforeAll(() => startBridge('bearer'), 45_000);
  afterAll(stopBridge);

  it('redeems a normally approved project over the real listener using only a bearer', async () => {
    const credential = await issue('bearer-approved', 'approval', ['get_states']);
    const connections = upstreamTcpConnections;
    const pending = await refusal(credential.token, wsUrl(), undefined, {});
    expect(pending).toMatchObject({ status: 409, envelope: { error: { code: 'approval_required', details: { awaiting: 'owner' } } } });
    expect(upstreamTcpConnections).toBe(connections);
    if (pending.envelope.ok) throw new Error('Expected approval');
    const { projectId } = websocketPendingSchema.parse(pending.envelope.error.details);
    const preview = await rpc(`/api/projects/${projectId}/preview`, 'GET', owner, z.object({ project: z.object({ projectHash: z.string() }) }));
    await rpc(`/api/projects/${projectId}/approve`, 'POST', owner, z.unknown(), { expectedProjectHash: preview.project.projectHash });
    const socket = await open(wsUrl(projectId, true), credential.token, { authorization: `Bearer ${credential.token}` });
    try {
      socket.ws.send(JSON.stringify({ type: 'get_states', id: 21 }));
      expect(await socket.read(2)).toMatchObject({ id: 21, type: 'result', success: true });
      expect(upstreamTcpConnections).toBe(connections + 1);
    } finally {
      socket.ws.close();
    }
  });

  it('refuses missing, wrong and revoked bearers before reaching upstream', async () => {
    const active = await issue('bearer-active', 'approval');
    const revoked = await issue('bearer-revoked');
    await rpc(`/api/credentials/${revoked.credential.id}/revoke`, 'POST', owner, z.unknown());
    const connections = upstreamTcpConnections;
    const wrong = `ztab_${active.credential.id}_${'A'.repeat(43)}`;
    expect(await refusal(null)).toMatchObject({ status: 401, envelope: { error: { code: 'unauthorized' } } });
    expect(await refusal(wrong, wsUrl(), undefined, {})).toMatchObject({ status: 401, envelope: { error: { code: 'unauthorized' } } });
    expect(await refusal(revoked.token, wsUrl(), undefined, {})).toMatchObject({ status: 401, envelope: { error: { code: 'credential_expired' } } });
    expect(upstreamTcpConnections).toBe(connections);
    expect(await deps.projects.listByCredentialId(active.credential.id)).toEqual([]);
    expect(await deps.projects.listByCredentialId(revoked.credential.id)).toEqual([]);
    expect(await refusal(active.token, wsUrl(), undefined, {})).toMatchObject({ status: 409, envelope: { error: { code: 'approval_required' } } });
    expect(upstreamTcpConnections).toBe(connections);
  });

  it('runs the CLI proxy process for a Home Assistant client with a dummy token', async () => {
    const credential = await issue('bearer-cli-proxy', 'auto', ['get_states']);
    const cli = startCli(credential.token, 'proxy', '--secret', 'apis/ha', '--listen', '127.0.0.1:0');
    try {
      await vi.waitFor(() => { expect(cli.output()).toContain('\n'); }, { timeout: 10_000 });
      const output = z.object({ ok: z.literal(true), data: z.object({ url: z.string().startsWith('ws://127.0.0.1:') }) }).parse(JSON.parse(cli.output()));
      const client = await open(output.data.url);
      client.ws.send(JSON.stringify({ type: 'get_states', id: 22 }));
      expect(await client.read(2)).toMatchObject({ id: 22, type: 'result', success: true });
      client.ws.close();
    } finally {
      cli.child.kill('SIGTERM');
      await cli.closed;
    }
  });

  it('runs CLI send with only its normal bearer headers', async () => {
    const credential = await issue('bearer-cli-send', 'auto', ['get_states']);
    const cli = startCli(credential.token, 'send', '--secret', 'apis/ha', '--message', '{"id":23,"type":"get_states"}');
    expect((await cli.closed)[0]).toBe(0);
    expect(replySchema.parse(JSON.parse(cli.output()))).toMatchObject({ id: 23, type: 'result', success: true });
    expect(exposedForms(cli.output(), [token])).toEqual([]);
  });
});
