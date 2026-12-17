import {
  createCipheriv, createDecipheriv, createHash, generateKeyPairSync, randomBytes, randomUUID, sign, verify, X509Certificate, type KeyObject,
} from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:https';
import { checkServerIdentity, TLSSocket, type ConnectionOptions } from 'node:tls';

import { Hono } from 'hono';
import { describe, expect, it, vi } from 'vitest';
import WebSocket, { WebSocketServer } from 'ws';
import { z } from 'zod';

import { openV7DataKey, sealV7DataKey } from '../adapters/crypto/v7-hpke.ts';
import { createHaWssSession } from '../adapters/http/v7-ha-wss.ts';
import { mountFleetRelay } from '../apps/control-plane/src/fleet-relay.ts';
import { createFleetRelayClient } from '../core/client/v7-fleet-relay.ts';
import { createHaReporter } from '../core/client/v7-ha-reporter.ts';
import type { FleetRelayPin } from '../core/contract/v7-fleet-relay.ts';
import { haCheckinIds, haFrameCodec, haFrameLane, haOps, type HaPayload, type HaRequest } from '../core/contract/v7-ha-wss.ts';
import { v7SessionLimits, v7SessionReceipt, v7SessionSealContext, v7SessionSignBytes, type V7SessionBinding, type V7SessionFrame, type V7SessionHeader, type V7SessionSealed } from '../core/contract/v7-session.ts';
import { v7Base64url, v7CanonicalBytes, v7DigestSchema } from '../core/contract/v7-wire.ts';
import { ok } from '../core/domain/result.ts';

import { selfSignedCertificate } from './self-signed-certificate.ts';

const clockStart = 1_800_000_000_000;
const name = 'ha-z8m.test';
const address = '127.0.0.1';
const host = 'node-exec';
const aliveId = 'binary_sensor.node_exec_alive';
const updateId = 'sensor.node_exec_t3_update';
const ts = '2026-12-01T10:00:01.000Z';
const base = { [aliveId]: { s: 'off', a: { mode: 'full', received_at: ts, friendly_name: 'hidden' }, lc: 1796119201, c: 'hidden' },
  [updateId]: { s: 'Waiting', a: {}, lc: 1796119201 } };
const sha = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('base64url');
const opaque = (size = 32) => randomBytes(size).toString('base64url');
const keypair = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const spki = (key: KeyObject) => key.export({ type: 'spki', format: 'der' });
const signature = (key: KeyObject, bytes: Uint8Array) => sign('sha256', bytes, { key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
const verifies = (key: KeyObject, bytes: Uint8Array, proof: string) => verify('sha256', bytes, { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(proof, 'base64url'));
const value = <T>(result: { ok: true; value: T } | { ok: false }) => {
  if (!result.ok) throw new Error(JSON.stringify(result));
  return result.value;
};
const enrollment = (tenant: string, role: FleetRelayPin['role']) => {
  const signer = keypair();
  const recipient = keypair();
  const context = keypair();
  const pin = { tenant, role, principal: randomUUID(), inbox: opaque(), signerSpki: spki(signer.publicKey).toString('base64url'),
    recipientKid: sha(spki(recipient.publicKey)), sends: [] } satisfies FleetRelayPin;
  return { pin, signer, recipient, context, contextKid: sha(spki(context.publicKey)), kid: sha(spki(signer.publicKey)) };
};
type Peer = ReturnType<typeof enrollment>;
const mark = (p: Peer): V7SessionBinding['peers'][0] => [p.pin.principal, p.kid, p.pin.recipientKid];
const crypto = (local: Peer, remote: Peer) => ({
  digest: sha,
  sign: (kid: string, bytes: Uint8Array) => {
    if (kid !== local.kid) throw new Error('Unenrolled signer');
    return Promise.resolve(signature(local.signer.privateKey, bytes));
  },
  verify: (kid: string, bytes: Uint8Array, proof: string) => kid === remote.kid && verifies(remote.signer.publicKey, bytes, proof),
  seal: async ({ aad, info, recipient }: Parameters<Parameters<typeof haFrameCodec>[0]['seal']>[0], plain: Uint8Array) => {
    if (recipient !== remote.pin.recipientKid) throw new Error('Unenrolled recipient');
    const nonce = randomBytes(12);
    const key = randomBytes(32);
    try {
      const cipher = createCipheriv('aes-256-gcm', key, nonce).setAAD(aad);
      const packed = Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
      return { ...await sealV7DataKey(remote.recipient.publicKey, info, aad, key), nonce: nonce.toString('base64url'), ciphertext: packed.toString('base64url') };
    } finally { key.fill(0); }
  },
  open: async ({ aad, info, recipient }: Parameters<Parameters<typeof haFrameCodec>[0]['open']>[0], sealed: V7SessionSealed) => {
    if (recipient !== local.pin.recipientKid) throw new Error('Wrong recipient');
    const key = await openV7DataKey({ key: local.recipient.privateKey, publicKey: local.recipient.publicKey }, info, aad, sealed);
    if (!key) throw new Error('Bad envelope');
    try {
      const packed = Buffer.from(sealed.ciphertext, 'base64url');
      const cipher = createDecipheriv('aes-256-gcm', key, Buffer.from(sealed.nonce, 'base64url')).setAAD(aad).setAuthTag(packed.subarray(-16));
      return Buffer.concat([cipher.update(packed.subarray(0, -16)), cipher.final()]);
    } finally { key.fill(0); }
  },
});
type Ports = Parameters<typeof createHaWssSession>[1];
type Effect = Parameters<Ports['authorization']['reserve']>[0];
type WssPeer = Parameters<Ports['wss']['connect']>[0];
type Observed = { id: number; type: string } & Record<string, unknown>;
const observed = z.looseObject({ id: z.int().positive(), type: z.string() });
const authBody = z.strictObject({ type: z.literal('auth'), access_token: z.string() });
const packet = (id: number, result: unknown) => ({ type: 'result', id, success: true, result });
const data = (id: number, event: unknown) => ({ type: 'event', id, event });
const fault = (code: string) => ({ ok: false, code });
const proof = z.strictObject({ digest: v7DigestSchema, expiresAt: z.int().positive(), nonce: v7DigestSchema, mode: z.enum(['auto', 'live']) });
const decisionWire = (entry: z.infer<typeof proof>) => v7CanonicalBytes(['fixture/ha-exact-decision.v1', entry]);
const providers = {
  [haOps.config]: { command: { type: 'get_config' }, ms: 10_000 }, [haOps.services]: { command: { type: 'get_services' }, ms: 10_000 },
  [haOps.devices]: { command: { type: 'config/device_registry/list' }, ms: 15_000 }, [haOps.entities]: { command: { type: 'config/entity_registry/list' }, ms: 15_000 },
  [haOps.watch]: { command: { type: 'subscribe_entities' }, ms: 5_000 }, [haOps.unwatch]: { command: { type: 'unsubscribe_events' }, ms: 5_000 },
  [haOps.on]: { command: { type: 'call_service', domain: 'input_boolean', service: 'turn_on', target: { entity_id: 'input_boolean.ztab_z8m_canary' }, service_data: {} }, ms: 10_000 },
  [haOps.off]: { command: { type: 'call_service', domain: 'input_boolean', service: 'turn_off', target: { entity_id: 'input_boolean.ztab_z8m_canary' }, service_data: {} }, ms: 10_000 },
} as const;
const signatureSchema = v7Base64url(64);
const grantSchema = z.strictObject({ scope: v7DigestSchema, expiresAt: z.int().positive(), op: z.literal('exact_checkin_snapshot') });
const fallbackSignBytes = (grant: z.infer<typeof grantSchema>) => v7CanonicalBytes(['fixture/ha-separate-rest-grant.v1', grant]);
const observerSchema = z.strictObject({ ordinal: z.int().positive(), command: z.int().positive(), state: z.enum(['on', 'off']), signature: signatureSchema });
const observerBytes = ({ ordinal, command, state }: Omit<z.infer<typeof observerSchema>, 'signature'>) =>
  v7CanonicalBytes(['fixture/independent-ha-effect.v1', ordinal, command, state]);
const authority = (clock: () => number) => {
  const owner = keypair();
  const decisions = new Map<string, { body: unknown; signature: string }>();
  const consumed = new Set<string>();
  const restGrants = new Map<string, { body: unknown; signature: unknown }>();
  const liveEligibility = new Map<string, string>();
  const eligibleWrites: string[] = [];
  const revoked = new AbortController();
  const completed = new Map<string, unknown>();
  const invalidDelivery = new Set<string>();
  let status: unknown = 'current';
  const current = () => status;
  const allow = (effect: Effect, mutate: (body: z.infer<typeof proof>) => z.infer<typeof proof> = (body) => body) => {
    const body = mutate({ digest: sha(v7CanonicalBytes(effect)), nonce: opaque(), mode: effect.request.mode,
      expiresAt: Math.min(clock() + (effect.request.op === haOps.watch ? 35_000 : 15_000), effect.binding.expiresAt) });
    decisions.set(effect.command, { body, signature: signature(owner.privateKey, decisionWire(body)) });
  };
  const applicable = (effect: Effect) => {
    const signed = decisions.get(effect.command);
    const body = proof.safeParse(signed?.body);
    return body.success && signed && verifies(owner.publicKey, decisionWire(body.data), signed.signature) && body.data.mode === effect.request.mode &&
      body.data.expiresAt > clock() && body.data.digest === sha(v7CanonicalBytes(effect)) ? body.data : undefined;
  };
  const reserve = (effect: Effect) => {
    if (effect.request.op === haOps.on || effect.request.op === haOps.off) {
      if (liveEligibility.get(effect.binding.session) !== sha(v7CanonicalBytes([effect.binding, effect.peer, effect.host, [haOps.on, haOps.off]])))
        return { status: 'rejected', code: 'permission_denied' };
      eligibleWrites.push(effect.request.op);
    }
    const body = applicable(effect);
    if (status !== 'current') return { status: 'rejected', code: status };
    if (!body) return { status: 'rejected', code: effect.request.mode === 'live' ? 'approval_required' : 'permission_denied' };
    if (consumed.has(body.nonce)) return { status: 'rejected', code: 'replay_conflict' };
    consumed.add(body.nonce);
    return { status: 'reserved', permit: body.nonce, expiresAt: body.expiresAt };
  };
  const ports: Ports['authorization'] = {
    current, revoked: () => revoked.signal, reserve: (effect) => Promise.resolve(reserve(effect)),
    valid: (effect, nonce) => status === 'current' && consumed.has(nonce) && applicable(effect)?.nonce === nonce,
    complete: (effect, nonce, reply) => {
      if (!consumed.has(nonce)) throw new Error('Missing fixture reservation');
      completed.set(effect.command, reply);
      return Promise.resolve();
    },
    discardDelivery: ({ session }) => { invalidDelivery.add(session); },
  };
  type Exact = Parameters<Ports['exactSnapshot']>[0];
  const register = (binding: V7SessionBinding, peer: WssPeer, host: string) => {
    liveEligibility.set(binding.session, sha(v7CanonicalBytes([binding, peer, host, [haOps.on, haOps.off]])));
  };
  const allowFallback = (request: Exact) => {
    const body = grantSchema.parse({ scope: sha(v7CanonicalBytes(request)), expiresAt: request.binding.expiresAt, op: 'exact_checkin_snapshot' });
    restGrants.set(request.binding.session, { body, signature: signature(owner.privateKey, fallbackSignBytes(body)) });
  };
  const spendFallback = (request: Exact) => {
    const signed = restGrants.get(request.binding.session);
    const body = grantSchema.safeParse(signed?.body);
    const sig = signatureSchema.safeParse(signed?.signature);
    if (!sig.success || !body.success || !verifies(owner.publicKey, fallbackSignBytes(body.data), sig.data) ||
      body.data.expiresAt <= clock() || body.data.scope !== sha(v7CanonicalBytes(request))) return false;
    restGrants.delete(request.binding.session);
    return true;
  };
  return { allow, ports, invalidDelivery, completed, register, eligibleWrites, allowFallback, spendFallback, set: (next: unknown) => { status = next; if (next === 'authority_revoked') revoked.abort(); } };
};

const rawBytes = (raw: WebSocket.RawData) => Buffer.isBuffer(raw) ? raw : Array.isArray(raw) ? Buffer.concat(raw) : Buffer.from(raw);
const loopback = async () => {
  const cert = selfSignedCertificate(name);
  const identity = new X509Certificate(cert.cert);
  const secret = `synthetic-${opaque()}`;
  const server = createServer({ ...cert, minVersion: 'TLSv1.3' });
  const hub = new WebSocketServer({ server, path: '/api/websocket', perMessageDeflate: false, maxPayload: 4096 });
  const commands: Observed[] = [];
  const effects: z.infer<typeof observerSchema>[] = [];
  const observer = keypair();
  const sockets = new Set<WebSocket>();
  let state: 'on' | 'off' = 'off';
  let authOk = true;
  let authenticated = 0;
  let connections = 0;
  const defaults = (entry: Observed): unknown => {
    switch (entry.type) {
      case 'get_config': return { version: '2026.11.1', components: ['mqtt'], ignored: secret };
      case 'get_services': return { mqtt: { publish: {} }, notify: { mobile_app_fixture_phone: {} } };
      case 'config/device_registry/list': return [{ id: 'device', identifiers: [['mqtt', `fleet_${host}`]], private: secret }];
      case 'config/entity_registry/list': return [
        { entity_id: aliveId, device_id: 'device', unique_id: 'fleet_node_exec_alive', platform: 'mqtt' },
        { entity_id: updateId, device_id: 'elsewhere', unique_id: 'unowned', platform: 'mqtt' },
        { entity_id: 'sensor.node_exec_t3_code_server_version', device_id: 'device', unique_id: 'fleet_node_exec_inv_t3_code_server', platform: 'mqtt' },
      ];
      default: return null;
    }
  };
  let respond = (entry: Observed, socket: WebSocket) => { socket.send(JSON.stringify(packet(entry.id, defaults(entry)))); };
  hub.on('connection', (ws) => {
    connections++;
    sockets.add(ws);
    ws.on('close', () => { sockets.delete(ws); });
    let admitted = false;
    ws.send(JSON.stringify({ type: 'auth_required', ha_version: '2026.11.1' }));
    ws.on('message', (message) => {
      const body: unknown = JSON.parse(rawBytes(message).toString('utf8'));
      if (!admitted) {
        const auth = authBody.safeParse(body);
        admitted = authOk && auth.success && auth.data.access_token === secret;
        if (admitted) authenticated++;
        ws.send(JSON.stringify({ type: admitted ? 'auth_ok' : 'auth_invalid', message: secret }));
        return;
      }
      const entry = observed.parse(body);
      commands.push(entry);
      if (entry.type === 'call_service') {
        state = entry['service'] === 'turn_on' ? 'on' : 'off';
        const evidence = { ordinal: effects.length + 1, command: entry.id, state };
        effects.push(observerSchema.parse({ ...evidence, signature: signature(observer.privateKey, observerBytes(evidence)) }));
      }
      respond(entry, ws);
    });
  });
  server.listen(0, address);
  await once(server, 'listening');
  const where = server.address();
  if (!where || typeof where === 'string') throw new Error('Missing loopback address');
  const peer = { name, address, port: where.port, ca: sha(identity.raw), spki: sha(spki(identity.publicKey)), profile: 'fixture' } as const;
  const connect: Ports['wss']['connect'] = async (expected, path, bound) => {
    if (expected.address !== address || expected.ca !== sha(identity.raw)) throw new Error('Unpinned address or trust root');
    let tls: TLSSocket | undefined;
    const tlsOptions: ConnectionOptions & { perMessageDeflate: false; followRedirects: false; maxPayload: number; signal: AbortSignal } = {
      ca: cert.cert, servername: expected.name, perMessageDeflate: false, followRedirects: false, maxPayload: 2 * 1024 * 1024,
      rejectUnauthorized: true, minVersion: 'TLSv1.3', signal: bound.signal,
      checkServerIdentity: (_, presented) => checkServerIdentity(expected.name, presented) ??
        (sha(spki(new X509Certificate(presented.raw).publicKey)) === expected.spki ? undefined : new Error('Unpinned SPKI')),
    };
    const ws = new WebSocket(`wss://${expected.address}:${expected.port}${path}`, tlsOptions);
    ws.on('upgrade', ({ socket }) => { if (socket instanceof TLSSocket) tls = socket; });
    const queue: unknown[] = [];
    let pending = 0;
    let finished = false;
    let wake = () => {};
    ws.on('close', () => { finished = true; wake(); });
    ws.on('error', () => { finished = true; wake(); });
    ws.on('message', (raw, binary) => {
      const buffer = rawBytes(raw);
      const overflow = queue.length >= 64 || pending + buffer.length > 2 * 1024 * 1024;
      if (overflow) { queue.length = 0; pending = 0; }
      queue.push(overflow ? { kind: 'overflow' } : binary ? { kind: 'binary' } : { kind: 'text', bytes: buffer });
      if (!overflow && !binary) pending += buffer.length;
      wake();
    });
    await once(ws, 'open');
    if (tls?.remoteAddress !== expected.address || !tls.authorized) { ws.terminate(); throw new Error('Wrong TLS endpoint'); }
    return { peer: { ...expected, address: tls.remoteAddress }, socket: {
      send: (bytes) => new Promise<void>((resolve, reject) => { ws.send(bytes, { binary: false }, (error) => { if (error) reject(error); else resolve(); }); }),
      receive: async ({ signal, maxBytes }) => {
        if (queue.length === 0 && !finished && !signal.aborted) await new Promise<void>((resolve) => {
          wake = () => { signal.removeEventListener('abort', wake); resolve(); };
          signal.addEventListener('abort', wake, { once: true });
        });
        const entry = queue.shift();
        const text = z.object({ kind: z.literal('text'), bytes: z.instanceof(Uint8Array) }).safeParse(entry);
        if (!text.success) return entry ?? { kind: finished ? 'closed' : 'timeout' };
        pending -= text.data.bytes.length;
        return text.data.bytes.length <= maxBytes ? text.data : { kind: 'overflow' };
      },
      close: () => { ws.terminate(); },
    } };
  };
  return {
    peer, commands, effects: () => effects.map((unverified) => {
      const evidence = observerSchema.parse(unverified);
      if (!verifies(observer.publicKey, observerBytes(evidence), evidence.signature)) throw new Error('Bad observer proof');
      return evidence.state;
    }), credential: () => secret, connect, emit: (frame: unknown) => { for (const ws of sockets) ws.send(JSON.stringify(frame)); },
    cut: () => { for (const ws of sockets) ws.terminate(); }, state: () => state, authenticated: () => authenticated, connections: () => connections,
    denyAuth: () => { authOk = false; }, replyWith: (next: typeof respond) => { respond = next; }, defaults,
    close: async () => { for (const ws of sockets) ws.terminate(); await new Promise<void>((resolve) => { hub.close(() => { resolve(); }); });
      await new Promise<void>((resolve) => server.close(() => { resolve(); })); },
  };
};

type Upstream = Awaited<ReturnType<typeof loopback>>;
const environment = (upstream: Upstream) => {
  let time = clockStart;
  const clock = () => time;
  const tenant = randomUUID();
  const agent = enrollment(tenant, 'agent');
  const wrong = enrollment(tenant, 'agent');
  const executor = enrollment(tenant, 'executor');
  const app = new Hono();
  const relay = mountFleetRelay(app, [agent.pin, wrong.pin, executor.pin], { snapshot: { version: 1, at: time, entries: [], revoked: [] }, save: async () => {} },
    { clock, onFailure: () => { throw new Error('Fixture relay failure'); } });
  const client = (peer: Peer) => createFleetRelayClient({ instance: relay.instance, tenant, principal: peer.pin.principal }, {
    request: (target, init) => Promise.resolve(app.request(target, init)), clock, nonce: opaque, digest: sha,
    sign: (bytes) => signature(peer.signer.privateKey, bytes),
  });
  const agentRelay = client(agent);
  const executorRelay = client(executor);
  const wrongRelay = client(wrong);
  const agentCodec = haFrameCodec(crypto(agent, executor));
  const executorCodec = haFrameCodec(crypto(executor, agent));
  const gates = authority(clock);
  const sessions: ReturnType<typeof createHaWssSession>[] = [];
  const create = (options?: { peer?: WssPeer; host?: typeof host | 'node-hub' | 'node-portable'; target?: boolean; executorPorts?: Partial<Ports>;
    reporterPorts?: Partial<Parameters<typeof createHaReporter>[1]>; ttl?: number; inventory?: string[] }) => {
    const binding = { tenant, session: randomUUID(), relayInstance: relay.instance, grant: opaque(), epoch: 1, expiresAt: time + (options?.ttl ?? 49_000),
      peers: [mark(agent), mark(executor)] } satisfies V7SessionBinding;
    expect(relay.admitSession(binding)).toBe(true);
    const peer = options?.peer ?? upstream.peer;
    const admittedHost = options?.host ?? host;
    const watchTarget = options?.target ?? false;
    gates.register(binding, peer, admittedHost);
    const rest = vi.fn<Ports['exactSnapshot']>(() => Promise.resolve(undefined));
    const allowFallback = () => { gates.allowFallback({ binding, host: admittedHost, ids: haCheckinIds(admittedHost, watchTarget) }); };
    const fallback = vi.fn<Ports['exactSnapshot']>((request, bound) => gates.spendFallback(request) ? rest(request, bound) : Promise.resolve({ code: 'permission_denied' }));
    const session = createHaWssSession({ binding, peer, host: admittedHost, watchTarget, releaseOrigin: 'https://releases.invalid',
      releasePrefix: '/example/releases/tag/', inventory: options?.inventory ?? ['t3_code_server'] }, {
      clock, relay: executorRelay, codec: executorCodec, wss: { connect: upstream.connect, credential: upstream.credential },
      authorization: gates.ports, exactSnapshot: fallback, ...options?.executorPorts,
    });
    sessions.push(session);
    const reporter = createHaReporter({ binding, principal: agent.pin.principal, contextKid: agent.contextKid }, {
      clock, nonce: opaque, current: () => gates.ports.current(binding) === 'current' && !gates.invalidDelivery.has(binding.session),
      verifyContext: (kid, bytes, signed) => kid === agent.contextKid && verifies(agent.context.publicKey, bytes, signed),
      relay: agentRelay, codec: agentCodec, ...options?.reporterPorts,
    });
    const local = async (call: unknown, principal = agent) => reporter(call, (challenge) => Promise.resolve(signature(principal.context.privateKey, challenge)));
    const allow = (request: HaRequest, command: string, subscription: string | null, subscribeId = 1) => {
      const profile = providers[request.op];
      const provider = request.op === haOps.watch ? { ...profile.command, entity_ids: haCheckinIds(admittedHost, watchTarget) }
        : request.op === haOps.unwatch ? { ...profile.command, subscription: subscribeId } : profile.command;
      gates.allow({ binding, peer, host: admittedHost, command, subscription, request, provider, deadline: Math.min(time + profile.ms, clockStart + 50_000, binding.expiresAt) });
    };
    const send = async (request: HaRequest, command = randomUUID(), subscription: string | null = null) => {
      expect(await local({ action: 'send', request, command, subscription })).toEqual({ status: 'sent' });
      const observed = await session.step();
      return { observed, reply: await local({ action: 'poll' }), command, subscription };
    };
    const run = async (request: HaRequest, subscription: string | null = null, subscribeId?: number) => {
      const command = randomUUID();
      allow(request, command, subscription, subscribeId);
      return send(request, command, subscription);
    };
    const inject = (direction: V7SessionHeader['direction'], sequence: number, body: HaPayload, command = randomUUID(), subscription: string | null = null) =>
      (direction === 'agent' ? agentCodec : executorCodec).seal({ binding, direction, sequence, command, subscription }, body);
    return { binding, session, local, reporter, send, run, allow, inject, fallback, rest, allowFallback };
  };
  return { create, gates, upstream, agentRelay, executorRelay, wrongRelay, agentCodec, executorCodec, app, wrong, agent, executor,
    tick: (ms: number) => { time += ms; }, close: async () => { for (const session of sessions) session.close(); await relay.close(); } };
};
const within = async (run: (fixture: ReturnType<typeof environment>) => Promise<void>) => {
  const upstream = await loopback();
  try {
    const fixture = environment(upstream);
    try { await run(fixture); } finally { await fixture.close(); }
  } finally { await upstream.close(); }
};
const config = { op: haOps.config, mode: 'auto', input: {} } as const;
const services = { op: haOps.services, mode: 'auto', input: {} } as const;
const devices = { op: haOps.devices, mode: 'auto', input: { host } } as const;
const entities = { op: haOps.entities, mode: 'auto', input: { host } } as const;
const watch = { op: haOps.watch, mode: 'auto', input: { host, view: 'checkin' } } as const;
const unwatch = { op: haOps.unwatch, mode: 'auto', input: {} } as const;
const on = { op: haOps.on, mode: 'live', input: {} } as const;
const off = { op: haOps.off, mode: 'live', input: {} } as const;
const projection = (op: string, result: unknown) => ({ payload: { kind: 'reply', result: { ok: true, projection: { op, value: result } } } });
const refused = (code: string) => ({ payload: { kind: 'reply', result: fault(code) } });
const noDelivery = { status: 'denied' };
const empty = { status: 'empty' };
const closed = (code: string) => ({ status: 'closed', code });

const event = async (fixture: ReturnType<typeof environment>, session: ReturnType<ReturnType<typeof environment>['create']>, value: unknown, id = 1) => {
  fixture.upstream.emit(data(id, value));
  const outcome = await session.session.nextEvent();
  return { outcome, delivery: await session.local({ action: 'poll' }) };
};

describe('Z10 over isolated Z18B and pinned loopback WSS (joint Z8B journal not qualified)', () => {
  it('projects W01–W04, sequences a/c/r and never delivers after exact unsubscribe', async () => within(async (f) => {
    const s = f.create();
    expect((await s.run(config)).reply).toMatchObject(projection(haOps.config, { version: '2026.11.1', mqttLoaded: true }));
    expect((await s.run(services)).reply).toMatchObject(projection(haOps.services, { mqttPublish: true, notifyPresent: true }));
    expect((await s.run(devices)).reply).toMatchObject(projection(haOps.devices, { host, present: true }));
    const indexed = await s.run(entities);
    expect(indexed.observed).toEqual({ status: 'processed' });
    expect(indexed.reply).toMatchObject(projection(haOps.entities, { host, fixed: { [aliveId]: 'owned', [updateId]: 'mismatch',
      'sensor.node_exec_battery_percent': 'absent' }, inventoryKeys: ['t3_code_server'], nonFixedCount: 1 }));
    const id = randomUUID();
    expect((await s.run(watch, id)).reply).toMatchObject(projection(haOps.watch, { subscribed: true }));
    expect(f.upstream.commands[4]).toEqual({ id: 5, type: 'subscribe_entities', entity_ids: [aliveId, updateId] });
    expect(await s.local({ action: 'poll' }, f.wrong)).toEqual(noDelivery);
    expect(await f.wrongRelay.pollFrame(s.binding.session)).toMatchObject({ ok: false });
    expect((await event(f, s, { a: base }, 5)).delivery).toMatchObject({ subscription: id, payload: { kind: 'event', sequence: 1, snapshot: true,
      changes: [{ kind: 'upsert', value: { entityId: aliveId, state: 'off', lastUpdated: ts, attrs: { received_at: ts, mode: 'full' } } },
        { kind: 'upsert', value: { entityId: updateId, state: 'Waiting', lastUpdated: ts, attrs: {} } }] } });
    const delta = await event(f, s, { c: { [aliveId]: { '+': { s: 'on', lc: 1796119202 }, '-': { a: ['friendly_name'] } },
      [updateId]: { '+': { s: 'Up to date', lu: 1796119203 } } } }, 5);
    expect(delta.delivery).toMatchObject({ payload: { kind: 'event', snapshot: false, sequence: 2, changes: [
      { value: { state: 'on', lastUpdated: '2026-12-01T10:00:02.000Z' } }, { value: { state: 'Up to date', lastUpdated: '2026-12-01T10:00:03.000Z' } },
    ] } });
    expect(JSON.stringify(delta.delivery)).not.toContain('hidden');
    expect((await event(f, s, { r: [updateId] }, 5)).delivery).toMatchObject({ payload: { sequence: 3, changes: [{ kind: 'remove', entityId: updateId }] } });
    expect((await event(f, s, { a: { [updateId]: base[updateId] } }, 5)).delivery).toMatchObject({ payload: { sequence: 4 } });
    expect((await s.run(unwatch, randomUUID(), 5)).reply).toMatchObject(refused('permission_denied'));
    f.upstream.emit(data(5, { r: [aliveId] }));
    expect((await s.run(unwatch, id, 5)).reply).toMatchObject(projection(haOps.unwatch, { closed: true }));
    expect(f.upstream.commands.at(-1)).toEqual({ id: 6, type: 'unsubscribe_events', subscription: 5 });
    f.upstream.emit(data(5, { r: [aliveId] }));
    expect(await s.session.nextEvent()).toEqual(empty);
    expect(await s.local({ action: 'poll' })).toEqual(empty);
    expect(f.upstream.authenticated()).toBe(1);
  }));

  it('admits only the isolated signer and spends one of two grant-eligible writes even on replay and reconnect', async () => within(async (f) => {
    const s = f.create();
    const first = randomUUID();
    const second = randomUUID();
    s.allow(on, first, null);
    const sending = { action: 'send', request: on, command: first, subscription: null };
    expect(await s.local(sending, f.wrong)).toEqual(noDelivery);
    expect(await s.reporter(sending, () => Promise.resolve({}))).toEqual(noDelivery);
    expect(await s.session.step()).toEqual(empty);
    expect(f.upstream.connections()).toBe(0);
    expect((await s.send(on, first)).reply).toMatchObject(projection(haOps.on, { accepted: true }));
    expect((await s.send(off, second)).reply).toMatchObject(refused('approval_required'));
    expect((await s.send(on, first)).reply).toMatchObject(projection(haOps.on, { accepted: true }));
    expect((await s.send(off, first)).reply).toMatchObject(refused('replay_conflict'));
    s.session.close();
    const other = f.create();
    expect((await other.send(on, first)).reply).toMatchObject(refused('approval_required'));
    expect((await other.send(off, second)).reply).toMatchObject(refused('approval_required'));
    expect(await other.local({ action: 'poll' }, f.wrong)).toEqual(noDelivery);
    expect(f.upstream.commands).toEqual([{ id: 1, ...providers[haOps.on].command }]);
    expect(f.upstream.effects()).toEqual(['on']);
    expect(f.gates.eligibleWrites).toEqual([haOps.on, haOps.off, haOps.on, haOps.off]);
    expect(f.upstream.state()).toBe('on');
    expect(f.upstream.authenticated()).toBe(1);
  }));

  it('records an uncertain fixture write when the socket cuts after effect and never retries or reads via fallback', async () => within(async (f) => {
    const s = f.create();
    const command = randomUUID();
    s.allow(on, command, null);
    f.upstream.replyWith((_, ws) => { ws.terminate(); });
    expect((await s.send(on, command)).observed).toEqual(closed('uncertain_outcome'));
    expect(f.gates.completed.get(command)).toEqual(fault('uncertain_outcome'));
    expect((await f.create().send(on, command)).reply).toMatchObject(refused('approval_required'));
    expect(f.upstream.effects()).toEqual(['on']);
    expect(s.fallback).not.toHaveBeenCalled();
  }));

  it('refuses raw/auth input, foreign host, wrong subscription, and ungranted scheduled reads before egress', async () => within(async (f) => {
    const s = f.create();
    const command = randomUUID();
    for (const request of [{ type: 'auth' }, { type: 'get_states' }, { ...watch, input: { host, view: 'checkin', ids: [] } }, { ...on, mode: 'auto' },
      { ...config, input: { endpoint: '/' } }, new Uint8Array([0])]) {
      expect(await s.local({ action: 'send', command, subscription: null, request })).toEqual(noDelivery);
    }
    expect(await s.local({ action: 'send', command, subscription: null, request: watch })).toEqual(noDelivery);
    expect((await s.send(config)).reply).toMatchObject(refused('permission_denied'));
    expect((await s.run({ ...watch, input: { ...watch.input, host: 'node-hub' } }, randomUUID())).reply).toMatchObject(refused('permission_denied'));
    expect((await s.run(entities)).reply).toMatchObject(refused('permission_denied'));
    expect((await s.run(unwatch, randomUUID())).reply).toMatchObject(refused('permission_denied'));
    expect(f.upstream.connections()).toBe(0);
  }));

  it.each(['name', 'address', 'spki', 'ca', 'port'] as const)('does not send credentials or fall back on a wrong %s pin', async (field) => within(async (f) => {
    const trap = await loopback();
    try {
      const substitute = { name: 'wrong.test', address: '127.0.0.2', spki: trap.peer.spki, ca: trap.peer.ca, port: trap.peer.port }[field];
      const s = f.create({ peer: { ...f.upstream.peer, [field]: substitute } });
      await s.run(config);
      expect(f.upstream.authenticated()).toBe(0);
      expect(f.upstream.commands).toEqual([]);
      expect(trap.authenticated()).toBe(0);
      expect(s.fallback).not.toHaveBeenCalled();
    } finally { await trap.close(); }
  }));

  it('does not treat rejected HA auth or a provider error message as data', async () => within(async (f) => {
    f.upstream.denyAuth();
    const s = f.create();
    expect((await s.run(config)).observed).toEqual(closed('upstream_auth'));
    expect(f.upstream.commands).toEqual([]);
    expect(s.fallback).not.toHaveBeenCalled();
  }));

  it('closes before one separately granted exact replacement snapshot and never revives old events', async () => within(async (f) => {
    const s = f.create();
    const id = randomUUID();
    await s.run(watch, id);
    expect((await event(f, s, { a: base })).delivery).toMatchObject({ payload: { kind: 'event', sequence: 1 } });
    s.allowFallback();
    s.rest.mockImplementationOnce(({ ids, binding }, { deadline }) => {
      expect(f.gates.invalidDelivery.has(binding.session)).toBe(true);
      expect(ids).toEqual([aliveId, updateId]);
      expect(deadline).toBe(clockStart + 10_000);
      return Promise.resolve([{ entityId: aliveId, missing: true }, { entityId: updateId, state: 'Up to date', lastUpdated: ts, attrs: {} }]);
    });
    f.upstream.cut();
    expect(await s.session.nextEvent()).toMatchObject({ ...closed('upstream_unavailable'), snapshot: { kind: 'rest_exact_snapshot', states: [
      { entityId: aliveId, missing: true }, { entityId: updateId, state: 'Up to date' },
    ] } });
    expect(await s.session.nextEvent()).toEqual(closed('upstream_unavailable'));
    expect(s.fallback).toHaveBeenCalledTimes(1);
    expect(await s.local({ action: 'poll' })).toEqual(noDelivery);
  }));

  it.each(['gap', 'frame count', 'byte count'] as const)('closes WSS and discards queued events on relay %s', async (limit) => within(async (f) => {
    const s = f.create();
    const subscription = randomUUID();
    await s.run(watch, subscription);
    f.upstream.emit(data(1, { a: base }));
    expect(await s.session.nextEvent()).toEqual({ status: 'processed' });
    expect(await s.local({ action: 'poll' }, f.wrong)).toEqual(noDelivery);
    const stale = value(await f.agentRelay.pollFrame(s.binding.session));
    expect(stale.status).toBe('frame');
    const opaqueFrame = (sequence: number, size: number) => {
      const header: V7SessionHeader = { binding: s.binding, direction: 'agent', sequence, command: randomUUID(), subscription: null };
      const draft = { format: 7 as const, header, nonce: opaque(12), enc: opaque(65), wrappedKey: opaque(48), ciphertext: opaque(size) };
      return { ...draft, signature: signature(f.agent.signer.privateKey, v7SessionSignBytes(draft)) };
    };
    if (limit === 'frame count') {
      for (let sequence = 2; sequence <= v7SessionLimits.frames; sequence++) {
        const frame = opaqueFrame(sequence, 17);
        expect(value(await f.agentRelay.sendFrame(s.binding.session, frame)).status).toBe('queued');
      }
    }
    if (limit === 'byte count') expect(value(await f.agentRelay.sendFrame(s.binding.session, opaqueFrame(2, 45 * 1024))).status).toBe('queued');
    const overflow = limit === 'byte count' ? opaqueFrame(3, 5 * 1024) : opaqueFrame(limit === 'gap' ? 3 : 65, 17);
    expect(value(await f.agentRelay.sendFrame(s.binding.session, overflow)).status).toBe('resubscribe_required');
    if (limit === 'gap') {
      s.allowFallback();
      s.rest.mockResolvedValue([{ entityId: aliveId, missing: true }, { entityId: updateId, missing: true }]);
    }
    const stopped = await s.session.step();
    expect(stopped).toMatchObject(closed('resubscribe_required'));
    if (limit === 'gap') expect(stopped).toHaveProperty('snapshot.kind', 'rest_exact_snapshot');
    else expect(stopped).not.toHaveProperty('snapshot');
    expect(await s.local({ action: 'poll' })).toEqual(noDelivery);
    expect(value(await f.agentRelay.pollFrame(s.binding.session)).status).toBe('resubscribe_required');
    expect(f.upstream.commands.map(({ type }) => type)).toEqual(['subscribe_entities']);
  }));

  it.each(['authority_revoked', 'authority_expired', 'permission_denied', 'unknown policy', 'clock rollback'] as const)(
    'drops pending output and closes on %s', async (loss) => within(async (f) => {
      const s = f.create({ ttl: 30_000 });
      await s.run(watch, randomUUID());
      f.upstream.emit(data(1, { a: base }));
      expect(await s.session.nextEvent()).toEqual({ status: 'processed' });
      if (loss === 'authority_expired') f.tick(30_000);
      else if (loss === 'clock rollback') f.tick(-1);
      else f.gates.set(loss);
      if (loss === 'authority_revoked') expect(f.gates.invalidDelivery.has(s.binding.session)).toBe(true);
      expect(await s.local({ action: 'poll' })).toEqual(noDelivery);
      const code = loss === 'clock rollback' ? 'authority_expired' : loss === 'unknown policy' ? 'permission_denied' : loss;
      expect(await s.session.nextEvent()).toEqual(closed(code));
      expect(s.fallback).not.toHaveBeenCalled();
      expect(f.upstream.commands).toHaveLength(1);
    }));

  it.each([
    { a: { 'light.not_granted': base[aliveId] } }, { a: { [aliveId]: base[aliveId] }, r: [aliveId] }, { c: {} },
    { a: { [aliveId]: { ...base[aliveId], s: 'arbitrary text' } } }, { a: { [aliveId]: { ...base[aliveId], lc: -1 } } },
  ])('refuses malformed or unscoped initial HA stream data (%j) without REST fallback', async (delta) => within(async (f) => {
    const s = f.create();
    await s.run(watch, randomUUID());
    expect(await event(f, s, delta)).toEqual({ outcome: closed('upstream_invalid'), delivery: noDelivery });
    expect(s.fallback).not.toHaveBeenCalled();
  }));

  it.each([
    { a: { [aliveId]: base[aliveId] } }, { c: { [updateId]: { '+': { s: 'Problem' } } } }, { r: [updateId] },
    { c: { [aliveId]: { '+': { a: { mode: 'full' } }, '-': { a: ['mode'] } } } }, { c: { [aliveId]: {} } },
  ])('closes when a delta has no unambiguous exact baseline (%j)', async (delta) => within(async (f) => {
    const s = f.create();
    await s.run(watch, randomUUID());
    await event(f, s, { a: { [aliveId]: base[aliveId] } });
    expect(await event(f, s, delta)).toEqual({ outcome: closed('upstream_invalid'), delivery: noDelivery });
    expect(s.fallback).not.toHaveBeenCalled();
  }));

  it('updates projected attributes without inventing timestamps, then discards a wrong upstream subscription ID', async () => within(async (f) => {
    const s = f.create();
    await s.run(watch, randomUUID());
    await event(f, s, { a: base });
    expect((await event(f, s, { c: { [aliveId]: { '-': { a: ['mode', 'received_at'] } } } })).delivery).toMatchObject({ payload: { sequence: 2,
      changes: [{ value: { state: 'off', lastUpdated: ts, attrs: {} } }] } });
    expect(await event(f, s, { a: {} }, 12)).toEqual({ outcome: closed('upstream_invalid'), delivery: noDelivery });
    expect(s.fallback).not.toHaveBeenCalled();
  }));

  it.each(['ok', 'wrong host', 'wrong origin', 'wrong prefix', 'wrong tag', 'query', 'unknown state'] as const)(
    'projects separately scoped source target attributes only on the exact release origin (%s)', async (example) => within(async (f) => {
      const source = 'node-hub';
      const s = f.create({ host: source, target: true });
      await s.run({ ...watch, input: { ...watch.input, host: source } }, randomUUID());
      const id = 'sensor.fleet_t3_code_target_version';
      const url = { 'wrong origin': 'https://other.invalid/example/releases/tag/v1', 'wrong prefix': 'https://releases.invalid/unrelated/v1',
        'wrong tag': 'https://releases.invalid/example/releases/tag/v1/extra', query: 'https://releases.invalid/example/releases/tag/v1?a=b' };
      const sourceUrl = example in url ? z.record(z.string(), z.string()).parse(url)[example] : 'https://releases.invalid/example/releases/tag/v1';
      const first = { s: example === 'unknown state' ? 'unknown' : 'v1', lc: 1796119201, a: {
        source: sourceUrl, host: example === 'wrong host' ? host : source, received_at: ts, published_at: ts, read_at: ts, ignored: 'untrusted',
      } };
      const reply = await event(f, s, { a: { [id]: first } });
      if (example === 'ok') {
        expect(reply.delivery).toMatchObject({ payload: { changes: [{ value: { entityId: id, attrs: { source: sourceUrl, host: source,
          received_at: ts, published_at: ts, read_at: ts } } }] } });
        expect((await event(f, s, { c: { [id]: { '-': { a: ['read_at', 'published_at'] } } } })).delivery).toMatchObject({ payload: { sequence: 2 } });
      } else expect(reply.outcome).toEqual(closed('upstream_invalid'));
      expect(s.fallback).not.toHaveBeenCalled();
    }));

  it.each([
    { reply: { version: '2025.9.4', components: ['mqtt'] }, request: config, code: 'unsupported_ha_version' },
    { reply: { version: '2026.1.0', components: [] }, request: config, code: 'mqtt_unavailable' },
    { reply: { notify: {} }, request: services, code: 'mqtt_publish_missing' },
  ])('returns a fixed semantic preflight failure (%s)', async ({ reply, request, code }) => within(async (f) => {
    const s = f.create();
    f.upstream.replyWith(({ id }, ws) => { ws.send(JSON.stringify(packet(id, reply))); });
    expect((await s.run(request)).reply).toMatchObject(refused(code));
    expect(f.upstream.commands).toHaveLength(1);
  }));

  it('accepts MQTT without notify and projects an absent registry device without leaking aggregate content', async () => within(async (f) => {
    const owner = 'node-portable';
    const s = f.create({ host: owner, inventory: [] });
    f.upstream.replyWith((entry, ws) => { ws.send(JSON.stringify(packet(entry.id, entry.type === 'get_services' ? { mqtt: { publish: {} } } : []))); });
    expect((await s.run(services)).reply).toMatchObject(projection(haOps.services, { mqttPublish: true, notifyPresent: false }));
    expect((await s.run({ ...devices, input: { host: owner } })).reply).toMatchObject(projection(haOps.devices, { host: owner, present: false }));
    const result = await s.run({ ...entities, input: { host: owner } });
    expect(result.reply).toMatchObject(projection(haOps.entities, { host: owner, inventoryKeys: [], nonFixedCount: 0 }));
    expect(JSON.stringify(result.reply)).not.toContain('unclean_boot_notified');
  }));

  it.each(['duplicate entity', 'foreign inventory', 'unlisted inventory', 'duplicate device', 'two matching devices'] as const)(
    'fails closed on a malformed bounded registry (%s)', async (example) => within(async (f) => {
      const s = f.create();
      const expected = 'sensor.node_exec_t3_code_server_version';
      const row = { entity_id: expected, device_id: 'device', unique_id: 'fleet_node_exec_inv_t3_code_server', platform: 'mqtt' };
      const device = { id: 'device', identifiers: [['mqtt', 'fleet_node-exec']] };
      f.upstream.replyWith((entry, ws) => {
        const deviceRows = example === 'duplicate device' ? [{ id: 'dup', identifiers: [] }, { id: 'dup', identifiers: [] }]
          : example === 'two matching devices' ? [device, { ...device, id: 'duplicate' }] : [device];
        const rows = example === 'duplicate entity' ? [row, row] : example === 'foreign inventory' ? [{ ...row, device_id: 'foreign' }]
          : [{ ...row, entity_id: 'sensor.node_exec_unlisted_version' }];
        ws.send(JSON.stringify(packet(entry.id, entry.type.includes('device_registry') ? deviceRows : rows)));
      });
      const established = await s.run(devices);
      if (example.endsWith('device') || example.endsWith('devices')) expect(established.observed).toEqual(closed('upstream_invalid'));
      else expect((await s.run(entities)).observed).toEqual(closed('upstream_invalid'));
    }));

  it.each(['duplicate JSON key', 'depth', 'non-finite', 'invalid UTF-8', 'binary', 'wrong ID', 'invalid result', 'unmatched event'] as const)(
    'rejects malformed or unordered HA frames (%s)', async (example) => within(async (f) => {
      const s = f.create();
      f.upstream.replyWith(({ id }, ws) => {
        const cases = { 'duplicate JSON key': `{"id":${id},"type":"result","success":true,"result":{"a":1,"\\u0061":2}}`,
          depth: `[${'['.repeat(16)}0${']'.repeat(16)}]`, 'non-finite': `{"id":${id},"type":"result","success":true,"result":1e999}`,
          'invalid UTF-8': '', binary: '', 'wrong ID': JSON.stringify(packet(id + 1, {})), 'invalid result': JSON.stringify({ type: 'result', id, success: 1 }),
          'unmatched event': JSON.stringify(data(id, { a: base })) };
        if (example === 'binary') ws.send(Buffer.from('test'));
        else if (example === 'invalid UTF-8') ws.send(Buffer.from([0xff]), { binary: false });
        else ws.send(cases[example]);
      });
      const { observed } = await s.run(config);
      expect(observed).toEqual(closed(example === 'invalid UTF-8' ? 'upstream_unavailable' : 'upstream_invalid'));
      expect(s.fallback).not.toHaveBeenCalled();
    }));

  it('does not expose provider rejection detail and cannot exceed its command budget', async () => within(async (f) => {
    const s = f.create();
    f.upstream.replyWith(({ id }, ws) => { ws.send(JSON.stringify({ type: 'result', id, success: false, error: { code: 'unknown_command', message: f.upstream.credential() } })); });
    const refusal = await s.run(config);
    expect(refusal.reply).toMatchObject(refused('upstream_rejected'));
    expect(JSON.stringify(refusal.reply)).not.toContain(f.upstream.credential());
    for (let n = 1; n < 32; n++) expect((await s.send(config)).reply).toMatchObject(refused('permission_denied'));
    expect((await s.run(config)).reply).toMatchObject(refused('quota_exhausted'));
    expect(f.upstream.commands).toHaveLength(1);
  }));

});


const ready = { kind: 'reply', result: { ok: true, projection: { op: haOps.watch, value: { subscribed: true } } } } as const;
const pollDelivery = (frame: V7SessionFrame) => ({ status: 'frame' as const, format: 7 as const, session: frame.header.binding.session,
  direction: frame.header.direction, sequence: frame.header.sequence, digest: sha(v7SessionSignBytes(frame)), delivery: opaque(), frame });
const acked: Parameters<typeof haFrameLane>[2]['ackFrame'] = (_, ack) => Promise.resolve(ok({ ...ack, status: 'acked' }));
const silent: Parameters<typeof haFrameLane>[2] = {
  sendFrame: () => Promise.resolve(ok({ format: 7, status: 'resubscribe_required' })),
  pollFrame: () => Promise.resolve(ok({ format: 7, status: 'empty' })), ackFrame: acked,
};
const unrestricted = () => true;
const eventBody = (sequence: number, snapshot: boolean): HaPayload => ({ kind: 'event', sequence, snapshot, changes: [] });

describe('HA authenticated endpoint boundaries', () => {
  it('authenticates before accepting a duplicate and refuses context, digest and ACK substitutions', async () => within(async (f) => {
    const s = f.create();
    const command = randomUUID();
    const subscription = randomUUID();
    const frame = await s.inject('executor', 1, eventBody(1, true), command, subscription);
    const delivery = pollDelivery(frame);
    let input: unknown = delivery;
    let acknowledgment: Parameters<typeof haFrameLane>[2]['ackFrame'] = acked;
    const relay = { ...silent, pollFrame: () => Promise.resolve(ok(input)), ackFrame: (id: string, ack: Parameters<typeof acked>[1]) => acknowledgment(id, ack) };
    const lane = () => haFrameLane(s.binding, 'agent', relay, f.agentCodec);
    const reader = lane();
    expect(await reader.poll(unrestricted)).toMatchObject({ status: 'message' });
    expect(await reader.poll(unrestricted)).toEqual(empty);
    input = { ...delivery, frame: { ...frame, signature: opaque(64) } };
    expect(await reader.poll(unrestricted)).toEqual({ status: 'terminal' });
    input = { ...delivery, digest: opaque() };
    expect(await lane().poll(unrestricted)).toEqual({ status: 'terminal' });
    input = pollDelivery(await s.inject('agent', 1, { kind: 'request', request: config }));
    expect(await lane().poll(unrestricted)).toEqual({ status: 'terminal' });
    input = pollDelivery(await f.create().inject('executor', 1, eventBody(1, true), command, subscription));
    expect(await lane().poll(unrestricted)).toEqual({ status: 'terminal' });
    input = pollDelivery(await s.inject('executor', 2, eventBody(1, true), command, subscription));
    expect(await lane().poll(unrestricted)).toEqual({ status: 'terminal' });
    input = { format: 7, status: 'resubscribe_required' };
    expect(await lane().poll(unrestricted)).toEqual({ status: 'resubscribe_required' });
    input = { ...delivery, disclosed: 'not part of the transport' };
    expect(await lane().poll(unrestricted)).toEqual({ status: 'terminal' });
    input = delivery;
    acknowledgment = (_, ack) => Promise.resolve(ok({ ...ack, delivery: opaque(), status: 'acked' }));
    expect(await lane().poll(unrestricted)).toEqual({ status: 'terminal' });
    acknowledgment = () => Promise.resolve(ok({ format: 7, status: 'resubscribe_required' }));
    expect(await lane().poll(unrestricted)).toEqual({ status: 'resubscribe_required' });
    acknowledgment = (_, ack) => Promise.resolve(ok({ ...ack, status: 'acked' }));
    let checks = 0;
    expect(await lane().poll(() => ++checks < 3)).toEqual({ status: 'terminal' });
    expect(await lane().send(command, subscription, { kind: 'request', request: watch }, () => false)).toBe('refused');
    expect(await lane().send(command, subscription, { kind: 'request', request: watch }, unrestricted)).toBe('resubscribe_required');
  }));

  it('rejects legacy and mismatched inner messages even with valid signed Z9 bodies', async () => within(async (f) => {
    const s = f.create();
    const command = randomUUID();
    const subscription = randomUUID();
    await expect(s.inject('agent', 1, ready, command, subscription)).rejects.toThrow('Invalid HA message direction or context');
    await expect(s.inject('executor', 1, eventBody(1, true), command)).rejects.toThrow('Invalid HA message direction or context');
    const material = crypto(f.executor, f.agent);
    const header: V7SessionHeader = { binding: s.binding, direction: 'executor', sequence: 1, command, subscription };
    const context = v7SessionSealContext(header);
    const info = v7CanonicalBytes(['ztab/v7', 'ha.wss.v1', header.binding.tenant, context.recipient]);
    const raw = async (json: unknown, serviceInfo = info) => {
      const sealed = { ...await material.seal({ ...context, info: serviceInfo }, v7CanonicalBytes(json)), header, format: 7 as const };
      return { ...sealed, signature: signature(f.executor.signer.privateKey, v7SessionSignBytes(sealed)) };
    };
    const event = { domain: 'ha.wss.v1', command, subscription, payload: eventBody(1, true) };
    for (const body of [ { ...event, command: randomUUID() }, { ...event, subscription: null }, { ...event, domain: 'legacy' },
      { ...event, payload: { kind: 'event', text: 'not HA' } }, { ...event, payload: { kind: 'request', request: watch } } ]) {
      expect(await f.agentCodec.open(await raw(body))).toBeUndefined();
    }
    await expect(f.agentCodec.open(await raw(event, context.info))).rejects.toThrow();
  }));

  it.each(['orphan reply', 'orphan event', 'stream gap', 'retired event', 'wrong reply', 'relay denies send', 'relay denies poll'] as const)(
    'keeps local output bound to the admitting call and owner (%s)', async (variant) => within(async (f) => {
      let polled: unknown = { status: 'empty', format: 7 };
      const relay: Parameters<typeof haFrameLane>[2] = {
        ...silent,
        pollFrame: () => Promise.resolve(ok(polled)),
        sendFrame: (_, frame) => {
          const { format, session, direction, sequence, digest } = v7SessionReceipt(pollDelivery(frame));
          return Promise.resolve(ok(variant === 'relay denies send' ? {} : { format, session, direction, sequence, digest, status: 'queued' }));
        },
      };
      const s = f.create({ reporterPorts: { relay } });
      const sign = (action: unknown) => s.local(action);
      const send = (request: HaRequest, command: string, subscription: string) => sign({ action: 'send', request, command, subscription });
      const command = randomUUID();
      const subscription = randomUUID();
      if (variant === 'relay denies send') {
        expect(await send(watch, command, subscription)).toEqual({ status: 'resubscribe_required' });
        return;
      }
      if (variant === 'relay denies poll') polled = { format: 7, status: 'resubscribe_required' };
      else if (variant === 'orphan event') polled = pollDelivery(await s.inject('executor', 1, eventBody(1, true), command, subscription));
      else if (variant === 'orphan reply') polled = pollDelivery(await s.inject('executor', 1, ready, command, subscription));
      else {
        expect(await send(watch, command, subscription)).toEqual({ status: 'sent' });
        const body = variant === 'wrong reply' ? { kind: 'reply', result: { ok: true, projection: { op: haOps.unwatch, value: { closed: true } } } } as const : ready;
        polled = pollDelivery(await s.inject('executor', 1, body, command, subscription));
        if (variant !== 'wrong reply') {
          expect(await sign({ action: 'poll' })).toMatchObject({ status: 'message' });
          if (variant === 'retired event') expect(await send(unwatch, randomUUID(), subscription)).toEqual({ status: 'sent' });
          polled = pollDelivery(await s.inject('executor', 2, eventBody(2, false), command, subscription));
        }
      }
      expect(await sign({ action: 'poll' })).toEqual(variant === 'retired event' ? empty : { status: 'resubscribe_required' });
    }));

  it('bounds local challenge lifetime, rejects replay and does not accept a replacement while signing', async () => within(async (f) => {
    const s = f.create({ reporterPorts: { nonce: () => 'A'.repeat(43) } });
    const call = { action: 'poll' };
    let signed = '';
    expect(await s.reporter(call, (challenge) => {
      signed = signature(f.agent.context.privateKey, challenge);
      return Promise.resolve(signed);
    })).toEqual(empty);
    expect(await s.reporter(call, () => Promise.resolve(signed))).toEqual(noDelivery);
    expect(await s.reporter(call, () => Promise.reject(new Error('Signer refused')))).toEqual(noDelivery);
    vi.useFakeTimers();
    try {
      const waiting = s.reporter(call, () => new Promise(() => {}));
      expect(await s.local(call)).toEqual(noDelivery);
      await vi.advanceTimersByTimeAsync(5_001);
      await expect(waiting).resolves.toEqual(noDelivery);
    } finally { vi.useRealTimers(); }
  }));

  it('rechecks authority after the relay ACK and never releases a result after cutover', async () => within(async (f) => {
    const relay: Parameters<typeof haFrameLane>[2] = {
      ...f.agentRelay,
      ackFrame: async (id, ack) => {
        const result = await f.agentRelay.ackFrame(id, ack);
        f.gates.set('authority_revoked');
        return result;
      },
    };
    const s = f.create({ reporterPorts: { relay } });
    expect((await s.run(config)).reply).toEqual({ status: 'resubscribe_required' });
    expect(await s.local({ action: 'poll' })).toEqual(noDelivery);
  }));
});


const withRead = (upstream: Upstream, transform: (ordinal: number, socket: Awaited<ReturnType<Ports['wss']['connect']>>['socket'],
  bound: Parameters<Awaited<ReturnType<Ports['wss']['connect']>>['socket']['receive']>[0]) => Promise<unknown>): Ports['wss'] => ({
  credential: upstream.credential,
  connect: async (peer, path, budget) => {
    const connection = await upstream.connect(peer, path, budget);
    let ordinal = 0;
    return { ...connection, socket: { ...connection.socket, receive: (bound) => transform(++ordinal, connection.socket, bound) } };
  },
});
const textPacket = (body: unknown) => ({ kind: 'text', bytes: v7CanonicalBytes(body) });
const pause = () => {
  let release = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  return { held, release };
};

describe('HA session terminal and separately scoped snapshot evidence', () => {
  it('refuses writes on a non-fixture profile and rejects an untyped reservation before egress', async () => within(async (f) => {
    const s = f.create({ peer: { ...f.upstream.peer, profile: 'ha' } });
    const brokenAuthority = { ...f.gates.ports, reserve: () => Promise.resolve({ status: 'reserved', permit: 'bad' }) };
    const t = f.create({ executorPorts: { authorization: brokenAuthority } });
    expect((await s.run(on)).reply).toMatchObject(refused('permission_denied'));
    expect((await t.run(config)).reply).toMatchObject(refused('permission_denied'));
    expect(f.upstream.connections()).toBe(0);
  }));

  it('rejects a peer substitution after TLS but before sending the executor credential', async () => within(async (f) => {
    const wss: Ports['wss'] = { credential: f.upstream.credential, connect: async (...args) => {
      const attempt = await f.upstream.connect(...args);
      return { ...attempt, peer: { ...f.upstream.peer, spki: opaque() } };
    } };
    const s = f.create({ executorPorts: { wss } });
    expect((await s.run(config)).observed).toEqual(closed('permission_denied'));
    expect(f.upstream.connections()).toBe(1);
    expect(f.upstream.authenticated()).toBe(0);
  }));

  it('stops while a connection is in flight without allowing a concurrent provider command', async () => within(async (f) => {
    const reached = pause();
    const held = pause();
    const wss: Ports['wss'] = { credential: f.upstream.credential, connect: async (...args) => {
      const prepared = await f.upstream.connect(...args);
      reached.release();
      await held.held;
      return prepared;
    } };
    const s = f.create({ executorPorts: { wss } });
    const running = s.run(config);
    await reached.held;
    try {
      expect(await s.session.step()).toEqual({ status: 'busy' });
      s.session.close();
    } finally { held.release(); }
    expect((await running).observed).toEqual(closed('resubscribe_required'));
    expect(f.upstream.authenticated()).toBe(0);
  }));

  it('checks individual permit revocation even when the session is still current', async () => within(async (f) => {
    const s = f.create({ executorPorts: { authorization: { ...f.gates.ports, valid: () => false } } });
    expect((await s.run(config)).observed).toEqual(closed('authority_revoked'));
    expect(f.upstream.connections()).toBe(0);
  }));

  it('never promotes an observed write to accepted if completion cannot be recorded', async () => within(async (f) => {
    const s = f.create({ executorPorts: { authorization: { ...f.gates.ports, complete: () => Promise.reject(new Error('Fixture fence')) } } });
    const sent = await s.run(on);
    expect(sent.observed).toEqual(closed('uncertain_outcome'));
    expect(sent.reply).toEqual(noDelivery);
    expect(f.upstream.effects()).toEqual(['on']);
    expect(s.fallback).not.toHaveBeenCalled();
  }));

  it('permits one ongoing subscription and refuses to reuse a retired logical ID', async () => within(async (f) => {
    const s = f.create();
    const id = randomUUID();
    const watching = await s.run(watch, id);
    expect((await s.run(watch, randomUUID())).reply).toMatchObject(refused('quota_exhausted'));
    expect((await s.send(watch, watching.command, id)).reply).toMatchObject(projection(haOps.watch, { subscribed: true }));
    await event(f, s, { a: base });
    await s.run(unwatch, id, 1);
    const raw = await s.inject('agent', 5, { kind: 'request', request: watch }, randomUUID(), id);
    expect(value(await f.agentRelay.sendFrame(s.binding.session, raw)).status).toBe('queued');
    expect(await s.session.step()).toEqual({ status: 'processed' });
    const sealed = value(await f.agentRelay.pollFrame(s.binding.session));
    if (sealed.status !== 'frame') throw new Error('Expected replay refusal');
    expect((await f.agentCodec.open(sealed.frame))?.payload).toMatchObject(refused('replay_conflict').payload);
    expect(f.upstream.commands.map(({ type }) => type)).toEqual(['subscribe_entities', 'unsubscribe_events']);
  }));

  it.each(['snapshot timeout', 'overflow', 'missing separate grant', 'foreign selector', 'late REST', 'grant revoked', 'normal stream limit', 'packet type'] as const)(
    'enforces the read-only one-pass fallback boundary (%s)', async (variant) => within(async (f) => {
      let grant = true;
      const wss = withRead(f.upstream, (n, socket, bound) => {
        if (n !== 4) return socket.receive(bound);
        if (variant === 'overflow') return Promise.resolve({ kind: 'overflow' });
        if (variant === 'packet type') return Promise.resolve(textPacket(packet(1, null)));
        if (variant === 'normal stream limit') return socket.receive(bound);
        if (variant === 'snapshot timeout') { f.tick(5_001); return Promise.resolve({ kind: 'timeout' }); }
        if (variant === 'grant revoked') grant = false;
        return Promise.resolve({ kind: 'closed' });
      });
      const authorization = { ...f.gates.ports, valid: (...args: Parameters<Ports['authorization']['valid']>) => grant && f.gates.ports.valid(...args) };
      const s = f.create({ executorPorts: { wss, authorization } });
      await s.run(watch, randomUUID());
      const fallbackResult = [{ entityId: variant === 'foreign selector' ? 'sensor.other_value' : aliveId, missing: true },
        { entityId: updateId, state: 'Up to date', lastUpdated: ts, attrs: {} }];
      if (variant !== 'missing separate grant') s.allowFallback();
      s.rest.mockImplementation(({ ids, binding }, { deadline }) => {
        expect(ids).toEqual([aliveId, updateId]);
        expect(f.gates.invalidDelivery.has(binding.session)).toBe(true);
        expect(deadline - clockStart).toBe(variant === 'snapshot timeout' ? 15_001 : 10_000);
        if (variant === 'late REST') f.tick(10_001);
        return Promise.resolve(fallbackResult);
      });
      if (variant === 'normal stream limit') {
        await event(f, s, { a: base });
        f.tick(30_000);
      }
      const result = await s.session.nextEvent();
      expect(result.status).toBe('closed');
      if (variant === 'snapshot timeout' || variant === 'overflow') expect(result).toHaveProperty('snapshot.kind', 'rest_exact_snapshot');
      else expect(result).not.toHaveProperty('snapshot');
      const requested = !['grant revoked', 'normal stream limit', 'packet type'].includes(variant);
      expect(s.fallback).toHaveBeenCalledTimes(requested ? 1 : 0);
      expect(s.rest).toHaveBeenCalledTimes(requested && variant !== 'missing separate grant' ? 1 : 0);
      expect(await s.local({ action: 'poll' })).toEqual(noDelivery);
    }));

  it.each(['read bound', 'reply bound', 'event bound', 'late frame', 'ack shape', 'tainted value'] as const)(
    'closes instead of trusting oversized or contaminated provider data (%s)', async (variant) => within(async (f) => {
      const source = 'node-hub';
      const streaming = ['reply bound', 'event bound', 'tainted value'].includes(variant);
      const wss = withRead(f.upstream, (n, socket, bound) => {
        if (n === 3 && !streaming) {
          if (variant === 'late frame') { f.tick(10_001); return Promise.resolve(textPacket(packet(1, {}))); }
          if (variant === 'read bound') return Promise.resolve(textPacket(packet(1, 'X'.repeat(257 * 1024))));
          return Promise.resolve(textPacket(packet(1, { shouldBe: 'null' })));
        }
        if (n === 4 && streaming) {
          if (variant === 'reply bound') return Promise.resolve(textPacket(packet(2, 'X'.repeat(1024))));
          if (variant === 'event bound') return Promise.resolve(textPacket(data(1, { a: { info: 'X'.repeat(33 * 1024) } })));
          return Promise.resolve(textPacket(data(1, { a: { 'sensor.fleet_t3_code_target_version': { s: f.upstream.credential(), lc: 1796119201,
            a: { source: 'https://releases.invalid/example/releases/tag/v1', host: source } } } })));
        }
        return socket.receive(bound);
      });
      const s = f.create({ host: source, target: true, executorPorts: { wss } });
      const sub = randomUUID();
      const scoped = { ...watch, input: { ...watch.input, host: source } } as const;
      if (streaming) await s.run(scoped, sub);
      const result = variant === 'tainted value' ? await s.session.nextEvent() : variant === 'reply bound' ? (await s.run(unwatch, sub, 1)).observed
        : (await s.run(variant === 'ack shape' ? scoped : config, variant === 'ack shape' ? sub : null)).observed;
      const code = variant === 'late frame' ? 'deadline_exceeded' : variant === 'ack shape' || variant === 'tainted value' ? 'upstream_invalid' : 'upstream_too_large';
      expect(result).toEqual(closed(code));
    }));

  it('closes an idle socket at the watch deadline without opening a REST workflow', async () => within(async (f) => {
    vi.useFakeTimers();
    try {
      const s = f.create();
      await s.run(watch, randomUUID());
      await event(f, s, { a: base });
      await vi.advanceTimersByTimeAsync(30_001);
      expect(f.gates.invalidDelivery.has(s.binding.session)).toBe(true);
      expect(await s.session.nextEvent()).toEqual(closed('deadline_exceeded'));
      expect(s.fallback).not.toHaveBeenCalled();
    } finally { vi.useRealTimers(); }
  }));

  it('never sends when a session enters with a revoked authority signal', async () => within(async (f) => {
    f.gates.set('authority_revoked');
    const s = f.create();
    expect(f.gates.invalidDelivery.has(s.binding.session)).toBe(true);
    expect(await s.session.step()).toEqual(closed('authority_revoked'));
    expect(await s.local({ action: 'poll' })).toEqual(noDelivery);
    expect(f.upstream.connections()).toBe(0);
  }));

});
