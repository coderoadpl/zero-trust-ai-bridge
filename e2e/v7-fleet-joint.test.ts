import {
  createCipheriv, createDecipheriv, createHash, generateKeyPairSync, randomBytes, randomUUID, sign, verify, X509Certificate, type KeyObject,
} from 'node:crypto';
import { once } from 'node:events';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { request, type IncomingMessage, type ServerResponse } from 'node:http';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkServerIdentity, connect, TLSSocket, type ConnectionOptions } from 'node:tls';

import { PGlite } from '@electric-sql/pglite';
import { Hono } from 'hono';
import { describe, expect, it, vi } from 'vitest';
import WebSocket, { WebSocketServer, type RawData } from 'ws';
import { z } from 'zod';

import { openV7Approval } from '#adapters/crypto/v7-approval-seal.ts';
import { v7Digest, v7NewKey, v7PrivateKey, v7Sign, v7SignedDigest, v7Verify } from '#adapters/crypto/v7-credentials.ts';
import { createV7FleetRoster, v7FleetJournalNamespace } from '#adapters/crypto/v7-fleet-roster.ts';
import { openV7DataKey, sealV7DataKey } from '#adapters/crypto/v7-hpke.ts';
import { writeV7File } from '#adapters/crypto/v7-local-store.ts';
import { createV7ReusableJournal, type V7ReusableCheckpoint, type V7ReusableJournalPorts } from '#adapters/crypto/v7-reusable-journal.ts';
import { createV7HaFleetRest } from '#adapters/http/v7-ha-fleet-rest.ts';
import { createHaWssSession } from '#adapters/http/v7-ha-wss.ts';
import { createFleetRelayPersistence } from '#adapters/v7-store/fleet-relay.ts';
import { createFleetRelayClient } from '#core/client/v7-fleet-relay.ts';
import { createHaReporter } from '#core/client/v7-ha-reporter.ts';
import { v7AutoDeliverySchema, v7AutoGrantSchema, v7AutoReceiptSchema, v7HaAutoDeliverySchema, v7HaAutoReceiptSchema } from '#core/contract/v7-auto-read.ts';
import type { FleetRelayPin } from '#core/contract/v7-fleet-relay.ts';
import { v7FleetRosterHistorySchema } from '#core/contract/v7-fleet-roster.ts';
import { v7HaFleetSelectors as selectors, v7HaReportEffectSchema, v7HaReadEffectSchema, v7HaReadOutcomeSchema,
  v7HaRestReadEffectSchema, v7HaWriteEffectSchema, v7HaWriteOutcomeSchema } from '#core/contract/v7-ha-fleet-rest.ts';
import { haCheckinIds, haFrameCodec, haOps, haRequestSchema, haStateSchema, type HaFailure, type HaReply, type HaRequest, type HaState } from '#core/contract/v7-ha-wss.ts';
import { v7HaWriteDeliverySchema, v7HaWriteReceiptSchema } from '#core/contract/v7-live-write.ts';
import { v7ReceiptDispatchSchema } from '#core/contract/v7-mailbox.ts';
import { v7CompiledHaRead, v7EffectDeadline, v7HaFixturePeerIdentitySchema, type V7EffectDeadline } from '#core/contract/v7-scoped-read.ts';
import type { V7SessionBinding, V7SessionSealed } from '#core/contract/v7-session.ts';
import { v7Base64url, v7CanonicalBytes as wire, v7DigestSchema, v7MaxWireBytes } from '#core/contract/v7-wire.ts';
import { approvalInvalid, uncertainOutcome, type AppError } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { mountFleetRelay } from '../apps/control-plane/src/fleet-relay.ts';

import { Bridge } from './harness.ts';
import { selfSignedCertificate } from './self-signed-certificate.ts';

const start = Date.parse('2026-12-01T10:00:00.000Z');
const source = 'node-hub';
const laptop = 'node-portable' as const;
const inventory = 't3_code_server';
const releaseOrigin = 'https://github.com';
const releasePrefix = '/fixture-org/fixture-repo/releases/tag/';
const name = 'ha-z8m.test';
const address = '127.0.0.1';
const stamp = (time: number) => new Date(time).toISOString();
const opaque = () => randomBytes(32).toString('base64url');
const sha = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('base64url');
const same = (left: unknown, right: unknown) => Buffer.from(wire(left)).equals(wire(right));
const spki = (key: KeyObject) => key.export({ type: 'spki', format: 'der' });
const signBytes = (key: KeyObject, bytes: Uint8Array) => sign('sha256', bytes, { key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
const verifyBytes = (key: KeyObject, bytes: Uint8Array, proof: string) =>
  verify('sha256', bytes, { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(proof, 'base64url'));
const json = (bytes: Uint8Array): unknown => JSON.parse(Buffer.from(bytes).toString('utf8'));
const denied = () => err(approvalInvalid('Fixture authority denied'));
const uncertain = () => err(uncertainOutcome('Unconfirmed fixture effect'));
const rejectCommand = (code: HaFailure) => ({ status: 'rejected', code } as const);
const failed = (code: string) => ({ ok: false, error: { code } });
const accepted = { status: 'ok', projection: { accepted: true } } as const;
const posted = { status: 'ok', projection: { accepted: true, upstreamStatus: 200 } } as const;
const need = <T>(candidate: T | undefined): T => {
  if (candidate === undefined) throw new Error('Missing fixture value');
  return candidate;
};
const value = <T, E>(result: Result<T, E>): T => {
  if (!result.ok) throw new Error(JSON.stringify(result.error));
  return result.value;
};
const box = <T>() => {
  let release: (item: T) => void = () => {};
  const ready = new Promise<T>((resolve) => { release = resolve; });
  return { ready, release };
};
const isAborted = (signal: AbortSignal) => signal.aborted;
const beforeAbort = async <T>(task: Promise<T>, signal: AbortSignal): Promise<T | undefined> => {
  if (isAborted(signal)) return undefined;
  const stop = box<undefined>();
  const abort = () => { stop.release(undefined); };
  signal.addEventListener('abort', abort, { once: true });
  try { return await Promise.race([task, stop.ready]); }
  finally { signal.removeEventListener('abort', abort); }
};

type RestPorts = Parameters<typeof createV7HaFleetRest>[1];
type Connection = Exclude<Awaited<ReturnType<RestPorts['connectPinned']>>, string>;
type Precondition = Parameters<Connection['compareAndPost']>[1];
type WssPorts = Parameters<typeof createHaWssSession>[1];
type Effect = Parameters<WssPorts['authorization']['reserve']>[0];
type WssPeer = Parameters<WssPorts['wss']['connect']>[0];
type HaPorts = NonNullable<V7ReusableJournalPorts['ha']>;
type ReadBinding = Parameters<HaPorts['auto']['performRead']>[0];
type WriteBinding = Parameters<HaPorts['write']['performWrite']>[0];
type Coordinates = Parameters<HaPorts['write']['performWrite']>[2];
type WriteDelivery = z.infer<typeof v7HaWriteDeliverySchema>;
type AutoDelivery = z.infer<typeof v7HaAutoDeliverySchema>;
type JournalResult = Awaited<ReturnType<Extract<ReturnType<typeof createV7ReusableJournal>, { ok: true }>['value']['runWrite']>>;
const envelopeSchema = v7ReceiptDispatchSchema.shape.receipt;
type JournalOptions = Pick<V7ReusableJournalPorts, 'readLatestAuthenticated' | 'compareAndCommit'>;
type RestEffect = z.infer<typeof v7HaRestReadEffectSchema>;
type Host = (typeof selectors.hosts)[number];

const reportPayload = (host: Host, now: number) => v7HaReportEffectSchema.unwrap().shape.body.parse({
  host, mode: 'full', load_1m: 0.42, memory_used_percent: 12.5, swap_used_mb: 0, on_ac: true, battery_percent: null,
  adapter_watts: null, uptime_hours: 1.5, agent_processes: 2, last_boot_at: stamp(start - 5_400_000), last_boot_unclean: false,
  pstore_files: 0, watchdog_active: true, details: { last_boot_unclean: 'fixture clean boot', pstore_files: {}, watchdog_active: {} },
  cpu_busy_percent: 12.5, overloaded: false, overloaded_minutes_24h: 0, disk_free_gb: 123.4, disk_used_percent: 25,
  disk_fill_gb_per_day: 0, disk_full_in_days: null, inventory: { read_at: stamp(now), components: {
    [inventory]: { label: 'T3 Code server', version: '1.2.3', kind: 't3' },
  } }, announce: true, removed: ['obsolete_tool'], ...(host === source ? {
    t3_target: { version: '1.2.3', read_at: stamp(now), published_at: stamp(start - 3_600_000), source: `${releaseOrigin}${releasePrefix}v1.2.3` },
  } : {}),
});
const slug = (host: Host) => host.replaceAll('-', '_');
const deviceId = (host: Host) => `fixture-device-${slug(host)}`;
const stateIds = (host: Host) => [...selectors.fixedIds(host), selectors.inventoryId(host, inventory)];
const target = (host: Host) => host === source;
const registry = selectors.hosts.flatMap((host) => stateIds(host).map((id) => ({
  entity_id: id, device_id: deviceId(host), platform: 'mqtt', unique_id: id === selectors.inventoryId(host, inventory)
    ? `fleet_${slug(host)}_inv_${inventory}` : `fleet_${id.split('.')[1] ?? ''}`,
})));
const wsCommand = z.union([
  z.strictObject({ id: z.int().positive(), type: z.enum(['get_config', 'get_services', 'config/device_registry/list', 'config/entity_registry/list']) }),
  z.strictObject({ id: z.int().positive(), type: z.literal('subscribe_entities'), entity_ids: z.array(z.string()).min(2).max(3) }),
  z.strictObject({ id: z.int().positive(), type: z.literal('unsubscribe_events'), subscription: z.int().positive() }),
  z.strictObject({ id: z.int().positive(), type: z.literal('call_service'), domain: z.literal('input_boolean'), service: z.enum(['turn_on', 'turn_off']),
    target: z.strictObject({ entity_id: z.literal('input_boolean.ztab_z8m_canary') }), service_data: z.strictObject({}) }),
]);
const authBody = z.strictObject({ type: z.literal('auth'), access_token: z.string() });
const rawBytes = (raw: RawData) => Buffer.isBuffer(raw) ? raw : Array.isArray(raw) ? Buffer.concat(raw) : Buffer.from(raw);
const withId = (id: number, result: unknown) => ({ type: 'result', id, success: true, result });
const event = (id: number, body: unknown) => ({ type: 'event', id, event: body });
const routePin = ({ host, agent, webhook }: { host: Host; agent: string; webhook: string }) => sha(wire({ host, agent, webhook }));

const httpExchange = (socket: TLSSocket, peer: z.infer<typeof v7HaFixturePeerIdentitySchema>,
  options: Parameters<Connection['read']>[0] | Parameters<Connection['compareAndPost']>[0], signal: AbortSignal) =>
  new Promise<unknown>((resolve, reject) => {
    const get = options.method === 'GET';
    const req = request({ hostname: peer.name, port: peer.port, method: options.method, path: options.path, signal,
      createConnection: () => socket, headers: { accept: options.accept, 'accept-encoding': options.encoding,
        ...(get ? { authorization: options.authorization } : { 'content-type': options.contentType, 'content-length': options.body.byteLength }) } }, (res) => {
      const chunks: Buffer[] = [];
      let bytes = 0;
      res.on('data', (chunk: Buffer) => {
        bytes += chunk.byteLength;
        if (bytes > options.responseLimit) { resolve({ kind: 'too-large' }); res.destroy(); }
        else chunks.push(chunk);
      });
      res.once('end', () => { resolve({ kind: 'http', status: res.statusCode, body: Buffer.concat(chunks),
        encoding: res.headers['content-encoding'] === undefined ? 'identity' : 'other' }); });
      res.once('error', reject);
    });
    req.once('error', reject);
    req.end(get ? undefined : options.body);
  });

const startProvider = async (now: () => number, routes: { host: Host; agent: string; webhook: string }[]) => {
  const cert = selfSignedCertificate(name);
  const pin = sha(spki(new X509Certificate(cert.cert).publicKey));
  const ca = sha(Buffer.from(cert.cert));
  const bearer = opaque();
  const guards = new Map<number, Precondition>();
  const readPaths: string[] = [];
  const postPaths: string[] = [];
  const reports: { host: Host; receivedAt: string; delivery: { topic: string; retain: boolean }[] }[] = [];
  const canaries: ('on' | 'off')[] = [];
  const commands: z.infer<typeof wsCommand>[] = [];
  const faults: string[] = [];
  const last = new Map<Host, { at: number; target: ReturnType<typeof reportPayload>['t3_target'] }>();
  const subscriptions = new Map<WebSocket, { id: number; host: Host; ids: string[] }>();
  const controls = { cutCanary: false, cutBeforeDelta: false, ignorePost: false, denyAuth: false, missing: '', mismatch: '', wrongPeer: false };
  const stateDigest = (host: Host) => v7Digest('fixture-state', { host, at: last.get(host)?.at ?? start });
  const row = (id: string) => {
    const host = id === selectors.fleetTarget ? source : need(selectors.hosts.find((h) => stateIds(h).includes(id)));
    const latest = last.get(host);
    const last_updated = stamp(latest?.at ?? start);
    const received = { received_at: last_updated, mode: 'full', ignored: bearer };
    return { entity_id: id, last_updated,
      state: id === selectors.aliveId(host) ? (latest ? 'on' : 'off') : id === selectors.updateId(host) ? (latest ? 'Up to date' : 'Waiting')
        : id === selectors.fleetTarget ? '1.2.3' : id.startsWith('binary_sensor.') ? 'off' : '0',
      attributes: id === selectors.aliveId(host) ? received : id === selectors.fleetTarget ? {
        host: source, received_at: last_updated, read_at: latest?.target?.read_at ?? stamp(start),
        published_at: latest?.target?.published_at ?? stamp(start), source: `${releaseOrigin}${releasePrefix}v1.2.3`,
      } : {} };
  };
  const emit = (ws: WebSocket, body: unknown) => { ws.send(wire(body), { binary: false }); };
  const publish = (payload: ReturnType<typeof reportPayload>) => {
    const { host } = payload;
    last.set(host, { at: now(), target: payload.t3_target });
    const discovery = `homeassistant/device/fleet_${host}/config`;
    reports.push({ host, receivedAt: stamp(now()), delivery: [
      ...(payload.announce ? [{ topic: discovery, retain: true }] : []),
      ...payload.removed.map((key) => ({ topic: `fleet/${host}/remove/${key}`, retain: true })),
      { topic: `fleet/${host}/state`, retain: false }, ...(payload.t3_target ? [{ topic: `fleet/${host}/t3_target`, retain: true }] : []),
    ] });
    for (const [ws, sub] of subscriptions) {
      if (sub.host !== host) continue;
      if (controls.cutBeforeDelta) { ws.terminate(); continue; }
      emit(ws, event(sub.id, { c: Object.fromEntries(sub.ids.map((id) => {
        const entry = row(id);
        return [id, { '+': { s: entry.state, lc: now() / 1000, a: entry.attributes } }];
      })) }));
    }
  };
  const post = (req: IncomingMessage, res: ServerResponse, route: (typeof routes)[number]) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (chunk: Buffer) => { total += chunk.byteLength; if (total > 65_536) req.destroy(); else chunks.push(chunk); });
    req.once('end', () => {
      try {
        const guard = guards.get(req.socket.remotePort ?? -1);
        const payload = v7HaReportEffectSchema.unwrap().shape.body.parse(json(Buffer.concat(chunks)));
        if (req.headers.authorization !== undefined || !same(guard ?? null, { host: route.host,
          mapping: routePin(route), stateDigest: stateDigest(route.host) }) || payload.host !== route.host) {
          faults.push('post scope'); res.writeHead(412).end(); return;
        }
        postPaths.push(`/api/webhook/${route.host}`);
        if (!controls.ignorePost) publish(payload);
        else if (controls.cutBeforeDelta) {
          for (const [ws, sub] of subscriptions) if (sub.host === payload.host) ws.terminate();
        }
        res.writeHead(200).end();
      } catch { faults.push('invalid post'); res.writeHead(400).end(); }
    });
  };
  const server = createServer({ ...cert, minVersion: 'TLSv1.3' }, (req, res) => {
    const route = routes.find(({ webhook }) => req.url === `/api/webhook/${webhook}`);
    if (req.method === 'POST' && route) { post(req, res, route); return; }
    if (req.method !== 'GET' || req.headers.authorization !== `Bearer ${bearer}` || !req.url) {
      faults.push('unexpected transport'); res.writeHead(403).end(); return;
    }
    readPaths.push(req.url);
    const ingest = routes.find(({ host }) => req.url === selectors.ingestPath(host));
    const exact = [...selectors.hosts.flatMap(stateIds), selectors.fleetTarget].find((id) => req.url === selectors.statePath(id));
    if (req.url === '/api/') { res.end(wire({ ignored: bearer })); return; }
    if (req.url === '/api/config') { res.end(wire({ version: '2026.11.1', components: ['mqtt'], ignored: bearer })); return; }
    if (req.url === '/api/services') { res.end(wire([{ domain: 'mqtt', services: { publish: {} } }])); return; }
    if (ingest) { res.end(wire({ triggers: [{ webhook_id: ingest.webhook, local_only: ingest.host !== laptop }] })); return; }
    if (exact) {
      if (exact === controls.missing) { res.writeHead(404).end(); return; }
      res.end(wire(row(exact === controls.mismatch ? selectors.updateId(source) : exact))); return;
    }
    faults.push('unexpected GET'); res.writeHead(404).end();
  });
  const hub = new WebSocketServer({ server, path: '/api/websocket', perMessageDeflate: false, maxPayload: 4096 });
  const replyTo = (ws: WebSocket, command: z.infer<typeof wsCommand>) => {
    const { type, id } = command;
    switch (type) {
      case 'get_config': emit(ws, withId(id, { version: '2026.11.1', components: ['mqtt'], ignored: bearer })); break;
      case 'get_services': emit(ws, withId(id, { mqtt: { publish: {} } })); break;
      case 'config/device_registry/list': emit(ws, withId(id, selectors.hosts.map((host) => ({ id: deviceId(host), identifiers: [['mqtt', `fleet_${host}`]] })))); break;
      case 'config/entity_registry/list': emit(ws, withId(id, registry)); break;
      case 'subscribe_entities': {
        const host = need(selectors.hosts.find((item) => same(haCheckinIds(item, target(item)), command.entity_ids)));
        subscriptions.set(ws, { id, host, ids: command.entity_ids });
        emit(ws, withId(id, null));
        emit(ws, event(id, { a: Object.fromEntries(command.entity_ids.map((entity) => {
          const entry = row(entity);
          return [entity, { s: entry.state, a: entry.attributes, lc: Date.parse(entry.last_updated) / 1000 }];
        })) }));
        break;
      }
      case 'unsubscribe_events':
        if (subscriptions.get(ws)?.id !== command.subscription) throw new Error('Foreign subscription');
        subscriptions.delete(ws);
        emit(ws, withId(id, null));
        break;
      case 'call_service':
        canaries.push(command.service === 'turn_on' ? 'on' : 'off');
        if (controls.cutCanary) ws.terminate(); else emit(ws, withId(id, { ignored: bearer }));
        break;
    }
  };
  let authenticated = 0;
  hub.on('connection', (ws) => {
    ws.on('close', () => subscriptions.delete(ws));
    ws.on('error', () => subscriptions.delete(ws));
    let admitted = false;
    emit(ws, { type: 'auth_required' });
    ws.on('message', (raw, binary) => {
      try {
        if (binary) throw new Error('Unexpected binary command');
        const body = json(rawBytes(raw));
        if (!admitted) {
          admitted = !controls.denyAuth && authBody.parse(body).access_token === bearer;
          if (admitted) authenticated++;
          emit(ws, { type: admitted ? 'auth_ok' : 'auth_invalid' });
          return;
        }
        const command = wsCommand.parse(body);
        commands.push(command);
        replyTo(ws, command);
      } catch { faults.push('unexpected WSS frame'); ws.terminate(); }
    });
  });
  server.listen(0, address);
  await once(server, 'listening');
  const location = server.address();
  if (!location || typeof location === 'string') throw new Error('Missing TLS fixture location');
  const peer = v7HaFixturePeerIdentitySchema.parse({ name, address, port: location.port, caSha256: ca, spki: pin });
  const wssPeer: WssPeer = { name, address, port: location.port, ca, spki: pin, profile: 'fixture' };
  const tlsOptions: ConnectionOptions = { ca: cert.cert, servername: name, rejectUnauthorized: true, minVersion: 'TLSv1.3',
    checkServerIdentity: (_, presented) => checkServerIdentity(name, presented) ??
      (sha(spki(new X509Certificate(presented.raw).publicKey)) === pin ? undefined : new Error('Wrong fixture SPKI')) };
  const connectPinned: RestPorts['connectPinned'] = (candidate, signal) => {
    if (!same(candidate, peer)) return Promise.resolve('wrong-peer');
    return new Promise((resolve, reject) => {
      const socket = connect({ ...tlsOptions, host: address, port: peer.port }, () => {
        if (!socket.authorized || socket.remoteAddress !== address) { socket.destroy(); resolve('wrong-peer'); return; }
        const port = need(socket.localPort);
        resolve({ peer, close: () => { guards.delete(port); socket.destroy(); },
          read: (options, bound) => httpExchange(socket, peer, options, bound),
          compareAndPost: (options, guard, bound) => { guards.set(port, guard); return httpExchange(socket, peer, options, bound); } });
      });
      const abort = () => { socket.destroy(new Error('Fixture dial expired')); };
      signal.addEventListener('abort', abort, { once: true });
      socket.once('close', () => { signal.removeEventListener('abort', abort); });
      socket.on('error', reject);
    });
  };
  const connectWss: WssPorts['wss']['connect'] = async (candidate, path, bound) => {
    if (!same(candidate, wssPeer)) throw new Error('Wrong fixture binding');
    let tls: TLSSocket | undefined;
    const options = { ...tlsOptions, perMessageDeflate: false, followRedirects: false, maxPayload: 65_536, signal: bound.signal } as const;
    const ws = new WebSocket(`wss://${address}:${peer.port}${path}`, options);
    ws.on('upgrade', ({ socket }) => { if (socket instanceof TLSSocket) tls = socket; });
    const pending: { kind: 'text'; bytes: Buffer }[] = [];
    let bytes = 0;
    let terminal: 'overflow' | 'closed' | 'binary' | undefined;
    let wake = box<undefined>();
    const stop = (kind: NonNullable<typeof terminal>) => { terminal ??= kind; pending.length = 0; bytes = 0; wake.release(undefined); };
    ws.on('error', () => { stop('closed'); });
    ws.on('close', () => { stop('closed'); });
    ws.on('message', (raw, binary) => {
      if (terminal) return;
      const frame = rawBytes(raw);
      if (binary || pending.length === 64 || bytes + frame.length > 65_536) { stop(binary ? 'binary' : 'overflow'); return; }
      pending.push({ kind: 'text', bytes: frame });
      bytes += frame.length;
      wake.release(undefined);
    });
    await once(ws, 'open');
    if (!tls?.authorized || tls.remoteAddress !== address) { ws.terminate(); throw new Error('Wrong fixture endpoint'); }
    return { peer: controls.wrongPeer ? { ...wssPeer, spki: opaque() } : wssPeer, socket: {
      send: (frame, sendBound) => new Promise<void>((resolve, reject) => {
        sendBound.signal.throwIfAborted();
        ws.send(frame, { binary: false }, (error) => { if (error) reject(error); else resolve(); });
      }),
      receive: async ({ maxBytes, signal }) => {
        if (!pending.length && !terminal) { wake = box<undefined>(); await beforeAbort(wake.ready, signal); }
        const next = pending.shift();
        if (!next) return { kind: terminal ?? 'timeout' };
        bytes -= next.bytes.length;
        return next.bytes.length <= maxBytes ? next : { kind: 'overflow' };
      },
      close: () => { ws.terminate(); },
    } };
  };
  return { peer, wssPeer, bearer, readPaths, postPaths, reports, canaries, commands, faults, controls, stateDigest,
    authenticated: () => authenticated, alive: (host: Host) => row(selectors.aliveId(host)), openSockets: () => hub.clients.size,
    canaryStateDigest: () => v7Digest('fixture-canary-state', canaries.at(-1) ?? 'off'),
    cut: () => { for (const ws of hub.clients) ws.terminate(); },
    emit: (body: unknown) => { for (const ws of hub.clients) emit(ws, body); }, connectPinned, connectWss,
    close: async () => {
      for (const ws of hub.clients) ws.terminate();
      await new Promise<void>((resolve) => { hub.close(() => { resolve(); }); });
      await new Promise<void>((resolve) => { server.close(() => { resolve(); }); });
    },
  };
};

const boundKey = (tenant: string, purpose: Parameters<typeof v7NewKey>[1]) => {
  const { pub, priv } = v7NewKey(tenant, purpose);
  return { pub, private: need(v7PrivateKey(tenant, purpose, priv, pub)) };
};
const enrollment = (tenant: string, role: 'agent' | 'executor') => {
  const agent = role === 'agent';
  const signing = boundKey(tenant, agent ? 'agent-signing' : 'executor-signing');
  const recipient = boundKey(tenant, agent ? 'agent-reply' : 'executor-recipient');
  const context = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const id = randomUUID();
  const credential = randomUUID();
  const kid = sha(spki(signing.private.publicKey));
  const pin: FleetRelayPin = { tenant, principal: id, role, signerSpki: signing.pub, recipientKid: sha(spki(recipient.private.publicKey)), inbox: opaque(), sends: [] };
  return { id, credential, signing, recipient, context, contextKid: sha(spki(context.publicKey)), kid, pin,
    roster: { id, credential, signing: signing.pub, audience: recipient.pub, namespace: randomUUID(), assurance: 'software-fixture' as const } };
};
type Device = ReturnType<typeof enrollment>;
const marker = (peer: Device): V7SessionBinding['peers'][0] => [peer.id, peer.kid, peer.pin.recipientKid];
const codec = (local: Device, remote: Device) => haFrameCodec({
  digest: sha,
  sign: (kid, bytes) => {
    if (kid !== local.kid) throw new Error('Unenrolled signer');
    return Promise.resolve(signBytes(local.signing.private.key, bytes));
  },
  verify: (kid, bytes, proof) => kid === remote.kid && verifyBytes(remote.signing.private.publicKey, bytes, proof),
  seal: async ({ aad, info, recipient }, plain) => {
    if (recipient !== remote.pin.recipientKid) throw new Error('Wrong recipient');
    const nonce = randomBytes(12);
    const key = randomBytes(32);
    try {
      const cipher = createCipheriv('aes-256-gcm', key, nonce).setAAD(aad);
      const encrypted = Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
      return { ...await sealV7DataKey(remote.recipient.private.publicKey, info, aad, key), nonce: nonce.toString('base64url'), ciphertext: encrypted.toString('base64url') };
    } finally { key.fill(0); }
  },
  open: async ({ aad, info, recipient }, sealed: V7SessionSealed) => {
    if (recipient !== local.pin.recipientKid) throw new Error('Wrong recipient');
    const key = need(await openV7DataKey(local.recipient.private, info, aad, sealed));
    try {
      const packed = Buffer.from(sealed.ciphertext, 'base64url');
      const cipher = createDecipheriv('aes-256-gcm', key, Buffer.from(sealed.nonce, 'base64url')).setAAD(aad).setAuthTag(packed.subarray(-16));
      return Buffer.concat([cipher.update(packed.subarray(0, -16)), cipher.final()]);
    } finally { key.fill(0); }
  },
});
const historySchema = v7FleetRosterHistorySchema;
const scopeSchema = historySchema.shape.issued.shape.body.shape.issuance.shape.scope;
const count = z.int().nonnegative();
const pointSchema = z.strictObject({ scope: scopeSchema, generation: count, previous: v7DigestSchema.nullable(), head: v7DigestSchema,
  floor: count, receiptSequence: count, receiptDigest: v7DigestSchema, quotaDigest: v7DigestSchema, replayDigest: v7DigestSchema,
  quotaTotals: z.array(z.strictObject({ grant: v7DigestSchema, spent: z.int().positive() })).max(64) });
const signedCheckpoint = z.strictObject({ format: z.literal(7), kind: z.literal('fleet-journal-checkpoint'), signature: v7Base64url(64),
  body: z.strictObject({ namespace: v7DigestSchema, checkpoint: pointSchema }) });
const receiptEntry = z.object({ coordinates: z.object({ grant: v7DigestSchema, job: v7DigestSchema, nonce: v7DigestSchema }),
  receipt: envelopeSchema.nullable() });
const reservations = z.object({ reservations: z.array(z.unknown()).max(64) });
const approvedOutcome = { status: 'ok', projection: { available: true, upstreamStatus: 200 } } as const;

const makeAuthority = (now: () => number) => {
  const scope = { tenant: randomUUID(), installation: randomUUID(), pool: randomUUID() };
  const { tenant } = scope;
  const owner = boundKey(tenant, 'owner-signing');
  const witness = boundKey(tenant, 'owner-signing');
  const writer = boundKey(tenant, 'executor-signing');
  const executor = enrollment(tenant, 'executor');
  const devices = new Map(selectors.hosts.map((host) => [host, enrollment(tenant, 'agent')]));
  const a = need(devices.get(source));
  const b = need(devices.get('node-exec'));
  const expiry = start + 300_000;
  const issuance = historySchema.shape.issued.shape.body.shape.issuance.parse({ scope, owner: owner.pub, issuedAt: start, expiresAt: expiry,
    executor: { id: executor.id, signing: executor.signing.pub, recipient: executor.recipient.pub, writer: writer.pub, epoch: 1 },
    devices: [a.roster, b.roster] });
  const anchor = v7Digest('fleet-roster-issuance', issuance);
  const policy = v7Digest('fixture-ha-policy', { anchor, writer: writer.pub, hosts: [...devices].map(([host, seat]) => [host, seat.roster]) });
  const common = (device: Device, audience = device.recipient.pub) => ({ ...scope, epoch: 1, agent: device.id, credential: device.credential,
    agentSigning: device.signing.pub, agentReply: audience, ownerSigning: owner.pub, executor: executor.id, executorSigning: executor.signing.pub });
  const autoFields = { mode: 'auto', roster: anchor, secret: randomUUID(), staticVersion: 1, executorRecipient: executor.recipient.pub } as const;
  const mint = (agent: Device, id: string, job = opaque()) => v7Sign('auto-read-request', tenant,
    { ...scope, mode: 'auto', grant: id, job, nonce: opaque(), issuedAt: now(), expiresAt: now() + 10_000 } as const, agent.signing.private);
  const auto = (agent: Device, effect: ReadBinding['effect'], purpose: ReadBinding['purpose'], job?: string, audience?: string) => {
    const grant = v7Sign('auto-read-grant', tenant, { binding: { ...common(agent, audience), ...autoFields, effect, purpose, policy },
      limit: 1, issuedAt: now(), expiresAt: now() + 20_000 }, owner.private);
    return v7HaAutoDeliverySchema.parse({ grant, request: mint(agent, v7SignedDigest(grant), job) });
  };
  const intent = (agent: Device, effect: WriteBinding['effect'], purpose: WriteBinding['purpose'], job = opaque(), session?: string, audience?: string) =>
    v7HaWriteDeliverySchema.shape.intent.parse(v7Sign('live-write-intent', tenant, { binding: { ...common(agent, audience), mode: 'live-write', policy,
      grant: opaque(), limit: 1, grantExpiresAt: now() + 25_000, effect, purpose, ...(session === undefined ? {} : { session }) },
    job, nonce: opaque(), issuedAt: now(), expiresAt: now() + 14_000 }, agent.signing.private));
  const approve = (candidate: ReturnType<typeof intent>): WriteDelivery => v7HaWriteDeliverySchema.parse({ intent: candidate,
    decision: v7Sign('live-write-decision', tenant, { intent: v7Digest('live-write-intent-wire', candidate), decisionId: opaque(),
      issuedAt: now(), expiresAt: now() + 7_000 }, owner.private) });
  const rosterGrant = (agent: Device, limit: number, peer: z.infer<typeof v7HaFixturePeerIdentitySchema>) => {
    const { mode, ...effect } = v7CompiledHaRead;
    expect(mode).toBe('live');
    return v7AutoGrantSchema.parse(v7Sign('auto-read-grant', tenant, { binding: { ...common(agent), ...autoFields,
      effect: { ...effect, peer, profile: 'ha.rest.status.v1' } }, limit, issuedAt: now(), expiresAt: expiry }, owner.private));
  };
  return { scope, tenant, owner, witness, writer, executor, devices, a, b, issuance, anchor, policy, expiry, mint, auto, intent, approve, rosterGrant };
};
type Authority = ReturnType<typeof makeAuthority>;
type Provider = Awaited<ReturnType<typeof startProvider>>;

const checkpointStore = async (directory: string, keys: Authority) => {
  await mkdir(directory, { mode: 0o700 });
  const save = async (namespace: string, point: V7ReusableCheckpoint) => {
    const record = v7Sign('fleet-journal-checkpoint', keys.tenant, { namespace, checkpoint: point }, keys.witness.private);
    value(await writeV7File(directory, `${namespace}.json`, record));
  };
  const load = async (namespace: string) => {
    const record = signedCheckpoint.parse(json(await readFile(join(directory, `${namespace}.json`))));
    if (record.body.namespace !== namespace || !v7Verify(record, keys.tenant, 'owner-signing', keys.witness.pub)) throw new Error('Invalid checkpoint witness');
    return record;
  };
  const commit = async (namespace: string, before: V7ReusableCheckpoint, after: V7ReusableCheckpoint) => {
    const stored = (await load(namespace)).body.checkpoint;
    if (!same(stored, before) || after.generation !== before.generation + 1 || after.previous !== before.head) return false;
    await save(namespace, after);
    return same((await load(namespace)).body.checkpoint, after);
  };
  const ports = (namespace: string): JournalOptions => ({
    readLatestAuthenticated: async () => ok((await load(namespace)).body.checkpoint),
    compareAndCommit: async (before, after) => await commit(namespace, before, after) ? ok(true) : uncertain(),
  });
  return { load, save, commit, ports };
};

type Permit = { effect: Effect; expiresAt: number; permit: string; signal: AbortSignal };
type Durable = { job: string; nonce: string; grant: string };
type DurableOutcome = z.infer<typeof v7HaReadOutcomeSchema> | z.infer<typeof v7HaWriteOutcomeSchema>;
const durableRequest = (binding: V7SessionBinding, command: string) => v7Digest('joint-exact-wss-command', [binding, command]);
const outcome = (reply: HaReply, op: HaRequest['op']): Result<DurableOutcome, AppError> => {
  if (reply.ok && reply.projection.op !== op) return uncertain();
  const projected = (op === haOps.on || op === haOps.off ? v7HaWriteOutcomeSchema : v7HaReadOutcomeSchema).safeParse(
    reply.ok ? { status: 'ok', projection: reply.projection.value } : { status: 'failed', code: reply.code });
  return projected.success ? ok(projected.data) : uncertain();
};
const rendezvous = (effect: Effect, expected: ReadBinding | WriteBinding, coordinates: Durable,
  signal: AbortSignal, now: () => number, current: () => boolean, afterReserve: () => Promise<void>, cut: boolean) => {
  const entered = box<Permit | undefined>();
  const returned = box<HaReply>();
  let phase: 'await-provider' | 'dispatch' | 'done' = 'await-provider';
  const reach = async (authority: ReadBinding | WriteBinding, deadline: V7EffectDeadline, observed: Durable) => {
    if (phase !== 'await-provider' || !same(expected, authority) || !same(coordinates, observed) || !current() || signal.aborted) return uncertain();
    await afterReserve();
    const expiresAt = Math.min(effect.deadline, deadline.at);
    if (cut || !current() || isAborted(signal) || now() >= expiresAt) return uncertain();
    phase = 'dispatch';
    const permit = { effect, expiresAt, permit: opaque(), signal };
    entered.release(permit);
    const reply = await beforeAbort(returned.ready, AbortSignal.any([signal, AbortSignal.timeout(expiresAt - now())]));
    phase = 'done';
    return reply && current() && now() < expiresAt ? outcome(reply, effect.request.op) : uncertain();
  };
  return { reach, entered, complete: (reply: HaReply) => {
    if (phase !== 'dispatch') throw new Error('Completion is not paired with a reservation');
    phase = 'done';
    returned.release(reply);
  } };
};

const makeWorld = async (directory: string, db: PGlite, time: { now: number }, keys: Authority, provider: Provider,
  routes: { host: Host; agent: string; webhook: string }[]) => {
  const now = () => time.now;
  const { tenant, scope, owner, writer, executor, devices, issuance, anchor, policy, a, b } = keys;
  const journalRoot = join(directory, 'journals');
  await mkdir(journalRoot, { mode: 0o700 });
  const points = await checkpointStore(join(directory, 'independent'), keys);
  const basePorts = { receiptSigner: executor.signing.private, decisionRecipient: executor.recipient.private, trustedClockFloor: now,
    readVerifiedCurrent: () => Promise.resolve(denied()), performApprovedRead: () => Promise.resolve(denied()) };
  const build = (namespace: string, ha?: HaPorts) => value(createV7ReusableJournal({ scope, directory: join(journalRoot, namespace),
    limits: { records: 64, bytes: v7MaxWireBytes } }, { ...basePorts, ...points.ports(namespace), ...(ha ? { ha } : {}) }));
  const init = async (namespace: string) => {
    await mkdir(join(journalRoot, namespace), { mode: 0o700 });
    const journal = build(namespace);
    await points.save(namespace, journal.genesisCheckpoint);
    value(await journal.initialize());
  };
  const namespaces = new Map([...devices.values()].map(({ id, roster }) => [id, v7Digest('joint-ha-namespace', { scope, roster })]));
  const ns = (seat: Device) => need(namespaces.get(seat.id));
  const first = keys.rosterGrant(a, 1, provider.peer);
  const second = keys.rosterGrant(b, 2, provider.peer);
  const grantIds = [v7SignedDigest(first), v7SignedDigest(second)] as const;
  const firstNS = v7FleetJournalNamespace(scope, a.roster, grantIds[0]);
  const secondNS = v7FleetJournalNamespace(scope, b.roster, grantIds[1]);
  const possession = (seat: Device) => v7Sign('fleet-device-enrollment', tenant, { anchor, device: seat.roster }, seat.signing.private).signature;
  const issued = v7Sign('fleet-roster', tenant, { version: 1, revision: 1, previous: null, issuance, possession: [possession(a), possession(b)],
    grants: grantIds } as const, owner.private);
  let history = historySchema.parse({ issued });
  const revocations = new Map([...devices.values()].map(({ id }) => [id, new AbortController()]));
  const revoked = (seat: Device) => need(revocations.get(seat.id));
  const signHead = (head: string, epoch: number) => v7Sign('joint-current-policy-writer', tenant, { head, policy, epoch, expiresAt: keys.expiry }, writer.private);
  let head = signHead(v7SignedDigest(history.issued), 1);
  const writerCurrent = () => now() < head.body.expiresAt && head.body.head === v7SignedDigest(history.successor ?? history.issued) &&
    v7Verify(head, tenant, 'executor-signing', issuance.executor.writer);
  const currentDevice = (seat: Device) => writerCurrent() && !revoked(seat).signal.aborted;
  await Promise.all([...namespaces.values(), firstNS, secondNS].map(init));
  const roster = value(createV7FleetRoster({ scope, directory: journalRoot, owner: owner.pub, checkpointSigner: keys.witness.pub }, {
    ...basePorts, monotonicTime: () => performance.now(), readRoster: () => Promise.resolve(wire(history)),
    withCurrentRoster: (candidate, task) => {
      const valid = () => writerCurrent() && head.body.epoch === candidate.executor.epoch && head.body.head === candidate.head &&
        candidate.executor.writer === writer.pub && same(candidate.scope, scope);
      return valid() ? task({ check: () => Promise.resolve(valid() ? ok(now()) : denied()), sample: () => valid() ? now() : undefined }) : Promise.resolve(denied());
    },
    observeCheckpoint: async (namespace, nonce) => wire(v7Sign('fleet-journal-observation', tenant, { namespace, nonce,
      saved: await points.load(namespace) }, keys.witness.private)),
    commitCheckpoint: points.commit,
    performRead: async (effect, deadline) => {
      if (!same(effect.peer, provider.peer) || effect.path !== '/api/') return denied();
      const signal = AbortSignal.timeout(deadline.at - now());
      const connection = await provider.connectPinned(provider.peer, signal);
      if (connection === 'wrong-peer') return denied();
      try {
        const response = z.object({ kind: z.literal('http'), status: z.literal(200) }).safeParse(await connection.read({
          method: 'GET', path: effect.path, authorization: `Bearer ${provider.bearer}`, accept: 'application/json', encoding: 'identity', responseLimit: 1024,
        }, signal));
        return response.success ? ok(approvedOutcome) : denied();
      } finally { connection.close(); }
    },
  }));
  const jobs = new Map<string, { binding: ReadBinding | WriteBinding; coords: Durable }>();
  const attached = new Map<string, ReturnType<typeof rendezvous>>();
  const admitted = (binding: ReadBinding | WriteBinding, coords: Durable) => {
    const seat = [...devices.values()].find(({ id }) => id === binding.agent);
    const job = jobs.get(coords.job);
    return !!seat && currentDevice(seat) && binding.policy === policy && binding.credential === seat.credential &&
      binding.agentReply === seat.recipient.pub && binding.agentSigning === seat.signing.pub && !!job &&
      same(job.binding, binding) && same(job.coords, coords);
  };
  const rest = value(createV7HaFleetRest({ peer: provider.peer, policy, bearer: provider.bearer, targetAllowed: true,
    routes: routes.map((route) => ({ ...route, fixedOwned: selectors.fixedIds(route.host), inventory: [inventory], inventoryOwned: [inventory] })) }, {
    now, connectPinned: provider.connectPinned,
    current: (binding, coords) => Promise.resolve(admitted(binding, coords) ? 'current' : 'revoked'),
  }));
  const authorityFor = (coords: Coordinates, mode: 'auto' | 'live-write') => {
    const job = jobs.get(coords.job);
    if (!job || job.binding.mode !== mode || !admitted(job.binding, coords)) return Promise.resolve(denied());
    return Promise.resolve(ok({ binding: job.binding, grant: coords.grant, authorityExpiresAt: head.body.expiresAt,
      contact: { issuedAt: now(), expiresAt: Math.min(now() + 8_000, head.body.expiresAt) } }));
  };
  const ha: HaPorts = {
    auto: { monotonicTime: () => performance.now(), readVerifiedCurrent: (_scope, coords) => authorityFor(coords, 'auto'),
      performRead: async (binding, deadline, coords) => {
        if ('command' in binding.effect) {
          const edge = attached.get(coords.job);
          if (!edge) return uncertain();
          const result = await edge.reach(binding, deadline, coords);
          return result.ok ? ok(v7HaReadOutcomeSchema.parse(result.value)) : result;
        }
        return rest.read(binding, deadline, coords);
      },
    },
    write: { readVerifiedCurrent: async (_scope, coords) => {
      const checked = await authorityFor(coords, 'live-write');
      if (!checked.ok) return checked;
      const { binding, authorityExpiresAt, contact } = checked.value;
      return ok({ binding, authorityExpiresAt, contact });
    }, performWrite: async (binding, deadline, coords) => {
      if ('command' in binding.effect) {
        const edge = attached.get(coords.job);
        if (!edge) return uncertain();
        const result = await edge.reach(binding, deadline, coords);
        return result.ok ? ok(v7HaWriteOutcomeSchema.parse(result.value)) : result;
      }
      return rest.write(binding, deadline, coords);
    } },
  };
  const verifyJournals = new Map<string, Promise<void>>();
  const durable = (device: Device, delivery: AutoDelivery | WriteDelivery) => {
    if ('grant' in delivery) {
      const { binding } = delivery.grant.body;
      const { grant, job, nonce } = delivery.request.body;
      jobs.set(job, { binding, coords: { grant, job, nonce } });
      return async (deadline?: V7EffectDeadline) => {
        if (binding.agent !== device.id) return denied();
        if (binding.purpose !== 'verify' || 'command' in binding.effect) return build(ns(device), ha).runAuto(wire(delivery), deadline);
        const namespace = v7Digest('joint-operator-verify-namespace', { device: ns(device), grant });
        const ready = verifyJournals.get(namespace) ?? init(namespace);
        verifyJournals.set(namespace, ready);
        await ready;
        return build(namespace, ha).runAuto(wire(delivery), deadline);
      };
    }
    const { binding, job, nonce } = delivery.intent.body;
    jobs.set(job, { binding, coords: { grant: binding.grant, job, nonce } });
    return () => build(ns(device), ha).runWrite(wire(delivery));
  };
  const open = <T>(sealed: Parameters<typeof openV7Approval>[0], schema: z.ZodType<T>, actor: Device, capacity: 1024 | 2048 = 2048) =>
    openV7Approval(sealed, 'receipt', tenant, schema, { purpose: 'executor-signing', spki: executor.signing.pub }, actor.recipient.private, capacity);
  const readOutcome = async (sealed: Parameters<typeof openV7Approval>[0], grant: AutoDelivery, actor: Device) => {
    const receipt = value(await open(sealed, v7HaAutoReceiptSchema, actor));
    const { grant: id, job, nonce } = grant.request.body;
    expect(receipt.body).toMatchObject({ ...scope, grant: id, job, nonce, request: v7Digest('reusable-auto-request-wire', grant.request),
      profile: v7Digest('auto-read-profile', grant.grant.body.binding.effect) });
    expect(v7Verify(receipt, tenant, 'executor-signing', executor.signing.pub)).toBe(true);
    return receipt.body.outcome;
  };
  const writeOutcome = async (sealed: Parameters<typeof openV7Approval>[0], delivery: WriteDelivery, actor: Device) => {
    const receipt = value(await open(sealed, v7HaWriteReceiptSchema, actor));
    const { binding, job, nonce } = delivery.intent.body;
    expect(receipt.body).toMatchObject({ ...scope, job, nonce, policy: binding.policy, grant: binding.grant, decisionId: delivery.decision.body.decisionId,
      effect: v7Digest('live-write-effect', binding.effect), intent: v7Digest('live-write-intent-wire', delivery.intent),
      ...(binding.session ? { session: binding.session } : {}) });
    expect(v7Verify(receipt, tenant, 'executor-signing', executor.signing.pub)).toBe(true);
    return receipt.body.outcome;
  };
  const readEntry = async (actor: Device, coords: Durable) => {
    const point = (await points.load(ns(actor))).body.checkpoint;
    expect(point.quotaTotals).toContainEqual({ grant: coords.grant, spent: 1 });
    const disk = reservations.parse(json(await readFile(join(journalRoot, ns(actor), 'reusable-journal.json'))));
    expect(v7Digest('reusable-replay', disk.reservations)).toBe(point.replayDigest);
    return need(disk.reservations.map((entry) => receiptEntry.parse(entry)).find((entry) => same(entry.coordinates, coords)));
  };
  const assertReserved = async (actor: Device, coords: Durable) => {
    expect((await readEntry(actor, coords)).receipt).toBeNull();
  };
  const assertCompleted = async (actor: Device, coords: Durable, receipt: z.infer<typeof envelopeSchema>) => {
    expect((await readEntry(actor, coords)).receipt).toEqual(receipt);
  };
  const app = new Hono();
  executor.pin.sends = [...devices.values()].map(({ id }) => ({ recipient: id, kinds: ['receipt'] }));
  const failures: string[] = [];
  const relay = mountFleetRelay(app, [...devices.values(), executor].map(({ pin }) => pin), await createFleetRelayPersistence(db), {
    clock: now, onFailure: () => { failures.push('relay persistence failed'); },
  });
  const client = (device: Device) => createFleetRelayClient({ instance: relay.instance, tenant, principal: device.id }, {
    request: (path, init) => Promise.resolve(app.request(path, init)), clock: now, nonce: opaque, digest: sha,
    sign: (bytes) => signBytes(device.signing.private.key, bytes),
  });
  const relayExecutor = client(executor);
  const revokeA = async () => {
    const successor = v7Sign('fleet-roster', tenant, { version: 1, revision: 2, previous: v7SignedDigest(issued), carriedGrant: grantIds[1] } as const, owner.private);
    time.now += 1;
    history = historySchema.parse({ issued, successor });
    head = signHead(v7SignedDigest(successor), 2);
    revoked(a).abort();
    value(await relay.revoke({ tenant, principal: a.id }));
  };
  const commonEffect = { version: 1, peer: provider.peer, manifest: rest.manifest } as const;
  const get = { ...commonEffect, origin: 'https://ha-z8m.test', method: 'GET', injection: 'bearer' } as const;
  const stateGet = (host: Host, entityId: string): RestEffect => v7HaRestReadEffectSchema.parse({ ...get, profile: 'ha.rest.state-get.v1',
    path: selectors.statePath(entityId), args: { host, entityId } });
  const dispatch = (device: Device, delivery: AutoDelivery, deadline?: V7EffectDeadline) => durable(device, delivery)(deadline);
  const serial = new Map<string, Promise<unknown>>();
  const reserveGet = (agent: Device, grant: AutoDelivery, deadline: V7EffectDeadline, signal: AbortSignal) => {
    const work = (serial.get(agent.id) ?? Promise.resolve()).then(async () => {
      signal.throwIfAborted();
      return readOutcome(value(await dispatch(agent, grant, deadline)), grant, agent);
    });
    serial.set(agent.id, work.then(() => undefined, () => undefined));
    return work;
  };
  const approvePost = (host: Host) => {
    const body = reportPayload(host, now());
    const effect = v7HaWriteEffectSchema.parse({ ...commonEffect, origin: 'https://ha-z8m.test', profile: 'ha.rest.report-submit.v1',
      method: 'POST', path: '/api/webhook/{enrolled-host}', precondition: 'fixture-state-digest-v1', injection: 'own-host-webhook',
      mapping: rest.mapping(host), stateDigest: provider.stateDigest(host), host, body, bodyDigest: v7Digest('live-write-body', body) });
    return keys.approve(keys.intent(need(devices.get(host)), effect, 'own-host-reporter'));
  };
  const submit = async (approval: WriteDelivery) => {
    const agent = need([...devices.values()].find(({ id }) => id === approval.intent.body.binding.agent));
    return writeOutcome(value(await durable(agent, approval)()), approval, agent);
  };
  return { now, keys, rest, points, ns, roster, first, second, firstNS, secondNS, history: () => history, client, relay, relayExecutor, failures, app,
    provider, currentDevice, revoked, revokeA, commonEffect, get, stateGet, reserveGet, approvePost, submit, durable, attached, open,
    readOutcome, writeOutcome, assertReserved, assertCompleted };
};
type World = Awaited<ReturnType<typeof makeWorld>>;
type Delivery = AutoDelivery | WriteDelivery;
const describeDelivery = (delivery: Delivery) => 'grant' in delivery
  ? { binding: delivery.grant.body.binding, coords: { grant: delivery.request.body.grant, job: delivery.request.body.job, nonce: delivery.request.body.nonce } }
  : { binding: delivery.intent.body.binding, coords: { grant: delivery.intent.body.binding.grant, job: delivery.intent.body.job, nonce: delivery.intent.body.nonce } };
const readProviders = {
  [haOps.config]: 'get_config', [haOps.services]: 'get_services', [haOps.devices]: 'config/device_registry/list',
  [haOps.entities]: 'config/entity_registry/list',
} as const;
const readCommand = (op: keyof typeof readProviders, host: Host) => haRequestSchema.parse({ op, mode: 'auto',
  input: op === haOps.devices || op === haOps.entities ? { host } : {} });
const watchCommand = (host: Host) => haRequestSchema.parse({ op: haOps.watch, mode: 'auto', input: { host, view: 'checkin' } });
const unwatchCommand = haRequestSchema.parse({ op: haOps.unwatch, mode: 'auto', input: {} });
const canaryCommand = (op: typeof haOps.on | typeof haOps.off) => haRequestSchema.parse({ op, mode: 'live', input: {} });
const refusedReply = (code: HaFailure) => ({ status: 'message', payload: { kind: 'reply', result: { ok: false, code } } });
const successfulReply = (op: HaRequest['op'], projection: unknown) => ({ status: 'message', payload: { kind: 'reply', result: { ok: true,
  projection: { op, value: projection } } } });

const createObservation = (world: World, host: Host, options: { fallback?: boolean; ttl?: number } = {}) => {
  const { keys, provider, relay, relayExecutor, now } = world;
  const agent = need(keys.devices.get(host));
  const started = now();
  const binding: V7SessionBinding = { tenant: keys.tenant, session: randomUUID(), relayInstance: relay.instance, epoch: 1,
    grant: opaque(), expiresAt: started + (options.ttl ?? 49_000), peers: [marker(agent), marker(keys.executor)] };
  expect(relay.admitSession(binding)).toBe(true);
  const peer = provider.wssPeer;
  const ids = haCheckinIds(host, target(host));
  const sessionEffect = { ...world.commonEffect, session: binding.session, origin: 'wss://ha-z8m.test', path: '/api/websocket', injection: 'auth-frame' } as const;
  const plans = new Map<string, { request: HaRequest; subscription: string | null; provider: object; delivery?: Delivery; cut?: boolean }>();
  const grants = new Map<string, { permit: Permit; delivery?: Delivery; pending?: Promise<JournalResult>; edge?: ReturnType<typeof rendezvous> }>();
  const receipts = new Map<string, z.infer<typeof envelopeSchema>>();
  const completions = new Map<string, Promise<void>>();
  const observations = new Map<string, { reply: HaReply; result: JournalResult }>();
  const reservationsSeen: Durable[] = [];
  const fallbackRuns: { deadline: number; paths: string[]; bounds: number[] }[] = [];
  let discarded = false;
  let watching: { subscription: string; providerId: number } | undefined;
  const baseline = () => provider.alive(host).attributes.received_at ?? stamp(start);
  let observedAt = baseline();
  const current = (candidate: V7SessionBinding) => same(candidate, binding) && world.currentDevice(agent) && now() >= started && now() < binding.expiresAt;
  const valid = (effect: Effect, id: string) => {
    const found = grants.get(id)?.permit;
    return !!found && same(effect, found.effect) && current(effect.binding) && now() < found.expiresAt && !found.signal.aborted;
  };
  const authorization: WssPorts['authorization'] = {
    current: (candidate) => current(candidate) ? 'current' : 'authority_revoked',
    revoked: () => world.revoked(agent).signal,
    reserve: async (effect, signal) => {
      const { command, subscription, request, provider: compiled } = effect;
      if (!current(effect.binding) || effect.host !== host || !same(effect.peer, peer) || effect.deadline > binding.expiresAt || signal.aborted)
        return rejectCommand('permission_denied');
      const plan = plans.get(command);
      if (!plan) return rejectCommand(request.mode === 'live' ? 'approval_required' : 'permission_denied');
      if (subscription !== plan.subscription || !same(request, plan.request) || !same(compiled, plan.provider)) return rejectCommand('permission_denied');
      plans.delete(command);
      if (!plan.delivery) {
        const permit = { effect, permit: opaque(), expiresAt: Math.min(now() + 30_000, binding.expiresAt), signal: world.revoked(agent).signal };
        grants.set(permit.permit, { permit });
        return { status: 'reserved', permit: permit.permit, expiresAt: permit.expiresAt };
      }
      const { binding: authorized, coords } = describeDelivery(plan.delivery);
      if (authorized.agent !== agent.id || authorized.agentReply !== agent.recipient.pub || !('session' in authorized.effect) ||
        authorized.effect.session !== binding.session || coords.job !== durableRequest(binding, command) || subscription !== null)
        return rejectCommand('permission_denied');
      const edge = rendezvous(effect, authorized, coords, signal, now, () => current(binding), async () => {
        await world.assertReserved(agent, coords);
        reservationsSeen.push(coords);
      }, plan.cut === true);
      world.attached.set(coords.job, edge);
      const run = world.durable(agent, plan.delivery);
      const pending = run(v7EffectDeadline(effect.deadline)).finally(() => { world.attached.delete(coords.job); });
      const permit = await beforeAbort(Promise.race([edge.entered.ready, pending.then(() => undefined)]), signal);
      if (!permit) {
        const result = await pending;
        return rejectCommand(!result.ok && result.error.code === 'uncertain_outcome' ? 'uncertain_outcome'
          : result.ok || result.error.code === 'conflict' ? 'replay_conflict' : 'permission_denied');
      }
      grants.set(permit.permit, { permit, delivery: plan.delivery, pending, edge });
      return { status: 'reserved', permit: permit.permit, expiresAt: permit.expiresAt };
    },
    valid,
    complete: (effect, permit, reply, signal) => {
      const finish = async () => {
        if (!valid(effect, permit)) throw new Error('Permit no longer current');
        const entry = need(grants.get(permit));
        if (!entry.delivery || !entry.pending || !entry.edge) return;
        entry.edge.complete(reply);
        const result = need(await beforeAbort(entry.pending, signal));
        observations.set(effect.command, { reply, result });
        if (!result.ok) throw new Error(`${effect.request.op} completion: ${reply.ok ? 'projected' : reply.code}; ${result.error.code}`);
        const sealed = result.value;
        const projection = 'grant' in entry.delivery ? await world.readOutcome(sealed, entry.delivery, agent)
          : await world.writeOutcome(sealed, entry.delivery, agent);
        expect(projection).toEqual(value(outcome(reply, effect.request.op)));
        await world.assertCompleted(agent, describeDelivery(entry.delivery).coords, sealed);
        if (!valid(effect, permit) || signal.aborted) throw new Error('Receipt no longer deliverable');
        receipts.set(effect.command, sealed);
      };
      const completed = finish();
      completions.set(effect.command, completed);
      return completed;
    },
    discardDelivery: () => { discarded = true; plans.clear(); },
  };
  const exactSnapshot: WssPorts['exactSnapshot'] = async (request, bound) => {
    if (!options.fallback || fallbackRuns.length || !discarded || !current(request.binding) || request.host !== host || !same(request.ids, ids))
      throw new Error('Fallback not admitted');
    await vi.waitFor(() => { expect(provider.openSockets()).toBe(0); }, { timeout: 500, interval: 5 });
    bound.signal.throwIfAborted();
    const reads = ids.map((id) => world.stateGet(host, id)).sort((a, b) => a.path.localeCompare(b.path));
    const attempt = { deadline: bound.deadline, paths: reads.map(({ path }) => path), bounds: new Array<number>() };
    fallbackRuns.push(attempt);
    const pass = value(world.rest.createPass({ purpose: 'rest-exact-snapshot', reads, host, previousReceivedAt: observedAt,
      closesBecause: 'lost_read_stream' }, (effect, purpose, deadline, signal) => {
      attempt.bounds.push(deadline.at);
      return world.reserveGet(agent, keys.auto(agent, effect, purpose), deadline, signal);
    }));
    const snapshot = value(await pass(v7EffectDeadline(bound.deadline)));
    return snapshot.projections.map((projection) => {
      if (!('entityId' in projection) || projection.upstreamStatus !== 200) throw new Error('Missing exact observation');
      const { entityId, state, lastUpdated, attrs } = projection;
      return haStateSchema.parse({ entityId, state, lastUpdated, attrs });
    });
  };
  const session = createHaWssSession({ binding, peer, host, watchTarget: target(host), inventory: [inventory], releaseOrigin, releasePrefix }, {
    clock: now, authorization, exactSnapshot, relay: relayExecutor, codec: codec(keys.executor, agent),
    wss: { connect: provider.connectWss, credential: () => provider.bearer },
  });
  const reporter = createHaReporter({ binding, principal: agent.id, contextKid: agent.contextKid }, {
    clock: now, nonce: opaque, current: () => current(binding) && !discarded, codec: codec(agent, keys.executor), relay: world.client(agent),
    verifyContext: (kid, bytes, proof) => kid === agent.contextKid && verifyBytes(agent.context.publicKey, bytes, proof),
  });
  const local = (request: unknown, principal = agent) => reporter(request, (challenge) => Promise.resolve(signBytes(principal.context.privateKey, challenge)));
  const send = async (request: HaRequest, command: string, subscription: string | null = null) => {
    expect(await local({ action: 'send', request, command, subscription })).toEqual({ status: 'sent' });
    const stepped = await session.step();
    return { stepped, reply: await local({ action: 'poll' }), command };
  };
  const read = async (op: keyof typeof readProviders) => {
    const command = randomUUID();
    const request = readCommand(op, host);
    const selected = readProviders[op];
    const effect = v7HaReadEffectSchema.parse({ ...sessionEffect, profile: op, command: selected, args: request.input });
    const delivery = keys.auto(agent, effect, 'verify', durableRequest(binding, command));
    plans.set(command, { request, subscription: null, provider: { type: selected }, delivery });
    const response = await send(request, command);
    const observed = observations.get(command);
    if (observed?.result.ok !== false || observed.result.error.code !== 'uncertain_outcome') await completions.get(command);
    return { ...response, delivery, sealed: receipts.get(command), observed };
  };
  const prepareCanary = (op: typeof haOps.on | typeof haOps.off, command = randomUUID()) => {
    const request = canaryCommand(op);
    const body = { domain: 'input_boolean', service: op === haOps.on ? 'turn_on' : 'turn_off',
      target: { entity_id: 'input_boolean.ztab_z8m_canary' }, service_data: {} };
    const effect = v7HaWriteEffectSchema.parse({ ...sessionEffect, profile: op, command: 'call_service', body,
      precondition: 'fixture-state-digest-v1', bodyDigest: v7Digest('live-write-body', body), stateDigest: provider.canaryStateDigest() });
    const intent = keys.intent(agent, effect, 'synthetic-canary', durableRequest(binding, command), binding.session);
    return { command, intent, request, provider: { type: 'call_service', ...body } };
  };
  const canary = (candidate: ReturnType<typeof prepareCanary>, delivery?: WriteDelivery, cut = false) => {
    if (delivery) plans.set(candidate.command, { request: candidate.request, subscription: null, provider: candidate.provider, delivery, cut });
    return send(candidate.request, candidate.command);
  };
  const watch = async () => {
    observedAt = baseline();
    const command = randomUUID();
    const subscription = randomUUID();
    const request = watchCommand(host);
    plans.set(command, { request, subscription, provider: { type: 'subscribe_entities', entity_ids: ids } });
    const watched = await send(request, command, subscription);
    if (watched.stepped.status !== 'processed') return watched;
    const last = provider.commands.at(-1);
    if (last?.type !== 'subscribe_entities') throw new Error('Subscription command not observed');
    watching = { subscription, providerId: last.id };
    return watched;
  };
  const unwatch = () => {
    const { subscription, providerId } = need(watching);
    watching = undefined;
    const command = randomUUID();
    plans.set(command, { request: unwatchCommand, subscription, provider: { type: 'unsubscribe_events', subscription: providerId } });
    return send(unwatchCommand, command, subscription);
  };
  const event = async () => ({ stepped: await session.nextEvent(), message: await local({ action: 'poll' }) });
  return { agent, binding, session, local, read, prepareCanary, canary, watch, unwatch, event, fallbackRuns, receipts, reservationsSeen };
};

const within = async (run: (world: World, tick: (ms: number) => void, observe: (host: Host, options?: { fallback?: boolean; ttl?: number }) =>
  ReturnType<typeof createObservation>) => Promise<void>) => {
  const directory = await mkdtemp(join(tmpdir(), 'ztab-v7-joint-'));
  try {
    const db = await PGlite.create(join(directory, 'relay'));
    try {
      const time = { now: start };
      const keys = makeAuthority(() => time.now);
      const routes = [...keys.devices].map(([host, seat]) => ({ host, agent: seat.id, webhook: opaque() }));
      const provider = await startProvider(() => time.now, routes);
      try {
        const world = await makeWorld(directory, db, time, keys, provider, routes);
        const sessions: ReturnType<typeof createObservation>[] = [];
        try {
          await run(world, (ms) => { time.now += ms; }, (host, options) => {
            const observation = createObservation(world, host, options);
            sessions.push(observation);
            return observation;
          });
          expect(world.failures).toEqual([]);
          expect(provider.faults).toEqual([]);
        } finally {
          for (const { session } of sessions) session.close();
          await world.relay.close();
        }
      } finally { await provider.close(); }
    } finally { await db.close(); }
  } finally { await rm(directory, { recursive: true, force: true }); }
};

const rosterDelivery = (world: World, actor: Device, grant: z.infer<typeof v7AutoGrantSchema>) =>
  v7AutoDeliverySchema.parse({ grant, request: world.keys.mint(actor, v7SignedDigest(grant)) });
const inboxRecord = (actor: Device, sealed: z.infer<typeof envelopeSchema>) =>
  ({ format: 7, id: sealed.id, recipient: actor.id, kind: 'receipt', ciphertext: Buffer.from(wire(sealed)).toString('base64url') } as const);
const pollReceipt = async (world: World, actor: Device) => {
  const polled = value(await world.client(actor).poll(actor.pin.inbox));
  if (polled.status !== 'record') throw new Error('Expected addressed receipt');
  const { record, lease, sender } = polled;
  expect(record.recipient).toBe(actor.id);
  expect(sender).toBe(world.keys.executor.id);
  const sealed = envelopeSchema.parse(json(Buffer.from(record.ciphertext, 'base64url')));
  expect(sealed.id).toBe(record.id);
  return { sealed, ack: { format: 7, id: record.id, sender, lease } as const };
};
const projectedStates = (output: Awaited<ReturnType<ReturnType<typeof createObservation>['event']>>) => {
  const { message } = output;
  if (output.stepped.status !== 'processed' || message.status !== 'message' || message.payload.kind !== 'event')
    throw new Error('Expected authenticated observation event');
  const { sequence, snapshot, changes } = message.payload;
  return { sequence, snapshot, states: changes.flatMap((change) => change.kind === 'upsert' ? [change.value] : []) };
};
const watchInitial = async (observer: ReturnType<typeof createObservation>, host: Host) => {
  expect((await observer.watch()).reply).toMatchObject(successfulReply(haOps.watch, { subscribed: true }));
  const { sequence, snapshot, states } = projectedStates(await observer.event());
  expect({ sequence, snapshot }).toEqual({ sequence: 1, snapshot: true });
  expect(states.map(({ entityId }) => entityId).sort()).toEqual(haCheckinIds(host, target(host)).sort());
  return need(states.find(({ entityId }) => entityId === selectors.aliveId(host)));
};
const receivedAt = (state: HaState) => Date.parse(need(state.attrs.received_at));
const positiveCheckin = (host: Host, states: readonly HaState[], previous: HaState) => {
  const alive = states.find(({ entityId }) => entityId === selectors.aliveId(host));
  return !!alive && alive.state === 'on' && alive.attrs.mode === 'full' && receivedAt(alive) > receivedAt(previous) &&
    states.some(({ entityId, state }) => entityId === selectors.updateId(host) && state === 'Up to date') &&
    (!target(host) || states.some(({ entityId, state, attrs }) => entityId === selectors.fleetTarget && state === '1.2.3' &&
      attrs.host === host && attrs.received_at === alive.attrs.received_at && attrs.source === `${releaseOrigin}${releasePrefix}v1.2.3`));
};
const fallbackPaths = (host: Host) => haCheckinIds(host, target(host)).map(selectors.statePath).sort();
const assertFallback = (world: World, observer: ReturnType<typeof createObservation>, host: Host, readsBefore: number) => {
  const paths = fallbackPaths(host);
  expect(world.provider.readPaths.slice(readsBefore).sort()).toEqual(paths);
  expect(observer.fallbackRuns).toEqual([{ paths, deadline: world.now() + 10_000, bounds: paths.map(() => world.now() + 10_000) }]);
};
const statesAfterGap = async (observer: ReturnType<typeof createObservation>) => {
  const lost = await observer.event();
  expect(lost.stepped).toMatchObject({ status: 'closed', code: 'upstream_unavailable' });
  expect(lost.message).toEqual({ status: 'denied' });
  return 'snapshot' in lost.stepped ? lost.stepped.snapshot.states.map((row) => haStateSchema.parse(row)) : [];
};

const readPass = async (world: World) => {
  const { provider, keys, rest, now, get } = world;
  const hosts = [...selectors.hosts].sort();
  const reads = [
    v7HaRestReadEffectSchema.parse({ ...get, profile: 'ha.rest.preflight-config.v1', path: '/api/config', args: {} }),
    v7HaRestReadEffectSchema.parse({ ...get, profile: 'ha.rest.preflight-services.v1', path: '/api/services', args: {} }),
    ...hosts.flatMap((host) => [
      v7HaRestReadEffectSchema.parse({ ...get, profile: 'ha.rest.ingest-status.v1', path: selectors.ingestPath(host), args: { host } }),
      ...stateIds(host).map((id) => world.stateGet(host, id)),
    ]), world.stateGet(source, selectors.fleetTarget),
  ].sort((a, b) => a.path.localeCompare(b.path));
  const from = provider.readPaths.length;
  const deadline = now() + 90_000;
  const pass = value(rest.createPass({ purpose: 'verify', reads, hosts, includeTarget: true }, (effect, purpose, bound, signal) => {
    expect(bound.at).toBe(deadline);
    const actor = 'host' in effect.args ? need(keys.devices.get(effect.args.host)) : keys.b;
    return world.reserveGet(actor, keys.auto(actor, effect, purpose), bound, signal);
  }));
  const result = value(await pass(v7EffectDeadline(deadline)));
  expect(result.evidence).toBe('verify');
  expect(result.projections.length).toBe(reads.length);
  expect(result.projections).toContainEqual({ version: '2026.11.1', mqttLoaded: true });
  expect(result.projections).toContainEqual({ mqttPublish: true, notifyPresent: false });
  expect(result.projections.filter((projection) => 'localOnly' in projection)).toEqual(hosts.map((host) => ({
    upstreamStatus: 200, triggerCount: 1, localOnly: host !== laptop,
  })));
  expect(provider.readPaths.slice(from).sort()).toEqual(reads.map(({ path }) => path).sort());
};

const renders = {
  linux: '[Timer]\nOnBootSec=1min\nOnUnitActiveSec=60s\nAccuracySec=5s\n[Service]\nType=oneshot\nTimeoutStartSec=50s\nExecStart=/fixture/bin/v7-fleet-reporter\n',
  macos: '<plist><dict><key>RunAtLoad</key><true/><key>StartInterval</key><integer>60</integer><key>ProcessType</key><string>Background</string><key>ProgramArguments</key><array><string>/fixture/bin/v7-fleet-reporter</string></array></dict></plist>',
  package: 'fixture-only:v7-fleet-reporter:full',
} as const;
const schedulerProof = z.strictObject({ kind: z.enum(['synthetic', 'fleet-replay']), wrapperCommit: z.string().regex(/^[0-9a-f]{40}$/u).nullable(),
  linux: v7DigestSchema, macos: v7DigestSchema, package: v7DigestSchema, tickMs: z.literal(50_000), actualEntrypoints: z.boolean() });
const renderDigests = { linux: sha(Buffer.from(renders.linux)), macos: sha(Buffer.from(renders.macos)), package: sha(Buffer.from(renders.package)) };
const syntheticPins = schedulerProof.parse({ kind: 'synthetic', wrapperCommit: null, ...renderDigests, tickMs: 50_000, actualEntrypoints: false });
const syntheticBoundary = (input: unknown) => {
  const proof = schedulerProof.parse(input);
  if (proof.kind !== 'synthetic' || proof.actualEntrypoints || proof.wrapperCommit !== null ||
    proof.linux !== renderDigests.linux || proof.macos !== renderDigests.macos || proof.package !== renderDigests.package)
    throw new Error('Unverified synthetic renderer or runner');
  return proof;
};
const qualification = (input: unknown) => {
  const candidate = schedulerProof.parse(input);
  return candidate.kind === 'fleet-replay' && candidate.wrapperCommit !== null && candidate.actualEntrypoints
    ? 'needs-independent-fleet-verification' : 'not-qualified';
};
const tickRunner = (world: World, now: () => number) => {
  const pins = syntheticBoundary(syntheticPins);
  const consumed = new Set<string>();
  const announced = new Map<Host, { generation: string; receivedAt: number }>();
  const awake = new Set<Host>(selectors.hosts);
  const run = async (host: Host, approval: WriteDelivery | undefined, observe: () => ReturnType<typeof createObservation>, yieldToProvider: () => void,
    loseStream = false) => {
    if (!awake.has(host)) return 'asleep';
    if (!approval) return 'approval-required';
    const { binding, job } = approval.intent.body;
    if (binding.effect.profile !== 'ha.rest.report-submit.v1' || binding.effect.host !== host || consumed.has(job)) return 'approval-required';
    const hard = now() + pins.tickMs;
    const real = performance.now() + pins.tickMs;
    const live = () => now() < hard && performance.now() < real;
    const observer = observe();
    try {
      const previous = await watchInitial(observer, host);
      if (!live()) return 'deadline-exceeded';
      consumed.add(job);
      yieldToProvider();
      if (!live()) return 'deadline-exceeded';
      expect(binding.session).toBeUndefined();
      expect(await world.submit(approval)).toEqual(posted);
      const states = loseStream ? await statesAfterGap(observer) : await (async () => {
        const delta = projectedStates(await observer.event());
        expect({ snapshot: delta.snapshot, sequence: delta.sequence }).toEqual({ snapshot: false, sequence: 2 });
        expect((await observer.unwatch()).reply).toMatchObject(successfulReply(haOps.unwatch, { closed: true }));
        return delta.states;
      })();
      if (!live()) return 'deadline-exceeded';
      if (!positiveCheckin(host, states, previous)) return 'checkin-unconfirmed';
      const alive = need(states.find(({ entityId }) => entityId === selectors.aliveId(host)));
      const prior = announced.get(host);
      if (prior && receivedAt(alive) <= prior.receivedAt) return 'checkin-unconfirmed';
      announced.set(host, { generation: job, receivedAt: receivedAt(alive) });
      return loseStream ? 'rest-exact-snapshot' : 'wss-delta';
    } finally { observer.session.close(); }
  };
  return { run, announced, sleep: (host: Host) => awake.delete(host), wake: (host: Host) => awake.add(host) };
};

const verifyRegistry = async (world: World, observer: ReturnType<typeof createObservation>, host: Host) => {
  expect((await observer.read(haOps.devices)).reply).toMatchObject(successfulReply(haOps.devices, { host, present: true }));
  const index = await observer.read(haOps.entities);
  const projection = { host, inventoryKeys: [inventory], nonFixedCount: 1,
    fixed: Object.fromEntries(selectors.fixedIds(host).map((id) => [id, 'owned'])) };
  const { reply, result } = need(index.observed);
  expect(reply).toEqual({ ok: true, projection: { op: haOps.entities, value: projection } });
  const { coords } = describeDelivery(index.delivery);
  if (result.ok) {
    expect(index.reply).toMatchObject(successfulReply(haOps.entities, projection));
    await world.assertCompleted(observer.agent, coords, result.value);
    return 'verified';
  }
  const point = (await world.points.load(world.ns(observer.agent))).body.checkpoint;
  const body = v7HaAutoReceiptSchema.shape.body.parse({ ...world.keys.scope, ...coords, mode: 'auto',
    sequence: point.receiptSequence + 1, previous: point.receiptDigest, signedAt: world.now(),
    request: v7Digest('reusable-auto-request-wire', index.delivery.request),
    profile: v7Digest('auto-read-profile', index.delivery.grant.body.binding.effect), outcome: { status: 'ok', projection } });
  const signatureBytes = wire({ format: 7, kind: 'ha-auto-read-receipt', signature: 'A'.repeat(86) }).byteLength;
  expect(signatureBytes + wire(body).byteLength + ',"body":'.length).toBeGreaterThanOrEqual(2047);
  expect(result).toMatchObject(failed('uncertain_outcome'));
  expect(index.stepped).toMatchObject({ status: 'closed', code: 'authority_revoked' });
  expect(index.reply).toEqual({ status: 'denied' });
  expect(index.sealed).toBeUndefined();
  await world.assertReserved(observer.agent, coords);
  return 'receipt-too-large';
};

const openRosterReceipt = async (world: World, actor: Device, sealed: z.infer<typeof envelopeSchema>, request: ReturnType<typeof rosterDelivery>['request']) => {
  const receipt = value(await world.open(sealed, v7AutoReceiptSchema, actor, 1024));
  expect(receipt.body).toMatchObject({ ...world.keys.scope, grant: request.body.grant, job: request.body.job,
    nonce: request.body.nonce, outcome: approvedOutcome });
  expect(v7Verify(receipt, world.keys.tenant, 'executor-signing', world.keys.executor.signing.pub)).toBe(true);
};

describe('v7 fleet durable joint', () => {
  it('isolates enrolled grants, journal checkpoints, addressed receipts and local reporter contexts across selective revocation', async () => {
    await within(async (world, _tick, observe) => {
      const { a, b } = world.keys;
      const [x, y] = [rosterDelivery(world, a, world.first), rosterDelivery(world, b, world.second)];
      const [leftRoster, rightRoster] = await Promise.all([world.roster.runAuto(wire(x)), world.roster.runAuto(wire(y))]);
      const first = value(leftRoster);
      const second = value(rightRoster);
      await openRosterReceipt(world, a, first, x.request);
      await openRosterReceipt(world, b, second, y.request);
      expect(first.id).not.toBe(second.id);
      expect(await world.open(first, v7AutoReceiptSchema, b, 1024)).toMatchObject({ ok: false });
      expect(await world.open(second, v7AutoReceiptSchema, a, 1024)).toMatchObject({ ok: false });
      const quota = async (namespace: string) => (await world.points.load(namespace)).body.checkpoint.quotaTotals;
      expect(await quota(world.firstNS)).toEqual([{ grant: x.request.body.grant, spent: 1 }]);
      expect(await quota(world.secondNS)).toEqual([{ grant: y.request.body.grant, spent: 1 }]);
      expect((await world.roster.runAuto(wire(rosterDelivery(world, a, world.first)))).ok).toBe(false);
      expect(world.provider.readPaths).toEqual(['/api/', '/api/']);
      expect(await world.relayExecutor.send(b.pin.inbox, inboxRecord(a, first))).toMatchObject(failed('forbidden'));
      value(await world.relayExecutor.send(a.pin.inbox, inboxRecord(a, first)));
      value(await world.relayExecutor.send(b.pin.inbox, inboxRecord(b, second)));
      expect(await world.client(b).poll(a.pin.inbox)).toMatchObject(failed('forbidden'));
      const deliveryA = await pollReceipt(world, a);
      const deliveryB = await pollReceipt(world, b);
      expect(deliveryA.sealed).toEqual(first);
      expect(deliveryB.sealed).toEqual(second);
      expect(await world.client(b).ack(a.pin.inbox, deliveryA.ack)).toMatchObject(failed('forbidden'));
      expect(await world.client(b).ack(b.pin.inbox, deliveryA.ack)).toMatchObject(failed('not_found'));
      expect(value(await world.client(a).ack(a.pin.inbox, deliveryA.ack)).status).toBe('acked');
      expect(value(await world.client(b).ack(b.pin.inbox, deliveryB.ack)).status).toBe('acked');

      const readerA = observe(source);
      const readerB = observe('node-exec');
      expect(await world.client(b).pollFrame(readerA.binding.session)).toMatchObject(failed('forbidden'));
      expect(await readerA.local({ action: 'send', request: readCommand(haOps.config, source), command: randomUUID(), subscription: null }, b))
        .toEqual({ status: 'denied' });
      expect(await readerA.session.step()).toEqual({ status: 'empty' });
      const candidate = readerA.prepareCanary(haOps.on);
      const wrongAudience = world.keys.intent(a, candidate.intent.body.binding.effect, 'synthetic-canary',
        candidate.intent.body.job, readerA.binding.session, b.recipient.pub);
      expect((await readerA.canary(candidate, world.keys.approve(wrongAudience))).reply).toMatchObject(refusedReply('permission_denied'));
      expect(world.provider.commands).toEqual([]);
      const [left, right] = await Promise.all([readerA.read(haOps.config), readerB.read(haOps.config)]);
      expect(left.reply).toMatchObject(successfulReply(haOps.config, { version: '2026.11.1', mqttLoaded: true }));
      expect(right.reply).toMatchObject(successfulReply(haOps.config, { version: '2026.11.1', mqttLoaded: true }));
      expect(await world.open(need(left.sealed), v7HaAutoReceiptSchema, b)).toMatchObject({ ok: false });
      expect(await world.open(need(right.sealed), v7HaAutoReceiptSchema, a)).toMatchObject({ ok: false });
      expect(await quota(world.ns(a))).toEqual([{ grant: left.delivery.request.body.grant, spent: 1 }]);
      expect(await quota(world.ns(b))).toEqual([{ grant: right.delivery.request.body.grant, spent: 1 }]);
      await world.revokeA();
      expect(await readerA.session.step()).toMatchObject({ status: 'closed', code: 'authority_revoked' });
      expect(await readerA.local({ action: 'poll' })).toEqual({ status: 'denied' });
      expect(await world.client(a).poll(a.pin.inbox)).toMatchObject(failed('unauthorized'));
      expect(await world.roster.runAuto(wire(x))).toMatchObject(failed('approval_invalid'));
      expect(await world.durable(a, left.delivery)()).toMatchObject(failed('approval_invalid'));
      const surviving = rosterDelivery(world, b, world.second);
      await openRosterReceipt(world, b, value(await world.roster.runAuto(wire(surviving))), surviving.request);
      expect((await readerB.read(haOps.services)).reply).toMatchObject(successfulReply(haOps.services, { mqttPublish: true, notifyPresent: false }));
      expect(await quota(world.firstNS)).toEqual([{ grant: x.request.body.grant, spent: 1 }]);
      expect(await quota(world.secondNS)).toEqual([{ grant: y.request.body.grant, spent: 2 }]);
      expect(world.provider.readPaths).toEqual(['/api/', '/api/', '/api/']);
      expect(world.provider.canaries).toEqual([]);
    });
  }, 30_000);

  it('allows exactly the approved canary and reopens its committed receipt without another provider frame', async () => {
    const baseline = await Bridge.start();
    try {
      const a1 = value(await baseline.owner.health());
      await within(async (world, _tick, observe) => {
        const session = observe(source, { fallback: true });
        const policy = { roster: world.history(), policy: world.keys.policy, manifest: world.rest.manifest };
        const allowed = session.prepareCanary(haOps.on);
        const other = session.prepareCanary(haOps.off);
        const approval = world.keys.approve(allowed.intent);
        expect((await session.canary(other, approval)).reply).toMatchObject(refusedReply('permission_denied'));
        expect((await session.canary({ ...other, command: randomUUID() })).reply).toMatchObject(refusedReply('approval_required'));
        expect(world.provider.commands).toEqual([]);
        expect((await session.canary(allowed, approval)).reply).toMatchObject(successfulReply(haOps.on, { accepted: true }));
        expect(session.reservationsSeen).toEqual([describeDelivery(approval).coords]);
        const sealed = need(session.receipts.get(allowed.command));
        expect(await world.writeOutcome(sealed, approval, session.agent)).toEqual(accepted);
        value(await world.relayExecutor.send(session.agent.pin.inbox, inboxRecord(session.agent, sealed)));
        const addressed = await pollReceipt(world, session.agent);
        expect(addressed.sealed).toEqual(sealed);
        value(await world.client(session.agent).ack(session.agent.pin.inbox, addressed.ack));
        session.session.close();
        const before = [...world.provider.commands];
        expect(value(await world.durable(session.agent, approval)())).toEqual(sealed);
        const reconnect = observe(source);
        const rebound = reconnect.prepareCanary(haOps.on, allowed.command);
        expect((await reconnect.canary(rebound, approval)).reply).toMatchObject(refusedReply('permission_denied'));
        expect(world.provider.commands).toEqual(before);
        expect(world.provider.canaries).toEqual(['on']);
        expect(world.provider.readPaths).toEqual([]);
        expect(world.provider.postPaths).toEqual([]);
        expect({ roster: world.history(), policy: world.keys.policy, manifest: world.rest.manifest }).toEqual(policy);
      });
      expect(value(await baseline.owner.health())).toEqual(a1);
      expect(baseline.fakeCallCount(baseline.connection)).toBe(0);
    } finally { await baseline.close(); }
  }, 30_000);

  it.each(['after-reservation', 'after-send'] as const)('leaves a pending checkpoint %s and never sends the decision again', async (cut) => {
    await within(async (world, _tick, observe) => {
      const trial = observe(source, { fallback: true });
      const candidate = trial.prepareCanary(haOps.on);
      const approval = world.keys.approve(candidate.intent);
      world.provider.controls.cutCanary = cut === 'after-send';
      const result = await trial.canary(candidate, approval, cut === 'after-reservation');
      if (cut === 'after-reservation') expect(result.reply).toMatchObject(refusedReply('uncertain_outcome'));
      else expect(result.stepped).toMatchObject({ status: 'closed', code: 'uncertain_outcome' });
      const { coords } = describeDelivery(approval);
      expect(trial.reservationsSeen).toEqual([coords]);
      expect(trial.receipts.size).toBe(0);
      await world.assertReserved(trial.agent, coords);
      const before = await world.points.load(world.ns(trial.agent));
      trial.session.close();
      expect(await world.durable(trial.agent, approval)()).toMatchObject(failed('uncertain_outcome'));
      const reconnect = observe(source, { fallback: true });
      const rebound = reconnect.prepareCanary(haOps.on, candidate.command);
      expect((await reconnect.canary(rebound, approval)).reply).toMatchObject(refusedReply('permission_denied'));
      const second = reconnect.prepareCanary(haOps.off);
      expect((await reconnect.canary(second, world.keys.approve(second.intent))).reply).toMatchObject(refusedReply('uncertain_outcome'));
      expect(await world.points.load(world.ns(trial.agent))).toEqual(before);
      expect((await world.client(trial.agent).poll(trial.agent.pin.inbox))).toMatchObject({ ok: true, value: { status: 'empty' } });
      expect(world.provider.canaries).toEqual(cut === 'after-send' ? ['on'] : []);
      expect(trial.fallbackRuns).toEqual([]);
      expect(reconnect.fallbackRuns).toEqual([]);
      expect(world.provider.readPaths).toEqual([]);
      expect(world.provider.postPaths).toEqual([]);
    });
  }, 30_000);

  it('replays a five-host synthetic schedule with exact verification, fresh observations, and no real scheduler qualification', async () => {
    await within(async (world, tick, observe) => {
      const { provider } = world;
      expect(syntheticBoundary(syntheticPins).tickMs).toBe(50_000);
      expect(() => syntheticBoundary({ ...syntheticPins, linux: opaque() })).toThrow('Unverified synthetic renderer or runner');
      expect(() => syntheticBoundary({ ...syntheticPins, macos: opaque() })).toThrow('Unverified synthetic renderer or runner');
      expect(() => syntheticBoundary({ ...syntheticPins, package: opaque() })).toThrow('Unverified synthetic renderer or runner');
      expect(renders.linux).toMatch(/OnBootSec=1min\nOnUnitActiveSec=60s\nAccuracySec=5s/u);
      expect(renders.linux).toMatch(/Type=oneshot\nTimeoutStartSec=50s/u);
      expect(renders.macos).toContain('<key>RunAtLoad</key><true/><key>StartInterval</key><integer>60</integer><key>ProcessType</key><string>Background</string>');
      await readPass(world);
      const runner = tickRunner(world, world.now);
      const opener = (host: Host) => observe(host, { fallback: true, ttl: 12_000 });
      runner.sleep(laptop);
      expect(await runner.run(laptop, undefined, () => opener(laptop), () => { tick(1_000); })).toBe('asleep');
      expect(provider.postPaths).toEqual([]);
      const observed = new Set<string>();
      const blockedRegistry: Host[] = [];
      for (const host of [...selectors.hosts.filter((item) => item !== laptop), laptop]) {
        if (host === laptop) {
          expect(provider.postPaths).toHaveLength(4);
          expect(runner.announced.has(laptop)).toBe(false);
          runner.wake(laptop);
        }
        const verifier = opener(host);
        if (host === source) {
          expect((await verifier.read(haOps.config)).reply).toMatchObject(successfulReply(haOps.config, { version: '2026.11.1', mqttLoaded: true }));
          expect((await verifier.read(haOps.services)).reply).toMatchObject(successfulReply(haOps.services, { mqttPublish: true, notifyPresent: false }));
        }
        const sizedOut = await verifyRegistry(world, verifier, host) === 'receipt-too-large';
        if (sizedOut) { blockedRegistry.push(host); tick(12_001); }
        const reader = sizedOut ? opener(host) : verifier;
        const approval = world.approvePost(host);
        const { job, binding } = approval.intent.body;
        expect(provider.alive(host).state).toBe('off');
        expect(binding.agent).toBe(need(world.keys.devices.get(host)).id);
        expect(observed.has(approval.decision.body.decisionId)).toBe(false);
        observed.add(approval.decision.body.decisionId);
        const readsBefore = provider.readPaths.length;
        const loses = host === source;
        provider.controls.cutBeforeDelta = loses;
        expect(await runner.run(host, approval, () => reader, () => { tick(1_000); }, loses)).toBe(loses ? 'rest-exact-snapshot' : 'wss-delta');
        if (loses) assertFallback(world, reader, host, readsBefore);
        else expect(provider.readPaths.length).toBe(readsBefore);
        expect(runner.announced.get(host)).toEqual({ generation: job, receivedAt: world.now() });
        expect(await runner.run(host, approval, () => opener(host), () => { tick(1_000); })).toBe('approval-required');
        expect((await reader.event()).stepped.status).toBe('closed');
        expect(reader.fallbackRuns.length).toBe(loses ? 1 : 0);
        expect(provider.postPaths.filter((path) => path === `/api/webhook/${host}`)).toHaveLength(1);
        expect(provider.reports.find((report) => report.host === host)).toEqual({ host, receivedAt: stamp(world.now()), delivery: [
          { topic: `homeassistant/device/fleet_${host}/config`, retain: true }, { topic: `fleet/${host}/remove/obsolete_tool`, retain: true },
          { topic: `fleet/${host}/state`, retain: false }, ...(loses ? [{ topic: `fleet/${host}/t3_target`, retain: true }] : []),
        ] });
        tick(12_001);
      }
      expect(new Set(provider.postPaths)).toEqual(new Set(selectors.hosts.map((host) => `/api/webhook/${host}`)));
      expect(provider.postPaths).toHaveLength(5);
      expect(runner.announced.size).toBe(5);
      expect(provider.reports).toHaveLength(5);
      expect(provider.canaries).toEqual([]);
      expect(provider.readPaths).not.toContain('/api/states');
      expect(provider.readPaths).not.toContain('/api/');
      expect(provider.commands.every(({ type }) => type !== 'call_service')).toBe(true);
      expect(blockedRegistry).toEqual([]);
      expect(provider.authenticated()).toBe(5 + blockedRegistry.length);
      expect(qualification(syntheticPins)).toBe('not-qualified');
      expect(qualification({ ...syntheticPins, kind: 'fleet-replay', actualEntrypoints: true })).toBe('not-qualified');
      expect(qualification({ ...syntheticPins, kind: 'fleet-replay', wrapperCommit: 'f'.repeat(40) })).toBe('not-qualified');
      expect(qualification({ ...syntheticPins, kind: 'fleet-replay', wrapperCommit: 'f'.repeat(40), actualEntrypoints: true }))
        .toBe('needs-independent-fleet-verification');
    });
  }, 60_000);

  it.each(['stale', 'missing', 'mismatched'] as const)('rejects %s fallback evidence after one bounded pass', async (kind) => {
    await within(async (world, tick, observe) => {
      const host = 'node-exec';
      const runner = tickRunner(world, world.now);
      const { provider } = world;
      const reader = observe(host, { fallback: true });
      const approval = world.approvePost(host);
      provider.controls.cutBeforeDelta = true;
      provider.controls.ignorePost = kind === 'stale';
      provider.controls.missing = kind === 'missing' ? selectors.aliveId(host) : '';
      provider.controls.mismatch = kind === 'mismatched' ? selectors.aliveId(host) : '';
      expect(await runner.run(host, approval, () => reader, () => { tick(1_000); }, true)).toBe('checkin-unconfirmed');
      assertFallback(world, reader, host, 0);
      expect(await runner.run(host, approval, () => reader, () => { tick(1_000); }, true)).toBe('approval-required');
      expect(runner.announced.has(host)).toBe(false);
      expect(provider.postPaths).toEqual([`/api/webhook/${host}`]);
      expect(provider.reports).toHaveLength(kind === 'stale' ? 0 : 1);
      expect((await reader.event()).stepped).toMatchObject({ status: 'closed' });
      assertFallback(world, reader, host, 0);
    });
  }, 30_000);

  it.each(['auth', 'peer', 'malformed', 'revoked', 'expired'] as const)('does not fall back on %s', async (kind) => {
    await within(async (world, tick, observe) => {
      const { provider } = world;
      const reader = observe(source, { fallback: true, ttl: 12_000 });
      if (kind === 'auth' || kind === 'peer') {
        provider.controls.denyAuth = kind === 'auth';
        provider.controls.wrongPeer = kind === 'peer';
        expect((await reader.watch()).stepped).toMatchObject({ status: 'closed', code: kind === 'auth' ? 'upstream_auth' : 'permission_denied' });
      } else {
        await watchInitial(reader, source);
        if (kind === 'malformed') provider.emit({ type: 'event', id: 1, event: { c: { invalid: {} } } });
        if (kind === 'revoked') await world.revokeA();
        if (kind === 'expired') {
          expect(await reader.local({ action: 'send', request: readCommand(haOps.config, source), command: randomUUID(), subscription: null }))
            .toEqual({ status: 'sent' });
          tick(12_000);
        }
        expect((await reader.event()).stepped).toMatchObject({ status: 'closed', code: kind === 'malformed' ? 'upstream_invalid'
          : kind === 'revoked' ? 'authority_revoked' : 'authority_expired' });
        expect(await reader.session.step()).toMatchObject({ status: 'closed' });
        expect(provider.commands.map(({ type }) => type)).toEqual(['subscribe_entities']);
      }
      expect(reader.fallbackRuns).toEqual([]);
      expect(provider.readPaths).toEqual([]);
      expect(provider.postPaths).toEqual([]);
      await vi.waitFor(() => { expect(provider.openSockets()).toBe(0); }, { timeout: 500, interval: 5 });
    });
  }, 30_000);

  it('refuses a synthetic tick at the hard 50 s boundary before egress', async () => {
    await within(async (world, tick, observe) => {
      const runner = tickRunner(world, world.now);
      const approval = world.approvePost(laptop);
      expect(await runner.run(laptop, approval, () => observe(laptop), () => { tick(50_000); })).toBe('deadline-exceeded');
      expect(world.provider.postPaths).toEqual([]);
      expect(runner.announced.size).toBe(0);
    });
  }, 30_000);
});
