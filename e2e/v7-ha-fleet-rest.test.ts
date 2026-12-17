import { createHash, randomBytes, randomUUID, X509Certificate } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { request, type IncomingMessage, type ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkServerIdentity, connect } from 'node:tls';

import { describe, expect, it, vi } from 'vitest';
import type { z } from 'zod';

import { openV7Approval } from '#adapters/crypto/v7-approval-seal.ts';
import { v7Digest, v7NewKey, v7PrivateKey, v7Sign, v7SignedDigest, v7Verify } from '#adapters/crypto/v7-credentials.ts';
import { createV7ReusableJournal, type V7ReusableCheckpoint, type V7ReusableJournalPorts } from '#adapters/crypto/v7-reusable-journal.ts';
import { createV7HaFleetRest } from '#adapters/http/v7-ha-fleet-rest.ts';
import { v7HaAutoDeliverySchema, v7HaAutoReceiptSchema } from '#core/contract/v7-auto-read.ts';
import { v7HaFleetSelectors as ids, v7HaReadEffectSchema, v7HaReadOutcomeMatches, v7HaReadOutcomeSchema,
  v7HaReportEffectSchema, v7HaRestReadEffectSchema } from '#core/contract/v7-ha-fleet-rest.ts';
import { haCheckinIds, haHostSchema } from '#core/contract/v7-ha-wss.ts';
import { v7HaWriteDeliverySchema, v7HaWriteReceiptSchema } from '#core/contract/v7-live-write.ts';
import { v7EffectDeadline, v7HaFixturePeerIdentitySchema } from '#core/contract/v7-scoped-read.ts';
import { v7CanonicalBytes, v7MaxWireBytes } from '#core/contract/v7-wire.ts';
import { approvalInvalid } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';
import type { V7KeyPurpose } from '#core/domain/v7-identity.ts';

import { createV7FixtureAuthority, startV7FixtureProvider } from '../scripts/v7-fixture-provider.ts';

const source = 'node-hub';
const foreign = 'node-exec';
const initial = '2026-12-01T10:00:00.000Z';
const fresh = '2026-12-01T10:00:01.000Z';
const start = Date.parse(initial);
const nonce = () => randomBytes(32).toString('base64url');
const wire = v7CanonicalBytes;
const refusal = () => err(approvalInvalid('Fixture authority denied'));
const unwrap = <Value, Error>(result: Result<Value, Error>) => {
  if (!result.ok) throw new Error(`Expected authorized result: ${JSON.stringify(result.error)}`);
  return result.value;
};
const requireValue = <Value>(value: Value | undefined) => {
  if (value === undefined) throw new Error('Missing fixture value');
  return value;
};
const sha = (bytes: Uint8Array | string) => createHash('sha256').update(bytes).digest('base64url');
const key = (tenant: string, purpose: V7KeyPurpose) => {
  const { pub: spki, priv: pkcs8 } = v7NewKey(tenant, purpose);
  return { spki, private: requireValue(v7PrivateKey(tenant, purpose, pkcs8, spki)) };
};
const fail = <Code extends string>(code: Code) => ({ status: 'failed', code } as const);
const latch = () => {
  let release = () => {};
  const promise = new Promise<void>((resolve) => { release = resolve; });
  return { promise, resolve: release };
};
const raw = (value: unknown, status = 200) => ({ kind: 'http', status, encoding: 'identity', body: Buffer.from(JSON.stringify(value)) });
const providerState = (entityId: string, state = 'on', attributes: unknown = { received_at: fresh, mode: 'full', private: 'discard' }) =>
  ({ entity_id: entityId, state, last_updated: fresh, attributes });
const report = {
  host: source, mode: 'full', load_1m: 0.42, memory_used_percent: 12.5, swap_used_mb: 0, on_ac: true, battery_percent: null,
  adapter_watts: null, uptime_hours: 1.5, agent_processes: 2, last_boot_at: '2026-12-01T08:30:00Z', last_boot_unclean: false,
  pstore_files: 0, watchdog_active: true, details: { last_boot_unclean: 'fixture', pstore_files: {}, watchdog_active: {} },
  cpu_busy_percent: 12.5, overloaded: false, overloaded_minutes_24h: 0, disk_free_gb: 123.4, disk_used_percent: 25,
  disk_fill_gb_per_day: -1, disk_full_in_days: null, inventory: { read_at: initial,
    components: { t3_code_server: { label: 'T3 Code', version: '1.2.3', kind: 't3' } },
    fleet_sync_status: { links_ok: true, pull_ok: true, pull_at: null, skills: null, hooks: null } },
  announce: true, removed: ['obsolete_tool'], t3_target: { version: '1.2.3', read_at: initial, published_at: initial,
    source: 'https://github.com/fixture-org/fixture-repo/releases/tag/v1.2.3' },
  t3_install: { running: false, interrupted: false, last: { result: 'installed', target: '1.2.3', after: '1.2.3', endedAt: initial } },
} as const;

type Ports = Parameters<typeof createV7HaFleetRest>[1];
type Connection = Exclude<Awaited<ReturnType<Ports['connectPinned']>>, 'wrong-peer'>;
type Peer = Parameters<Ports['connectPinned']>[0];
type Precondition = Parameters<Connection['compareAndPost']>[1];
type ReadBinding = Parameters<NonNullable<V7ReusableJournalPorts['ha']>['auto']['performRead']>[0];
type WriteBinding = Parameters<NonNullable<V7ReusableJournalPorts['ha']>['write']['performWrite']>[0];
type WriteInput = ReturnType<typeof v7HaWriteDeliverySchema.parse>;
type ReadInput = ReturnType<typeof v7HaAutoDeliverySchema.parse>;

const fixtureRequest = (socket: ReturnType<typeof connect>, peer: Peer, options: Parameters<Connection['read']>[0] |
  Parameters<Connection['compareAndPost']>[0], signal: AbortSignal) => new Promise<unknown>((resolve, reject) => {
  const get = options.method === 'GET';
  const req = request({ hostname: peer.name, port: peer.port, method: options.method, path: options.path, signal,
    createConnection: () => socket, headers: { accept: options.accept, 'accept-encoding': options.encoding,
      ...(get ? { authorization: options.authorization } : { 'content-type': options.contentType, 'content-length': options.body.byteLength }) } }, (res) => {
    const chunks: Buffer[] = [];
    let bytes = 0;
    res.on('data', (chunk: Buffer) => {
      bytes += chunk.byteLength;
      if (bytes > options.responseLimit) {
        resolve({ kind: 'too-large' });
        res.destroy();
      } else chunks.push(chunk);
    });
    res.once('end', () => { resolve({ kind: 'http', status: res.statusCode, body: Buffer.concat(chunks),
      encoding: res.headers['content-encoding'] === undefined || res.headers['content-encoding'] === 'identity' ? 'identity' : 'other' }); });
    res.once('error', reject);
  });
  req.once('error', reject);
  req.end(get ? undefined : options.body);
});
const fixtureDial = (pin: Peer, ca: string, targetPort: number, guards: Map<number, Precondition>, signal: AbortSignal) =>
  new Promise<Connection | 'wrong-peer'>((resolve, reject) => {
    const socket = connect({ ca, host: pin.address, port: targetPort, servername: pin.name, rejectUnauthorized: true,
      checkServerIdentity }, () => {
      const cert = new X509Certificate(socket.getPeerCertificate().raw);
      if (!socket.authorized || socket.remoteAddress !== pin.address || sha(ca) !== pin.caSha256 ||
        sha(cert.publicKey.export({ type: 'spki', format: 'der' })) !== pin.spki || targetPort !== pin.port) {
        resolve('wrong-peer');
        socket.destroy();
        return;
      }
      const port = requireValue(socket.localPort);
      resolve({ peer: pin, close: () => { guards.delete(port); socket.destroy(); },
        read: (options, bound) => fixtureRequest(socket, pin, options, bound),
        compareAndPost: (options, precondition, bound) => { guards.set(port, precondition); return fixtureRequest(socket, pin, options, bound); } });
    });
    const abort = () => { socket.destroy(new Error('Fixture dial expired')); };
    signal.addEventListener('abort', abort, { once: true });
    socket.once('close', () => { signal.removeEventListener('abort', abort); });
    socket.on('error', reject);
  });

const withTls = async (test: (world: Awaited<ReturnType<typeof startTls>>) => Promise<void>) => {
  const directory = await mkdtemp(join(tmpdir(), 'v7-ha-fleet-rest-'));
  try {
    const f = await startTls(directory);
    try { await test(f); }
    finally { await f.close(); }
  } finally { await rm(directory, { recursive: true, force: true }); }
};
const routesFor = (agent: string, webhook: string, count = 1) => ids.hosts.map((host) => {
  const inventory = Array.from({ length: count }, (_value, index) => `tool_${index}`);
  return { host, agent: host === source ? agent : randomUUID(), webhook: host === source ? webhook : nonce(),
    fixedOwned: ids.fixedIds(host), inventory, inventoryOwned: inventory };
});
const startTls = async (directory: string) => {
  const ca = await createV7FixtureAuthority(join(directory, 'ca'), 'ha-z8m.test');
  const [leaf, other] = await Promise.all([ca.leaf('intended'), ca.leaf('other')]);
  const trap = await startV7FixtureProvider(other, (_req, res) => { res.end(); });
  const agent = randomUUID();
  const bearer = nonce();
  const webhook = nonce();
  const policy = nonce();
  const guards = new Map<number, Precondition>();
  const reads: string[] = [];
  const effects: unknown[] = [];
  const knobs = { cut: false, noEffect: false, wrongPeer: false, revoked: false, redirect: false, failures: new Map<string, unknown>() };
  let receivedAt = initial;
  let revision = 0;
  const stateDigest = () => v7Digest('fixture-state', revision);
  const post = (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => { chunks.push(chunk); });
    req.once('end', () => {
      const guard = guards.get(req.socket.remotePort ?? -1);
      if (req.url !== `/api/webhook/${webhook}` || req.headers.authorization !== undefined || guard?.host !== source ||
        guard.mapping !== sha(wire({ host: source, agent, webhook })) || guard.stateDigest !== stateDigest()) {
        res.writeHead(412).end();
        return;
      }
      if (!knobs.noEffect) {
        const body: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        effects.push(body);
        revision++;
        receivedAt = fresh;
      }
      if (knobs.cut) res.destroy();
      else res.writeHead(200).end();
    });
  };
  const provider = await startV7FixtureProvider(leaf, (req, res) => {
    if (req.method === 'POST') { post(req, res); return; }
    if (req.method !== 'GET' || req.headers.authorization !== `Bearer ${bearer}` || !req.url) { res.writeHead(403).end(); return; }
    reads.push(req.url);
    if (knobs.redirect) { res.writeHead(302, { location: `https://127.0.0.1:${trap.peer.port}/trap` }).end(); return; }
    if (knobs.failures.has(req.url)) { res.end(JSON.stringify(knobs.failures.get(req.url))); return; }
    if (req.url === '/api/config') { res.end(JSON.stringify({ version: '2026.11.1', components: ['mqtt'], secret: bearer })); return; }
    if (req.url === '/api/services') { res.end(JSON.stringify([{ domain: 'mqtt', services: { publish: {} } }])); return; }
    const ingestHost = ids.hosts.find((host) => req.url === ids.ingestPath(host));
    if (ingestHost) {
      res.end(JSON.stringify({ triggers: [{ webhook_id: webhook, local_only: ingestHost !== 'node-portable' }] })); return;
    }
    const entityId = req.url.slice('/api/states/'.length);
    if (req.url !== ids.statePath(entityId) || !entityId) { res.writeHead(404).end(); return; }
    const isAlive = ids.hosts.some((host) => entityId === ids.aliveId(host));
    const isUpdate = ids.hosts.some((host) => entityId === ids.updateId(host));
    const state = isAlive ? (revision === 0 ? 'off' : 'on') : isUpdate ? 'Up to date' : '1.2.3';
    const attrs = isAlive ? { received_at: receivedAt, mode: 'full', secret: bearer } : entityId === ids.fleetTarget
      ? { received_at: receivedAt, host: source, read_at: initial, published_at: initial, source: report.t3_target.source } : { secret: webhook };
    res.end(JSON.stringify(providerState(entityId, state, attrs)));
  });
  const peer = v7HaFixturePeerIdentitySchema.parse({ name: 'ha-z8m.test', address: provider.peer.address, port: provider.peer.port,
    caSha256: sha(leaf.ca), spki: leaf.spki });
  const config = { peer, bearer, routes: routesFor(agent, webhook, 64), policy, targetAllowed: true };
  let now = start;
  const ports: Ports = { now: () => now, current: () => Promise.resolve(knobs.revoked ? 'revoked' : 'current'),
    connectPinned: (pin, signal) => fixtureDial(pin, leaf.ca, knobs.wrongPeer ? trap.peer.port : provider.peer.port, guards, signal) };
  return { directory, peer, config, agent, ports, knobs, reads, effects, provider, trap, stateDigest, now: () => now,
    advance: (delta: number) => { now += delta; }, close: () => Promise.all([provider.close(), trap.close()]) };
};

const context = (rest: ReturnType<typeof createV7HaFleetRest>, config: { peer: Peer; policy: string }, agent: string) => {
  const adapter = unwrap(rest);
  const scope = { installation: randomUUID(), tenant: randomUUID(), pool: randomUUID() };
  const { tenant } = scope;
  const caller = key(tenant, 'agent-signing');
  const audience = key(tenant, 'agent-reply');
  const owner = key(tenant, 'owner-signing');
  const executor = key(tenant, 'executor-signing');
  const recipient = key(tenant, 'executor-recipient');
  const bound = { ...scope, epoch: 1, agent, credential: randomUUID(), agentSigning: caller.spki,
    agentReply: audience.spki, ownerSigning: owner.spki, executor: randomUUID(), executorSigning: executor.spki, policy: config.policy };
  const common = { version: 1, peer: config.peer, manifest: adapter.manifest, origin: 'https://ha-z8m.test' } as const;
  const get = { ...common, method: 'GET', injection: 'bearer' } as const;
  const readBinding = (effect: ReadBinding['effect'], purpose: ReadBinding['purpose'] = 'verify'): ReadBinding => ({ ...bound, mode: 'auto',
    roster: nonce(), secret: randomUUID(), staticVersion: 1, executorRecipient: recipient.spki, effect, purpose });
  const configRead = { ...get, profile: 'ha.rest.preflight-config.v1', path: '/api/config', args: {} } as const;
  const services = { ...get, profile: 'ha.rest.preflight-services.v1', path: '/api/services', args: {} } as const;
  const ingest = (host: (typeof ids.hosts)[number]) => ({ ...get, profile: 'ha.rest.ingest-status.v1', path: ids.ingestPath(host), args: { host } } as const);
  const state = (host: (typeof ids.hosts)[number] = source, entityId = ids.aliveId(host)) => ({ ...get, profile: 'ha.rest.state-get.v1', path: ids.statePath(entityId),
    args: { host, entityId } } as const);
  const writeBinding = (stateDigest: string, payload: unknown = report): WriteBinding => ({ ...bound, mode: 'live-write', purpose: 'own-host-reporter',
    grant: nonce(), limit: 3, grantExpiresAt: start + 75_000,
    effect: v7HaReportEffectSchema.parse({ ...common, profile: 'ha.rest.report-submit.v1', method: 'POST', path: '/api/webhook/{enrolled-host}',
      precondition: 'fixture-state-digest-v1', injection: 'own-host-webhook', mapping: adapter.mapping(source), stateDigest,
      host: source, body: payload, bodyDigest: v7Digest('live-write-body', payload) }) });
  return { adapter, scope, caller, audience, owner, executor, recipient, get, common, readBinding, writeBinding, configRead, services, ingest, state };
};

const journalFixture = async (world: Awaited<ReturnType<typeof startTls>>) => {
  const f = context(createV7HaFleetRest(world.config, world.ports), world.config, world.agent);
  const tenant = f.scope.tenant;
  const verifier = key(tenant, 'owner-signing');
  const checkpoint = (body: V7ReusableCheckpoint) => v7Sign('fixture-checkpoint', tenant, body, verifier.private);
  let saved: ReturnType<typeof checkpoint> | undefined;
  const grants = new Map<string, ReadBinding>();
  const decisions = new Map<string, WriteBinding>();
  const current = () => ({ authorityExpiresAt: world.now() + 50_000, contact: { issuedAt: world.now(), expiresAt: world.now() + 8_000 } });
  const hooks = { writeChecks: 0, stopOnWriteCheck: 0 };
  const ha: NonNullable<V7ReusableJournalPorts['ha']> = {
    auto: { monotonicTime: () => performance.now(),
      readVerifiedCurrent: (_scope, { grant }) => {
        const binding = grants.get(grant);
        return Promise.resolve(world.knobs.revoked || !binding ? refusal() : ok({ binding, grant, ...current() }));
      }, performRead: f.adapter.read },
    write: { readVerifiedCurrent: (_scope, { job }) => {
      const binding = decisions.get(job);
      hooks.writeChecks++;
      return Promise.resolve(world.knobs.revoked || hooks.stopOnWriteCheck === hooks.writeChecks || !binding
        ? refusal() : ok({ binding, ...current() }));
    }, performWrite: f.adapter.write },
  };
  const ports: V7ReusableJournalPorts = { ha, trustedClockFloor: world.now, readVerifiedCurrent: () => Promise.resolve(refusal()),
    performApprovedRead: () => Promise.resolve(refusal()), receiptSigner: f.executor.private, decisionRecipient: f.recipient.private,
    readLatestAuthenticated: () => Promise.resolve(saved && v7Verify(saved, tenant, 'owner-signing', verifier.spki) ? ok(saved.body) : refusal()),
    compareAndCommit: (previous, next) => {
      if (saved?.body.head !== previous.head || next.previous !== previous.head || next.generation !== previous.generation + 1)
        return Promise.resolve(refusal());
      saved = checkpoint(next);
      return Promise.resolve(ok(true));
    } };
  const reopen = (overrides: Partial<V7ReusableJournalPorts> = {}) => unwrap(createV7ReusableJournal({ directory: world.directory, scope: f.scope,
    limits: { records: 64, bytes: v7MaxWireBytes } }, { ...ports, ...overrides }));
  const journal = reopen();
  saved = checkpoint(journal.genesisCheckpoint);
  unwrap(await journal.initialize());
  const grant = (binding: ReadBinding, limit = 1) => {
    const grant = v7Sign('auto-read-grant', tenant, { binding, limit, issuedAt: world.now(), expiresAt: world.now() + 25_000 }, f.owner.private);
    grants.set(v7SignedDigest(grant), binding);
    return grant;
  };
  const read = (grant: ReadInput['grant']): ReadInput => v7HaAutoDeliverySchema.parse({ grant, request: v7Sign('auto-read-request', tenant,
    { ...f.scope, mode: 'auto', grant: v7SignedDigest(grant), job: nonce(), nonce: nonce(), issuedAt: world.now(), expiresAt: world.now() + 10_000 }, f.caller.private) });
  const write = (binding: WriteBinding, decisionId = nonce()): WriteInput => {
    const intent = v7Sign('live-write-intent', tenant,
      { binding, job: nonce(), nonce: nonce(), issuedAt: world.now(), expiresAt: world.now() + 15_000 }, f.caller.private);
    decisions.set(intent.body.job, binding);
    const decision = v7Sign('live-write-decision', tenant, { intent: v7Digest('live-write-intent-wire', intent),
      decisionId, issuedAt: world.now(), expiresAt: world.now() + 5_000 }, f.owner.private);
    return v7HaWriteDeliverySchema.parse({ intent, decision });
  };
  const openReceipt = <T>(record: Parameters<typeof openV7Approval>[0], schema: z.ZodType<T>) =>
    openV7Approval(record, 'receipt', tenant, schema, { purpose: 'executor-signing', spki: f.executor.spki }, f.audience.private, 2048);
  let autoTail = Promise.resolve();
  const serialAuto = (delivery: ReadInput, bound: ReturnType<typeof v7EffectDeadline>) => {
    const result = autoTail.then(() => reopen().runAuto(wire(delivery), bound));
    autoTail = result.then(() => undefined, () => undefined);
    return result;
  };
  const contend = async <T>(run: (journal: ReturnType<typeof reopen>) => Promise<T>) => {
    const entered = latch();
    const release = latch();
    const pending = run(reopen({ readLatestAuthenticated: async () => {
      entered.resolve();
      await release.promise;
      return ports.readLatestAuthenticated(f.scope);
    } }));
    try {
      await Promise.race([entered.promise, pending.then(() => { throw new Error('Journal did not acquire the fixture lock'); })]);
      const competing = await run(reopen());
      release.resolve();
      return [await pending, competing] as const;
    } finally {
      release.resolve();
      await pending;
    }
  };
  return { ...f, journal, grant, read, write, reopen, hooks, ha, openReceipt, grants, decisions, serialAuto, contend,
    saved: () => requireValue(saved).body };
};

const deadline = v7EffectDeadline(start + 10_000);
const coords = () => ({ grant: nonce(), job: nonce(), nonce: nonce() });
const makeMock = () => {
  const peer: Peer = { name: 'ha-z8m.test', address: '127.0.0.1', port: 49_012, caSha256: nonce(), spki: nonce() };
  const agent = randomUUID();
  const bearer = nonce();
  const webhook = nonce();
  const input = { peer, bearer, routes: routesFor(agent, webhook), targetAllowed: true, policy: nonce() };
  const read = vi.fn<Connection['read']>(() => Promise.resolve(raw({ version: '2025.10.0', components: ['mqtt'] })));
  const compareAndPost = vi.fn<Connection['compareAndPost']>(() => Promise.resolve(raw(null)));
  const close = vi.fn();
  const connection = { peer, read, compareAndPost, close };
  const connectPinned = vi.fn<Ports['connectPinned']>(() => Promise.resolve(connection));
  const current = vi.fn<Ports['current']>(() => Promise.resolve('current'));
  const now = vi.fn(() => start);
  const ports = { now, current, connectPinned };
  return { ...context(createV7HaFleetRest(input, ports), input, agent), ports, input, connection, read, compareAndPost, close, bearer, webhook };
};

const projection = (value: unknown) => ({ status: 'ok', projection: value });
const rejected = (code: string) => ({ ok: false, error: { code } });

describe('Z8B scoped fleet HA REST', () => {
  it('meters repeated scheduled reads across restart and rechecks authority on replay', () => withTls(async (world) => {
    const f = await journalFixture(world);
    const grant = f.grant(f.readBinding(f.state(), 'scheduled-checkin'), 2);
    const one = f.read(grant);
    const receipt = unwrap(await f.journal.runAuto(wire(one)));
    const body = unwrap(await f.openReceipt(receipt, v7HaAutoReceiptSchema));
    expect(body.body.outcome).toEqual(projection({ upstreamStatus: 200, entityId: ids.aliveId(source), state: 'off', lastUpdated: fresh,
      attrs: { received_at: initial, mode: 'full' } }));
    const stranger = key(f.scope.tenant, 'agent-reply');
    expect((await openV7Approval(receipt, 'receipt', f.scope.tenant, v7HaAutoReceiptSchema,
      { purpose: 'executor-signing', spki: f.executor.spki }, stranger.private, 2048)).ok).toBe(false);
    expect((await openV7Approval(receipt, 'receipt', f.scope.tenant, v7HaAutoReceiptSchema,
      { purpose: 'executor-signing', spki: f.executor.spki }, f.audience.private)).ok).toBe(false);
    const journal = f.reopen();
    const two = f.read(grant);
    const [winner, loser] = await f.contend((instance) => instance.runAuto(wire(two)));
    const replay = unwrap(winner);
    expect(loser).toMatchObject(rejected('conflict'));
    expect(unwrap(await journal.runAuto(wire(two)))).toEqual(replay);
    expect(unwrap(await journal.runAuto(wire(one)))).toEqual(receipt);
    expect(await journal.runAuto(wire(f.read(grant)))).toMatchObject(rejected('conflict'));
    expect(f.saved().quotaTotals).toEqual([{ grant: v7SignedDigest(grant), spent: 2 }]);
    world.knobs.revoked = true;
    expect(await journal.runAuto(wire(one))).toMatchObject(rejected('approval_invalid'));
    expect(world.reads).toEqual([f.state().path, f.state().path]);
  }));

  it('opens only the proper TLS peer and never follows redirects or returns provider diagnostics', () => withTls(async (world) => {
    const f = await journalFixture(world);
    const run = async (binding: ReadBinding) => {
      const receipt = unwrap(await f.journal.runAuto(wire(f.read(f.grant(binding)))));
      return unwrap(await f.openReceipt(receipt, v7HaAutoReceiptSchema)).body.outcome;
    };
    expect(await run(f.readBinding(f.configRead))).toEqual(projection({ version: '2026.11.1', mqttLoaded: true }));
    expect(await run(f.readBinding(f.services))).toEqual(projection({ mqttPublish: true, notifyPresent: false }));
    expect(await run(f.readBinding(f.ingest(source)))).toEqual(projection({ upstreamStatus: 200, triggerCount: 1, localOnly: true }));
    const grant = f.grant(f.readBinding(f.state()));
    const alternate = f.read(grant);
    f.grants.set(v7SignedDigest(grant), { ...grant.body.binding, effect: { ...f.state(), peer: { ...world.peer, spki: nonce() } } });
    expect(await f.journal.runAuto(wire(alternate))).toMatchObject(rejected('approval_invalid'));
    expect(await run(f.readBinding(f.state(source, ids.aliveId(foreign))))).toEqual(fail('permission_denied'));
    expect(await run(f.readBinding({ ...f.configRead, peer: { ...world.peer, spki: nonce() } }))).toEqual(fail('permission_denied'));
    expect(await f.journal.runAuto(wire({ ...alternate, grant: { ...grant, body: { ...grant.body,
      binding: { ...grant.body.binding, effect: { ...f.state(), path: '/api/states' } } } } }))).toMatchObject(rejected('approval_invalid'));
    world.knobs.wrongPeer = true;
    expect(await run(f.readBinding(f.configRead))).toEqual(fail('permission_denied'));
    world.knobs.wrongPeer = false;
    world.knobs.redirect = true;
    expect(await run(f.readBinding(f.configRead))).toEqual({ ...fail('upstream_http'), upstreamStatus: 302 });
    expect(world.trap.requests).toHaveLength(0);
    expect(world.trap.connections.attempts).toBe(1);
    expect(world.provider.connections.serverNames).toEqual(Array.from({ length: 4 }, () => 'ha-z8m.test'));
    expect(world.reads).toEqual(['/api/config', '/api/services', ids.ingestPath(source), '/api/config']);
  }));

  it('accepts one exact approved POST under concurrency and proves a separately granted fresh check-in', () => withTls(async (world) => {
    const f = await journalFixture(world);
    const accepted = f.write(f.writeBinding(world.stateDigest()));
    const [winner, loser] = await f.contend((instance) => instance.runWrite(wire(accepted)));
    const one = unwrap(winner);
    expect(loser).toMatchObject(rejected('conflict'));
    expect(unwrap(await f.reopen().runWrite(wire(accepted)))).toEqual(one);
    const opened = unwrap(await f.openReceipt(one, v7HaWriteReceiptSchema));
    expect(opened.body.outcome).toEqual(projection({ upstreamStatus: 200, accepted: true }));
    expect(world.effects).toEqual([report]);
    expect(f.saved().quotaTotals).toEqual([{ grant: accepted.intent.body.binding.grant, spent: 1 }]);
    expect(await f.journal.runWrite(wire(f.write(f.writeBinding(world.stateDigest()), accepted.decision.body.decisionId))))
      .toMatchObject(rejected('conflict'));
    const reads = [f.state(), f.state(source, ids.updateId(source)), f.state(source, ids.fleetTarget)];
    const saved = new Map(reads.map((effect) => [effect.path, f.read(f.grant(f.readBinding(effect, 'rest-exact-snapshot')))]));
    const dispatch = vi.fn<Parameters<typeof f.adapter.createPass>[1]>(async (effect, purpose, bound) => {
      expect(bound.at).toBe(start + 10_000);
      const authorized = requireValue(saved.get(effect.path));
      expect(authorized.grant.body.binding.purpose).toBe(purpose);
      const sealed = unwrap(await f.serialAuto(authorized, bound));
      const receipt = unwrap(await openV7Approval(sealed, 'receipt', f.scope.tenant, v7HaAutoReceiptSchema,
        { purpose: 'executor-signing', spki: f.executor.spki }, f.audience.private, 2048));
      return receipt.body.outcome;
    });
    const snapshot = unwrap(f.adapter.createPass({ purpose: 'rest-exact-snapshot', reads, host: source,
      previousReceivedAt: initial, closesBecause: 'lost_read_stream' }, dispatch));
    expect(await snapshot(v7EffectDeadline(start + 20_000))).toMatchObject({ ok: true, value: { evidence: 'rest_exact_snapshot' } });
    expect(await snapshot(deadline)).toMatchObject({ ok: false, error: fail('replay_conflict') });
    expect(world.reads.toSorted()).toEqual(reads.map((effect) => effect.path).sort());
    expect(f.saved().quotaTotals.map((debit) => debit.spent)).toEqual([1, 1, 1, 1]);
    world.knobs.revoked = true;
    expect(await f.reopen().runWrite(wire(accepted))).toMatchObject(rejected('approval_invalid'));
    expect(world.effects).toHaveLength(1);
  }));

  it('refuses substituted body, host mapping, principal and precondition without replacing the approved guard', () => withTls(async (world) => {
    const f = await journalFixture(world);
    const binding = f.writeBinding(world.stateDigest());
    const { effect } = binding;
    expect(effect.profile).toBe('ha.rest.report-submit.v1');
    if (effect.profile !== 'ha.rest.report-submit.v1') throw new Error('Wrong fixture profile');
    const approved = f.write(binding);
    const altered = { ...approved, intent: { ...approved.intent, body: { ...approved.intent.body,
      binding: { ...binding, effect: { ...effect, body: { ...effect.body, disk_free_gb: 13 } } } } } };
    expect(await f.journal.runWrite(wire(altered))).toMatchObject(rejected('approval_invalid'));
    const changedCurrent = f.write(binding);
    f.decisions.set(changedCurrent.intent.body.job, { ...binding, effect: { ...effect, stateDigest: nonce() } });
    expect(await f.journal.runWrite(wire(changedCurrent))).toMatchObject(rejected('approval_invalid'));
    for (const [bad, code] of [[{ ...binding, agent: randomUUID() }, 'permission_denied'],
      [{ ...binding, effect: { ...effect, mapping: nonce() } }, 'permission_denied'],
      [{ ...binding, effect: { ...effect, stateDigest: nonce() } }, 'upstream_http']] as const) {
      const delivery = f.write({ ...bad, grant: nonce() });
      const receipt = unwrap(await f.journal.runWrite(wire(delivery)));
      const outcome = unwrap(await f.openReceipt(receipt, v7HaWriteReceiptSchema)).body.outcome;
      expect(outcome).toMatchObject(fail(code));
    }
    expect(world.provider.requests).toHaveLength(1);
    expect(world.effects).toHaveLength(0);
  }));

  it.each(['before', 'after'] as const)('never resends after a cut %s the effect', (phase) => withTls(async (world) => {
    const f = await journalFixture(world);
    const original = f.write(f.writeBinding(world.stateDigest()));
    f.hooks.stopOnWriteCheck = phase === 'before' ? 2 : 0;
    world.knobs.cut = phase === 'after';
    expect(await f.journal.runWrite(wire(original))).toMatchObject(rejected('uncertain_outcome'));
    expect(await f.reopen().runWrite(wire(original))).toMatchObject(rejected('uncertain_outcome'));
    world.advance(90_000);
    unwrap(await f.reopen().compact());
    const next = f.write({ ...f.writeBinding(world.stateDigest()), grantExpiresAt: world.now() + 75_000 });
    expect(await f.reopen().runWrite(wire(next))).toMatchObject(rejected('uncertain_outcome'));
    expect(world.provider.requests).toHaveLength(phase === 'before' ? 0 : 1);
    expect(world.effects).toHaveLength(phase === 'before' ? 0 : 1);
  }));

  it('does not equate transport acceptance or a stale alive timestamp to a completed report', () => withTls(async (world) => {
    const f = await journalFixture(world);
    world.knobs.noEffect = true;
    const accepted = unwrap(await f.journal.runWrite(wire(f.write(f.writeBinding(world.stateDigest())))));
    expect(unwrap(await f.openReceipt(accepted, v7HaWriteReceiptSchema)).body.outcome).toEqual(projection({ upstreamStatus: 200, accepted: true }));
    const binding = f.readBinding(f.state(), 'rest-exact-snapshot');
    const delivery = f.read(f.grant(binding));
    expect(await f.journal.runAuto(wire(delivery))).toMatchObject(rejected('approval_invalid'));
    expect(await f.journal.runAuto(wire(delivery), v7EffectDeadline(start))).toMatchObject(rejected('approval_invalid'));
    expect(v7HaAutoDeliverySchema.safeParse({ ...delivery, grant: f.grant(binding, 2) }).success).toBe(false);
    expect(v7HaAutoDeliverySchema.safeParse({ ...delivery, request: { ...delivery.request,
      body: { ...delivery.request.body, expiresAt: start + 10_001 } } }).success).toBe(false);
    expect(world.reads).toEqual([]);
    world.knobs.failures.set(f.state().path, providerState(ids.aliveId(source), 'on', { received_at: initial }));
    const pass = unwrap(f.adapter.createPass({ purpose: 'rest-exact-snapshot', host: source, previousReceivedAt: initial,
      closesBecause: 'resubscribe_required', reads: [f.state(), f.state(source, ids.updateId(source))] }, async (effect, purpose, bound) => {
      const delivery = f.read(f.grant(f.readBinding(effect, purpose)));
      const sealed = unwrap(await f.serialAuto(delivery, bound));
      return unwrap(await openV7Approval(sealed, 'receipt', f.scope.tenant, v7HaAutoReceiptSchema,
        { purpose: 'executor-signing', spki: f.executor.spki }, f.audience.private, 2048)).body.outcome;
    }));
    expect(await pass(deadline)).toMatchObject({ ok: false, error: fail('upstream_invalid') });
    expect(world.effects).toHaveLength(0);
  }));

  it('performs the full 445 exact reads, with no overflow or aggregate request', () => withTls(async (world) => {
    const f = context(createV7HaFleetRest(world.config, world.ports), world.config, world.agent);
    const states = world.config.routes.flatMap((entry) => [...entry.fixedOwned, ...entry.inventory.map((key) => ids.inventoryId(entry.host, key))]
      .map((id) => f.state(entry.host, id)));
    states.push(f.state(source, ids.fleetTarget));
    expect(states).toHaveLength(445);
    const reads = [f.configRead, f.services, ...ids.hosts.map(f.ingest), ...states];
    let active = 0;
    let peak = 0;
    const dispatch = vi.fn<Parameters<typeof f.adapter.createPass>[1]>(async (effect, purpose, bound, signal) => {
      active++;
      peak = Math.max(peak, active);
      try {
        expect(signal.aborted).toBe(false);
        expect(bound.at).toBe(start + 90_000);
        return unwrap(await f.adapter.read(f.readBinding(effect, purpose), bound, coords()));
      } finally { active--; }
    });
    const plan = { purpose: 'verify', hosts: ids.hosts, includeTarget: true, reads };
    expect(f.adapter.createPass({ ...plan, reads: [...states, f.state(source, 'sensor.unsupported')] }, dispatch).ok).toBe(false);
    expect(f.adapter.createPass({ ...plan, reads: [...states, states[0]] }, dispatch).ok).toBe(false);
    expect(f.adapter.createPass({ ...plan, reads: reads.slice(1) }, dispatch).ok).toBe(false);
    expect(world.reads).toEqual([]);
    const verify = unwrap(f.adapter.createPass(plan, dispatch));
    const result = unwrap(await verify(v7EffectDeadline(start + 100_000)));
    expect(result.projections).toHaveLength(452);
    expect(peak).toBe(8);
    expect(world.reads.toSorted()).toEqual(reads.map((effect) => effect.path).sort());
  }), 20_000);

  it('binds compiled WebSocket canaries to one session without exposing them over REST', async () => {
    const f = makeMock();
    const session = randomUUID();
    const base = f.writeBinding(nonce());
    const body = { domain: 'input_boolean', service: 'turn_on', target: { entity_id: 'input_boolean.ztab_z8m_canary' }, service_data: {} } as const;
    const on = { ...f.common, origin: 'wss://ha-z8m.test', path: '/api/websocket', session, injection: 'auth-frame',
      profile: 'ha.wss.canary-on.v1', command: 'call_service', body, stateDigest: nonce(), precondition: 'fixture-state-digest-v1',
      bodyDigest: v7Digest('live-write-body', body) } as const;
    const offBody = { ...body, service: 'turn_off' } as const;
    const off = { ...on, profile: 'ha.wss.canary-off.v1', body: offBody, bodyDigest: v7Digest('live-write-body', offBody) } as const;
    const valid = { ...base, effect: on, purpose: 'synthetic-canary', session } as const;
    expect(unwrap(await f.adapter.write(valid, deadline, { ...coords(), grant: base.grant }))).toEqual(fail('unsupported_operation'));
    expect(unwrap(await f.adapter.write({ ...valid, effect: off }, deadline, { ...coords(), grant: base.grant })))
      .toEqual(fail('unsupported_operation'));
    for (const binding of [{ ...valid, session: randomUUID() }, { ...valid, purpose: 'own-host-reporter' },
      { ...valid, effect: { ...on, body: offBody } }, { ...valid, effect: { ...off, body } }, { ...base, session }]) {
      const intent = v7Sign('live-write-intent', f.scope.tenant, { binding, job: nonce(), nonce: nonce(),
        issuedAt: start, expiresAt: start + 5000 }, f.caller.private);
      const decision = v7Sign('live-write-decision', f.scope.tenant, { intent: v7Digest('live-write-intent-wire', intent),
        decisionId: nonce(), issuedAt: start, expiresAt: start + 1000 }, f.owner.private);
      expect(v7HaWriteDeliverySchema.safeParse({ intent, decision }).success).toBe(false);
    }
    expect(f.ports.connectPinned).not.toHaveBeenCalled();
  });

  it('matches registry projections to the compiled command and enrolled host', () => {
    const f = makeMock();
    const common = { ...f.common, origin: 'wss://ha-z8m.test', path: '/api/websocket', session: randomUUID(), injection: 'auth-frame',
      args: { host: source } } as const;
    const device = v7HaReadEffectSchema.parse({ ...common, profile: 'ha.wss.device-index.v1', command: 'config/device_registry/list' });
    const entity = v7HaReadEffectSchema.parse({ ...common, profile: 'ha.wss.entity-index.v1', command: 'config/entity_registry/list' });
    const deviceResult = v7HaReadOutcomeSchema.parse(projection({ host: foreign, present: true }));
    const row = { host: source, fixed: Object.fromEntries(ids.fixedIds(source).map((id) => [id, 'owned'])),
      inventoryKeys: ['one', 'two'], nonFixedCount: 2 };
    const entityResult = v7HaReadOutcomeSchema.parse(projection(row));
    expect(v7HaReadOutcomeMatches(device, deviceResult)).toBe(false);
    expect(v7HaReadOutcomeMatches(device, entityResult)).toBe(false);
    expect(v7HaReadOutcomeMatches(entity, deviceResult)).toBe(false);
    expect(v7HaReadOutcomeMatches(entity, entityResult)).toBe(true);
    expect(v7HaReadOutcomeSchema.safeParse(projection({ ...row, inventoryKeys: ['two', 'one'] })).success).toBe(false);
  });

  it('withholds HA journal receipts for mismatched projections and revoked authority', () => withTls(async (world) => {
    const f = await journalFixture(world);
    const runRead = async (performRead: typeof f.ha.auto.performRead) => {
      const delivery = f.read(f.grant(f.readBinding(f.state())));
      const journal = f.reopen({ ha: { ...f.ha, auto: { ...f.ha.auto, performRead } } });
      expect(await journal.runAuto(wire(delivery))).toMatchObject(rejected('uncertain_outcome'));
    };
    await runRead(() => Promise.resolve(refusal()));
    const wrong = v7HaReadOutcomeSchema.parse(projection({ version: '2026.11.1', mqttLoaded: true }));
    await runRead(() => Promise.resolve(ok(wrong)));
    await runRead(() => {
      world.knobs.revoked = true;
      return Promise.resolve(ok(fail('authority_revoked')));
    });
    world.knobs.revoked = false;
    const intent = f.write(f.writeBinding(world.stateDigest()));
    const journal = f.reopen({ ha: { ...f.ha, write: { ...f.ha.write,
      performWrite: () => Promise.resolve(ok({ status: 'ok', projection: { accepted: true } } as const)) } } });
    expect(await journal.runWrite(wire(intent))).toMatchObject(rejected('uncertain_outcome'));
    expect(world.provider.requests).toHaveLength(0);
  }));

  it('limits fallback to one current pass for eligible read-stream closures', async () => {
    const f = makeMock();
    const alive = f.state();
    const update = f.state(source, ids.updateId(source));
    const reads = [alive, update];
    const plan = { purpose: 'rest-exact-snapshot', host: source, previousReceivedAt: initial, reads } as const;
    const out = (effect: typeof alive) => ({ status: 'ok', projection: { upstreamStatus: 200, entityId: effect.args.entityId,
      state: effect.path === alive.path ? 'on' : 'Up to date', lastUpdated: fresh,
      attrs: effect.path === alive.path ? { received_at: fresh } : {} } } as const);
    const dispatch = vi.fn<Parameters<typeof f.adapter.createPass>[1]>((effect) => Promise.resolve(out(f.state(source,
      effect.profile === 'ha.rest.state-get.v1' ? effect.args.entityId : 'sensor.invalid'))));
    for (const closesBecause of ['upstream_auth', 'permission_denied', 'authority_expired', 'uncertain_outcome', 'upstream_invalid']) {
      expect(f.adapter.createPass({ ...plan, closesBecause }, dispatch).ok).toBe(false);
    }
    expect(f.adapter.createPass({ ...plan, reads: [alive, f.state(foreign, ids.updateId(foreign))], closesBecause: 'read_over_limit' }, dispatch).ok).toBe(false);
    expect(dispatch).not.toHaveBeenCalled();
    const create = (read: Parameters<typeof f.adapter.createPass>[1] = dispatch) =>
      unwrap(f.adapter.createPass({ ...plan, closesBecause: 'lost_read_stream' }, read));
    const expired = create();
    expect(await expired(v7EffectDeadline(start))).toMatchObject({ ok: false, error: fail('deadline_exceeded') });
    expect(dispatch).not.toHaveBeenCalled();
    expect(await expired(deadline)).toMatchObject({ ok: false, error: fail('replay_conflict') });
    expect(await create(() => Promise.resolve(fail('authority_expired')))(deadline)).toMatchObject({ ok: false, error: fail('authority_expired') });
    expect(await create(() => Promise.resolve({ status: 'ok', projection: { upstreamStatus: 404, entityId: ids.aliveId(source), missing: true } }))(deadline))
      .toMatchObject({ ok: false, error: fail('upstream_invalid') });
    const healthy = create();
    expect(unwrap(await healthy(deadline)).evidence).toBe('rest_exact_snapshot');
    expect(dispatch).toHaveBeenCalledTimes(2);
    f.ports.now.mockReturnValue(start);
    const late = create((effect) => {
      f.ports.now.mockReturnValue(deadline.at);
      return Promise.resolve(effect.profile === 'ha.rest.state-get.v1' ? out(f.state(source, effect.args.entityId)) : fail('unsupported_operation'));
    });
    expect(await late(deadline)).toMatchObject({ ok: false, error: fail('deadline_exceeded') });
  });

  it('projects only bounded valid REST responses and classifies malformed provider data', async () => {
    const f = makeMock();
    const get = async (effect: ReturnType<typeof v7HaRestReadEffectSchema.parse>, reply: unknown) => {
      f.read.mockResolvedValueOnce(reply);
      return unwrap(await f.adapter.read(f.readBinding(effect), deadline, coords()));
    };
    const config = f.configRead;
    const service = f.services;
    const ingest = f.ingest(source);
    const alive = f.state();
    const update = f.state(source, ids.updateId(source));
    const target = f.state(source, ids.fleetTarget);
    const utf8 = (text: string) => ({ ...raw(null), body: Buffer.from(text) });
    for (const [effect, result, code] of [
      [config, raw({ version: '2025.9.9', components: ['mqtt'] }), 'unsupported_ha_version'],
      [config, raw({ version: '2024.12.0', components: ['mqtt'] }), 'unsupported_ha_version'],
      [config, raw({ version: '2025.10.0', components: [] }), 'mqtt_unavailable'],
      [config, raw({ version: '2025.10.0', components: [1] }), 'upstream_invalid'],
      [config, raw({ version: '2025.10.0', components: Array.from({ length: 2049 }, () => 'mqtt') }), 'upstream_too_large'],
      [config, raw({ version: '2026.1', components: ['mqtt'] }), 'upstream_invalid'],
      [config, utf8(''), 'upstream_invalid'],
      [config, utf8('not json'), 'upstream_invalid'],
      [config, utf8('{"nested":{"duplicate":1,"dupli\\u0063ate":2}}'), 'upstream_invalid'],
      [config, utf8(`${'['.repeat(17)}null${']'.repeat(17)}`), 'upstream_invalid'],
      [config, { ...raw(null), body: Uint8Array.of(0xff) }, 'upstream_invalid'],
      [config, { kind: 'too-large' }, 'upstream_too_large'],
      [config, { ...raw(null), encoding: 'other' }, 'upstream_invalid'],
      [config, { ...raw(null), body: new Uint8Array(256 * 1024 + 1) }, 'upstream_too_large'],
      [config, { kind: 'state-mismatch' }, 'permission_denied'],
      [config, { kind: 'surprise' }, 'upstream_invalid'],
      [config, raw({ secret: f.bearer }, 503), 'upstream_unavailable'],
      [service, raw({ mqtt: { publish: {} } }), 'upstream_invalid'],
      [service, raw([{ domain: 'mqtt', services: { publish: false } }]), 'upstream_invalid'],
      [service, raw([{ domain: 'mqtt', services: { publish: {} } }, { domain: 'mqtt', services: {} }]), 'upstream_invalid'],
      [service, raw([{ domain: 'mqtt', services: {} }]), 'mqtt_publish_missing'],
      [service, raw(Array.from({ length: 257 }, (_x, index) => ({ domain: `d${index}`, services: {} }))), 'upstream_too_large'],
      [service, raw([{ domain: 'mqtt', services: Object.fromEntries(Array.from({ length: 4097 }, (_x, i) => [`s${i}`, {}])) }]), 'upstream_too_large'],
      [ingest, raw({ triggers: [], trigger: [] }), 'upstream_invalid'],
      [ingest, raw({ triggers: Array.from({ length: 17 }, () => ({})) }), 'upstream_too_large'],
      [ingest, raw({ triggers: [{ webhook_id: f.webhook, local_only: 'false' }] }), 'upstream_invalid'],
      [alive, { ...raw(null), body: new Uint8Array(16 * 1024 + 1) }, 'upstream_too_large'],
      [alive, raw(providerState(ids.aliveId(foreign))), 'upstream_invalid'],
      [alive, raw(providerState(ids.aliveId(source), 'a'.repeat(256))), 'upstream_invalid'],
      [alive, raw(providerState(ids.aliveId(source), f.bearer)), 'upstream_invalid'],
      [alive, raw(providerState(ids.aliveId(source), `%25${f.webhook.charCodeAt(0).toString(16)}${f.webhook.slice(1)}`)), 'upstream_invalid'],
      [alive, raw(providerState(ids.aliveId(source), Buffer.from(f.webhook).toString('base64'))), 'upstream_invalid'],
      [alive, raw(providerState(ids.aliveId(source), 'off\u0000')), 'upstream_invalid'],
      [update, raw(providerState(ids.updateId(source), 'raw reason')), 'upstream_invalid'],
      [target, raw(providerState(ids.fleetTarget, '1.2.3', { host: foreign })), 'upstream_invalid'],
      [target, raw(providerState(ids.fleetTarget, 'unknown', { host: source })), 'upstream_invalid'],
    ] as const) expect(await get(effect, result)).toEqual(fail(code));
    expect(await get(config, raw({ message: f.bearer }, 401))).toEqual({ ...fail('upstream_auth'), upstreamStatus: 401 });
    expect(await get(config, raw({ message: f.bearer }, 403))).toEqual({ ...fail('upstream_auth'), upstreamStatus: 403 });
    expect(await get(ingest, raw({ message: f.webhook }, 404))).toEqual(projection({ upstreamStatus: 404, triggerCount: 0, localOnly: null }));
    expect(await get(alive, raw(null, 404))).toEqual(projection({ upstreamStatus: 404, entityId: ids.aliveId(source), missing: true }));
    expect(await get(ingest, raw({ trigger: [{ webhook_id: f.webhook, local_only: false }, { webhook_id: 7 }] })))
      .toEqual(projection({ upstreamStatus: 200, triggerCount: 1, localOnly: false }));
    expect(await get(ingest, raw({ unrelated: f.webhook }))).toEqual(projection({ upstreamStatus: 200, triggerCount: 0, localOnly: null }));
    expect(await get(ingest, raw({ trigger: [{ webhook_id: f.webhook }] }))).toEqual(projection({ upstreamStatus: 200, triggerCount: 1, localOnly: true }));
    expect(await get(service, raw([{ domain: 'mqtt', services: { publish: {} } }, { domain: 'notify', services: { mobile_app_fixture_phone: {} } }])))
      .toEqual(projection({ mqttPublish: true, notifyPresent: true }));
    expect(await get(alive, raw(providerState(ids.aliveId(source), 'unknown', { received_at: 'yesterday', mode: 'arbitrary' }))))
      .toEqual(projection({ upstreamStatus: 200, entityId: ids.aliveId(source), state: 'unknown', lastUpdated: fresh, attrs: {} }));
    expect(await get(target, raw(providerState(ids.fleetTarget, '1.2.3', { host: source, source: `${report.t3_target.source}?ignored=1`,
      received_at: '2026-12-01T11:00:01.000+01:00' })))).toEqual(projection({ upstreamStatus: 200, entityId: ids.fleetTarget,
      state: '1.2.3', lastUpdated: fresh, attrs: { host: source, received_at: fresh } }));
  });

  it('validates fixture pins, canonical selectors, authority and deadlines before reading', async () => {
    const f = makeMock();
    const run = (binding: ReadBinding = f.readBinding(f.configRead)) => f.adapter.read(binding, deadline, coords()).then(unwrap);
    const foreignAddress = { ...f.input.peer, address: '127.0.0.2' };
    expect(createV7HaFleetRest({ ...f.input, peer: foreignAddress }, f.ports).ok).toBe(false);
    expect(createV7HaFleetRest({ ...f.input, routes: [...f.input.routes.slice(0, 4), f.input.routes[0]] }, f.ports).ok).toBe(false);
    expect(v7HaRestReadEffectSchema.safeParse({ ...f.ingest(source), path: '/api/config/automation/config/foreign' }).success).toBe(false);
    expect(v7HaRestReadEffectSchema.safeParse({ ...f.state(), path: '/api/states/../config' }).success).toBe(false);
    expect(v7HaReadEffectSchema.safeParse({ ...f.configRead, profile: 'ha.wss.get_states.v1' }).success).toBe(false);
    expect(await run({ ...f.readBinding(f.configRead), policy: nonce() })).toEqual(fail('permission_denied'));
    expect(await run(f.readBinding(f.configRead, 'scheduled-checkin'))).toEqual(fail('permission_denied'));
    expect(await run(f.readBinding(f.state(foreign), 'scheduled-checkin'))).toEqual(fail('permission_denied'));
    expect(await run(f.readBinding(f.state(foreign, ids.fleetTarget)))).toEqual(fail('permission_denied'));
    expect(await run(f.readBinding(f.state(source, 'sensor.node_hub_tool_2_version')))).toEqual(fail('permission_denied'));
    expect(await run(f.readBinding(f.state(source, ids.inventoryId(source, 'tool_0')), 'scheduled-checkin'))).toEqual(fail('permission_denied'));
    expect(await run(f.readBinding({ ...f.common, origin: 'wss://ha-z8m.test', path: '/api/websocket', session: randomUUID(),
      injection: 'auth-frame', profile: 'ha.wss.preflight-config.v1', command: 'get_config', args: {} }))).toEqual(fail('unsupported_operation'));
    const missingHost = { ...f.input, routes: f.input.routes.filter((entry) => entry.host !== source) };
    const adapter = unwrap(createV7HaFleetRest(missingHost, f.ports));
    const verify = (effect: ReadBinding['effect']) => adapter.read(f.readBinding({ ...effect, manifest: adapter.manifest }), deadline, coords()).then(unwrap);
    expect(await verify(f.state())).toEqual(fail('permission_denied'));
    expect(await verify(f.ingest(source))).toEqual(fail('permission_denied'));
    expect(await f.adapter.read(f.readBinding(f.configRead), deadline, { ...coords(), nonce: 'invalid' }).then(unwrap)).toEqual(fail('invalid_input'));
    f.ports.now.mockReturnValueOnce(start + 10_000);
    expect(await run()).toEqual(fail('deadline_exceeded'));
    f.ports.current.mockResolvedValueOnce('expired');
    expect(await run()).toEqual(fail('authority_expired'));
    f.ports.current.mockResolvedValueOnce('current').mockResolvedValueOnce('revoked');
    expect(await run()).toEqual(fail('authority_revoked'));
    f.ports.connectPinned.mockResolvedValueOnce({ ...f.connection, peer: foreignAddress });
    expect(await run()).toEqual(fail('permission_denied'));
    f.ports.connectPinned.mockResolvedValueOnce({ ...f.connection, peer: { ...f.input.peer, spki: nonce() } });
    expect(await run()).toEqual(fail('permission_denied'));
    f.ports.connectPinned.mockRejectedValueOnce(new Error(f.bearer));
    expect(await run()).toEqual(fail('upstream_unavailable'));
    expect(f.read).not.toHaveBeenCalled();
    f.ports.now.mockReturnValueOnce(start).mockReturnValueOnce(start + 10_001);
    expect(await run()).toEqual(fail('deadline_exceeded'));
    f.ports.current.mockResolvedValueOnce('current').mockResolvedValueOnce('current').mockResolvedValueOnce('revoked');
    expect(await run()).toEqual(fail('authority_revoked'));
    expect(f.read).toHaveBeenCalledTimes(1);
  });

  it('closes a TLS connection returned after its deadline without releasing a credential', async () => {
    const f = makeMock();
    const control = new AbortController();
    const entered = latch();
    const pending = latch();
    const timer = vi.spyOn(AbortSignal, 'timeout').mockReturnValue(control.signal);
    f.ports.connectPinned.mockImplementationOnce(async () => {
      entered.resolve();
      await pending.promise;
      return f.connection;
    });
    try {
      const attempt = f.adapter.read(f.readBinding(f.configRead), deadline, coords());
      await entered.promise;
      control.abort();
      expect(unwrap(await attempt)).toEqual(fail('deadline_exceeded'));
      pending.resolve();
      await pending.promise;
      await Promise.resolve();
      expect(f.close).toHaveBeenCalledOnce();
      expect(f.read).not.toHaveBeenCalled();
    } finally {
      pending.resolve();
      timer.mockRestore();
    }
  });

  it('keeps the same closed fleet identities and source-only target authorization', () => {
    const hosts = ['node-hub', 'node-exec', 'node-research', 'node-build', 'node-portable'];
    expect(ids.hosts).toEqual(hosts);
    expect(haHostSchema.options).toEqual(hosts);
    const f = makeMock();
    const signed = f.writeBinding(nonce()).effect;
    for (const host of ['', 'node-unknown', 'node_hub', 'NODE-HUB']) {
      expect(haHostSchema.safeParse(host).success).toBe(false);
      expect(v7HaRestReadEffectSchema.safeParse({ ...f.ingest(source), args: { host } }).success).toBe(false);
    }
    for (const host of haHostSchema.options) {
      const target = host === 'node-hub';
      expect(haCheckinIds(host, true).includes(ids.fleetTarget)).toBe(target);
      expect(haCheckinIds(host, false).includes(ids.fleetTarget)).toBe(false);
      expect(ids.fixedIds(host).some((id) => id.endsWith('_unclean_boot_notified'))).toBe(host !== 'node-portable');
      expect(v7HaReportEffectSchema.safeParse({ ...signed, host, body: { ...report, host } }).success).toBe(target);
      expect(v7HaReportEffectSchema.safeParse({ ...signed, host, body: { ...report, host, t3_target: undefined } }).success).toBe(true);
    }
  });

  it('bounds and validates the exact reporter payload before any request', async () => {
    const f = makeMock();
    const binding = f.writeBinding(nonce());
    const signed = v7HaReportEffectSchema.parse(binding.effect);
    const oversized = { ...report, inventory: { ...report.inventory, components: Object.fromEntries(Array.from({ length: 64 }, (_x, i) =>
      [`tool_${i}`, { kind: 't3', detail: '\u0001'.repeat(200), label: 'x'.repeat(64), version: 'x'.repeat(64) }])) } };
    const invalidPayloads = [oversized, { ...report, host: foreign }, { ...report, mode: 'inventory' },
      { ...report, on_ac: 'true' }, { ...report, battery_percent: 101 }, { ...report, disk_free_gb: -1 }, { ...report, agent_processes: 1.5 },
      { ...report, last_boot_at: '2026-12-01T10:00:00' }, { ...report, announce: false }, { ...report, removed: ['obsolete_tool', 'obsolete_tool'] },
      { ...report, removed: ['t3_code_server'] }, { ...report, t3_install: { ...report.t3_install, running: true, interrupted: true } },
      { ...report, t3_target: { ...report.t3_target, source: 'https://github.com/wrong/repo/releases/tag/v1.2.3' } },
      { ...report, details: { ...report.details, pstore_files: Object.fromEntries(Array.from({ length: 13 }, (_x, i) => [`file_${i}`, 'x'])) } },
      { ...report, inventory: { ...report.inventory, components: { invalid__key: report.inventory.components.t3_code_server } } },
      { ...report, extra: true }];
    const broad = { ...signed, path: '/api/webhook/arbitrary' };
    expect(v7HaReportEffectSchema.safeParse(broad).success).toBe(false);
    expect(v7HaReportEffectSchema.safeParse({ ...signed, host: foreign }).success).toBe(false);
    for (const [index, body] of invalidPayloads.entries()) {
      expect(v7HaReportEffectSchema.safeParse({ ...signed, body }).success, `payload case ${index}`).toBe(false);
    }
    const run = (params: WriteBinding = binding) => f.adapter.write(params, deadline, { ...coords(), grant: params.grant });
    expect(unwrap(await run({ ...binding, effect: { ...signed, bodyDigest: nonce() } }))).toEqual(fail('invalid_input'));
    expect(unwrap(await f.adapter.write(binding, deadline, coords()))).toEqual(fail('invalid_input'));
    expect(f.ports.connectPinned).not.toHaveBeenCalled();
    for (const [response, code] of [[{ kind: 'state-mismatch' }, 'permission_denied'],
      [raw(null, 302), 'upstream_http'], [raw(null, 401), 'upstream_auth']] as const) {
      f.compareAndPost.mockResolvedValueOnce(response);
      expect(unwrap(await run())).toMatchObject(fail(code));
    }
    for (const response of [{ kind: 'too-large' }, { ...raw({}), body: new Uint8Array(1025) }, raw(null, 503)]) {
      f.compareAndPost.mockResolvedValueOnce(response);
      expect(await run()).toMatchObject(rejected('uncertain_outcome'));
    }
    f.ports.current.mockResolvedValueOnce('current').mockResolvedValueOnce('current').mockResolvedValueOnce('expired');
    expect(await run()).toMatchObject(rejected('uncertain_outcome'));
    expect(unwrap(await run())).toEqual(projection({ upstreamStatus: 200, accepted: true }));
  });
});
