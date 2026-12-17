import {
  createCipheriv, createDecipheriv, createHash, generateKeyPairSync, randomBytes, randomUUID, sign, verify, X509Certificate, type KeyObject,
} from 'node:crypto';
import { createServer, request } from 'node:https';
import { checkServerIdentity } from 'node:tls';

import { getRequestListener } from '@hono/node-server';
import { describe, expect, it, vi } from 'vitest';

import { openV7DataKey, sealV7DataKey } from '../adapters/crypto/v7-hpke.ts';
import { buildV7Relay } from '../apps/control-plane/src/app.ts';
import { parseV7RelayEnv } from '../apps/control-plane/src/config.ts';
import { mountV7Session, type V7LocalSessionOptions } from '../apps/control-plane/src/session.ts';
import { createV7SessionClient, type V7SessionCrypto, type V7SessionTransport } from '../core/client/v7-session.ts';
import { HTTP_STATUS_BY_ERROR_CODE } from '../core/contract/http-status.ts';
import { v7RelayRoutes } from '../core/contract/v7-relay.ts';
import {
  matchV7SessionTarget, v7SessionAckReplySchema, v7SessionAckSchema, v7SessionLimits,
  v7SessionMediaType, v7SessionPaths, v7SessionPollSchema, v7SessionReceipt, v7SessionSealContext, v7SessionSealSchema, v7SessionSendSchema, v7SessionSignBytes,
  v7SessionTerminal, type V7SessionAdmission, type V7SessionBinding, type V7SessionFrame, type V7SessionHeader, type V7SessionMessage,
  type V7SessionRole, type V7SessionSealed,
} from '../core/contract/v7-session.ts';
import { v7CanonicalBytes } from '../core/contract/v7-wire.ts';

import { selfSignedCertificate } from './self-signed-certificate.ts';

const now = 1_000_000;
const host = 'sealed.fixture.invalid';
const tenant = randomUUID();
const sha = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('base64url');
const opaque = (size = 32) => randomBytes(size).toString('base64url');
const keys = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const spki = (key: KeyObject) => key.export({ type: 'spki', format: 'der' });
const signWith = (key: KeyObject, bytes: Uint8Array) => sign('sha256', bytes, { key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
const signed = (body: V7SessionSealed, signer: KeyObject): V7SessionFrame => ({ ...body, signature: signWith(signer, v7SessionSignBytes(body)) });
const verifies = (key: KeyObject, bytes: Uint8Array, signature: string) => verify('sha256', bytes,
  { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url'));
const credentials = () => {
  const secret = randomBytes(32);
  return { token: secret.toString('base64url'), tokenDigest: sha(secret) };
};
const peer = () => ({ id: randomUUID(), signer: keys(), recipient: keys(), ...credentials() });
const identities = { agent: peer(), executor: peer() };
const objectCredential = credentials();
const mailboxCredential = credentials();
const cert = selfSignedCertificate(host);
const certPin = (certificate: string) => sha(spki(new X509Certificate(certificate).publicKey));
const origin = `https://${host}:47399`;
const pin = (base: string) => ({ format: 7 as const, origin: base, port: Number(new URL(base).port), address: '127.0.0.1', ca: cert.cert, spki: certPin(cert.cert) });
const command = randomUUID();
const subscription = randomUUID();
const sentinel = 'synthetic secret command value /+ event and reply';
const echo: V7SessionMessage = { command, subscription: null, payload: { kind: 'echo', text: sentinel } };
const reply: V7SessionMessage = { command, subscription: null, payload: { kind: 'reply', text: sentinel } };
const tokenHeader = (token: string) => `Bearer ${token}`;
const wire = (body: unknown) => Uint8Array.from(v7CanonicalBytes(body));
const required = <T>(value: T | undefined): T => {
  if (value === undefined) throw new Error('Missing fixture value');
  return value;
};
const value = <T>(result: { ok: true; value: T } | { ok: false }) => {
  if (!result.ok) throw new Error(JSON.stringify(result));
  return result.value;
};
const pause = () => {
  let resume = () => {};
  const promise = new Promise<void>((resolve) => { resume = resolve; });
  return { promise, resume };
};
const tokenBinding = ({ signer, recipient, id }: ReturnType<typeof peer>): V7SessionBinding['peers'][0] =>
  [id, sha(spki(signer.publicKey)), sha(spki(recipient.publicKey))];
const admission = (relayInstance: string, peers = identities): V7SessionAdmission => ({
  binding: { tenant, session: randomUUID(), relayInstance, grant: opaque(), epoch: 5, expiresAt: now + 30_000,
    peers: [tokenBinding(peers.agent), tokenBinding(peers.executor)] },
  credentials: { agent: { tokenDigest: peers.agent.tokenDigest, signerSpki: spki(peers.agent.signer.publicKey).toString('base64url') },
    executor: { tokenDigest: peers.executor.tokenDigest, signerSpki: spki(peers.executor.signer.publicKey).toString('base64url') } },
});
const moveAdmission = (admitted: V7SessionAdmission): V7SessionAdmission => ({
  binding: { ...admitted.binding, session: randomUUID(), grant: opaque() },
  credentials: { agent: { ...admitted.credentials.agent, tokenDigest: opaque() }, executor: { ...admitted.credentials.executor, tokenDigest: opaque() } },
});
const headerOf = (binding: V7SessionBinding, direction: V7SessionRole = 'agent', sequence = 1, sub: string | null = null): V7SessionHeader => (
  { binding, command, subscription: sub, direction, sequence }
);
const opaqueFrame = (header: V7SessionHeader, length = 17): V7SessionFrame => signed({
  header, format: 7, nonce: opaque(12), enc: opaque(65), wrappedKey: opaque(48), ciphertext: opaque(length),
}, identities[header.direction].signer.privateKey);
const digestOf = (frame: V7SessionFrame) => sha(v7SessionSignBytes(frame));
const leaseOf = (frame: V7SessionFrame, delivery = opaque()) => ({ format: 7 as const, session: frame.header.binding.session,
  direction: frame.header.direction, sequence: frame.header.sequence, digest: digestOf(frame), delivery });

const cryptoFor = (role: V7SessionRole): V7SessionCrypto => {
  const local = identities[role];
  const remote = identities[role === 'agent' ? 'executor' : 'agent'];
  return {
    digest: sha,
    sign: (kid, bytes) => {
      expect(kid).toBe(sha(spki(local.signer.publicKey)));
      return Promise.resolve(signWith(local.signer.privateKey, bytes));
    },
    verify: (kid, bytes, signature) => Promise.resolve(kid === sha(spki(remote.signer.publicKey)) && verifies(remote.signer.publicKey, bytes, signature)),
    seal: async ({ aad, info, recipient }, plaintext) => {
      expect(recipient).toBe(sha(spki(remote.recipient.publicKey)));
      const key = randomBytes(32);
      const nonce = randomBytes(12);
      try {
        const cipher = createCipheriv('aes-256-gcm', key, nonce).setAAD(aad);
        const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
        return { ...await sealV7DataKey(remote.recipient.publicKey, info, aad, key), nonce: nonce.toString('base64url'), ciphertext: ciphertext.toString('base64url') };
      } finally {
        key.fill(0);
      }
    },
    open: async ({ aad, info, recipient }, frame) => {
      expect(recipient).toBe(sha(spki(local.recipient.publicKey)));
      const key = await openV7DataKey({ key: local.recipient.privateKey, publicKey: local.recipient.publicKey }, info, aad, frame);
      if (!key) return undefined;
      try {
        const packed = Buffer.from(frame.ciphertext, 'base64url');
        const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(frame.nonce, 'base64url')).setAAD(aad).setAuthTag(packed.subarray(-16));
        return Buffer.concat([decipher.update(packed.subarray(0, -16)), decipher.final()]);
      } catch {
        return undefined;
      } finally {
        key.fill(0);
      }
    },
  };
};
const sealedMessage = async (header: V7SessionHeader, payload: V7SessionMessage, context = v7SessionSealContext(header)) =>
  signed({ format: 7, header, ...await cryptoFor(header.direction).seal(context, wire(payload)) }, identities[header.direction].signer.privateKey);

const build = (base: string, clock?: () => number, optIn = true, onFailure = vi.fn()) => {
  const config = parseV7RelayEnv({ ZTAB_V7_DATA: '/var/lib/ztab-v7', ZTAB_V7_ORIGIN: base, ZTAB_V7_TENANT: tenant,
    ZTAB_V7_SIGNER_SPKI: spki(identities.agent.signer.publicKey).toString('base64url'), ZTAB_V7_READER_SHA256: objectCredential.tokenDigest,
    ZTAB_V7_WRITER_SHA256: credentials().tokenDigest, ZTAB_V7_MAIL_AGENT_SHA256: mailboxCredential.tokenDigest,
    ZTAB_V7_MAIL_OWNER_SHA256: credentials().tokenDigest, ZTAB_V7_MAIL_EXECUTOR_SHA256: credentials().tokenDigest });
  if (!config.success) throw new Error('Fixture config failed');
  const app = buildV7Relay(config.data, { put: () => Promise.resolve(false), get: () => Promise.resolve(undefined) }, { accepts: () => false },
    onFailure, undefined, clock);
  const options: V7LocalSessionOptions = clock ? { clock } : {};
  const localSession = optIn ? mountV7Session(app, config.data, (code) => HTTP_STATUS_BY_ERROR_CODE[code], onFailure, options) : undefined;
  return Object.assign(app, { localSession });
};
const fixture = (base = origin, clock?: () => number) => {
  let time = now;
  let current = true;
  const app = build(base, clock ?? (() => time));
  const local = required(app.localSession);
  const admitted = admission(local.relayInstance);
  expect(local.admit(admitted)).toBe(true);
  const path = (kind: keyof typeof v7SessionPaths, session = admitted.binding.session) => v7SessionPaths[kind].replace(':session', session);
  const stop = () => { local.close(); app.closeMailbox(); };
  const localTransport: V7SessionTransport = (relay, target, requestInit) => {
    const headers = new Headers(requestInit.headers);
    headers.set('Host', new URL(relay.origin).host);
    return Promise.resolve(app.request(`${relay.origin}${target}`, { ...requestInit, headers }));
  };
  const clientConfig = (role: V7SessionRole, binding = admitted.binding, relay = pin(base)) => ({ relay, binding, role, token: identities[role].token });
  const client = (role: V7SessionRole, transport = localTransport, crypto = cryptoFor(role), binding = admitted.binding) =>
    value(createV7SessionClient(clientConfig(role, binding), { transport, crypto, clock: () => time, isCurrent: () => current }));
  const raw = (role: V7SessionRole, kind: keyof typeof v7SessionPaths, body?: unknown, transport = localTransport) => {
    const headers = new Headers({ Authorization: tokenHeader(identities[role].token) });
    if (body !== undefined) headers.set('Content-Type', v7SessionMediaType);
    return transport(pin(base), path(kind), { method: body === undefined ? 'GET' : 'POST', headers, ...(body === undefined ? {} : { body: wire(body) }) });
  };
  return { app, local, admitted, client, clientConfig, raw, path, localTransport, stop, tick: (next: number) => { time = next; }, revokeClient: () => { current = false; } };
};
type Fixture = ReturnType<typeof fixture>;
const withFixture = async (use: (f: Fixture) => void | Promise<void>) => {
  const f = fixture();
  try { await use(f); } finally { f.stop(); }
};
const expectStatus = async (response: Promise<Response>, status: number) => { expect((await response).status).toBe(status); };
const pollWire = async (response: Promise<Response>) => v7SessionPollSchema.parse(await (await response).json());
const sendWire = async (response: Promise<Response>) => v7SessionSendSchema.parse(await (await response).json());
const ackWire = async (response: Promise<Response>) => v7SessionAckReplySchema.parse(await (await response).json());
const frameWire = async (response: Promise<Response>) => {
  const frame = await pollWire(response);
  if (frame.status !== 'frame') throw new Error('Expected pending frame');
  return { frame: frame.frame, receipt: v7SessionReceipt(frame) };
};

const tlsRequest: V7SessionTransport = (relay, target, init) => new Promise((resolve, reject) => {
  expect(init.redirect).not.toBe('follow');
  const targetOrigin = new URL(relay.origin);
  const headers = Object.fromEntries(new Headers(init.headers));
  const body = init.body instanceof Uint8Array ? init.body : undefined;
  const outgoing = request({ host: relay.address, port: relay.port, method: init.method, path: target, agent: false,
    minVersion: 'TLSv1.3', ca: relay.ca, servername: targetOrigin.hostname, rejectUnauthorized: true, signal: init.signal ?? undefined,
    headers: { host: targetOrigin.host, ...headers, ...(body ? { 'content-length': String(body.byteLength) } : {}) },
    checkServerIdentity: (name, certificate) => checkServerIdentity(name, certificate) ??
      (sha(spki(new X509Certificate(certificate.raw).publicKey)) === relay.spki ? undefined : new Error('Bad TLS pin')),
  }, (incoming) => {
    const received: Buffer[] = [];
    let size = 0;
    incoming.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > v7SessionLimits.wireBytes) outgoing.destroy(new Error('Oversized HTTPS response'));
      else received.push(chunk);
    });
    incoming.once('error', reject);
    incoming.once('end', () => {
      const resultHeaders = new Headers();
      for (let i = 0; i < incoming.rawHeaders.length; i += 2) resultHeaders.append(required(incoming.rawHeaders[i]), required(incoming.rawHeaders[i + 1]));
      const status = incoming.statusCode ?? 500;
      resolve(new Response(init.method === 'HEAD' || status === 204 ? null : Uint8Array.from(Buffer.concat(received)), { status, headers: resultHeaders }));
    });
  });
  outgoing.once('error', reject);
  outgoing.end(body);
});

const withTls = async (use: (f: Fixture, captured: Uint8Array[], base: string) => Promise<void>) => {
  const captured: Uint8Array[] = [];
  let f: Fixture | undefined;
  let dispatch: ReturnType<typeof getRequestListener> | undefined;
  const server = createServer({ ...cert, minVersion: 'TLSv1.3' }, (incoming, outgoing) => {
    if (!matchV7SessionTarget(incoming.method, incoming.url)) {
      outgoing.writeHead(404, { 'Cache-Control': 'no-store', Connection: 'close' }).end();
      return;
    }
    void required(dispatch)(incoming, outgoing);
  });
  try {
    await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
    const addr = server.address();
    if (!addr || typeof addr === 'string') throw new Error('Missing HTTPS listener');
    const base = `https://${host}:${addr.port}`;
    f = fixture(base);
    const app = f.app;
    const observe = (stream: ReadableStream<Uint8Array>) => stream.pipeThrough(new TransformStream<Uint8Array, Uint8Array>({
      transform: (chunk, controller) => { captured.push(Uint8Array.from(chunk)); controller.enqueue(chunk); },
    }));
    dispatch = getRequestListener(async (incoming) => {
      const init = incoming.body === null ? undefined : { body: observe(incoming.body), duplex: 'half' };
      const response = await app.fetch(init ? new Request(incoming, init) : incoming);
      return response.body === null ? response : new Response(observe(response.body), response);
    });
    await use(f, captured, base);
  } finally {
    f?.stop();
    await new Promise<void>((resolve) => { server.close(() => { resolve(); }); server.closeAllConnections(); });
  }
};

const accepted = () => true;
const notConsumed = () => { throw new Error('Delivered an unexpected plaintext'); };
const refused = { ok: false, error: { code: 'forbidden' } };
const terminal = { ok: true, value: v7SessionTerminal };

it('exchanges independently pinned sealed echoes, subscription events and unsubscribe over HTTPS with no payload at the relay', async () => {
  await withTls(async (f, captured, base) => {
    const agent = f.client('agent', tlsRequest);
    const executor = f.client('executor', tlsRequest);
    const send = async (client: typeof agent, message: V7SessionMessage) => { expect(value(await client.send(message)).status).toBe('queued'); };
    const receive = async (client: typeof agent, expected: V7SessionMessage) => {
      const consume = vi.fn((message: V7SessionMessage) => { expect(message).toEqual(expected); return true; });
      expect(value(await client.poll(consume)).status).toBe('acked');
      expect(consume).toHaveBeenCalledTimes(1);
      return required(consume.mock.calls[0]?.[0]);
    };
    await expectStatus(f.raw('executor', 'hint', undefined, tlsRequest), 204);
    await send(agent, echo);
    const request = await receive(executor, echo);
    if (request.payload.kind !== 'echo') throw new Error('Expected typed echo');
    await send(executor, { command: request.command, subscription: null, payload: { kind: 'reply', text: request.payload.text } });
    await receive(agent, reply);
    const sub = { command: randomUUID(), subscription };
    const subscribe = { ...sub, payload: { kind: 'subscribe' } } as const;
    const subscribed = { ...sub, payload: { kind: 'subscribed' } } as const;
    await send(agent, subscribe);
    await receive(executor, subscribe);
    await send(executor, subscribed);
    const first = { ...sub, payload: { kind: 'event', text: `${sentinel}:1` } } as const;
    const second = { ...sub, payload: { kind: 'event', text: `${sentinel}:2` } } as const;
    await send(executor, first);
    await send(executor, second);
    const hint = await f.raw('agent', 'hint', undefined, tlsRequest);
    expect(hint.headers.get('content-type')).toBe('text/event-stream');
    expect(hint.headers.get('cache-control')).toBe('no-store');
    expect(await hint.text()).toBe('event: wake\ndata: 1\n\n');
    expect(await (await f.raw('agent', 'hint', undefined, tlsRequest)).text()).toBe('event: wake\ndata: 1\n\n');
    await receive(agent, subscribed);
    await receive(agent, first);
    await receive(agent, second);
    await expectStatus(f.raw('agent', 'hint', undefined, tlsRequest), 204);
    const unsub = { command: randomUUID(), subscription };
    await send(agent, { ...unsub, payload: { kind: 'unsubscribe' } });
    await receive(executor, { ...unsub, payload: { kind: 'unsubscribe' } });
    await send(executor, { ...unsub, payload: { kind: 'unsubscribed' } });
    await receive(agent, { ...unsub, payload: { kind: 'unsubscribed' } });
    expect(value(await agent.poll(notConsumed)).status).toBe('empty');
    const bytes = Buffer.concat(captured);
    const capture = bytes.toString();
    for (const hidden of [sentinel, Buffer.from(sentinel).toString('base64url'), '"payload"', '"unsubscribe"', identities.agent.token, identities.executor.token]) {
      expect(capture).not.toContain(hidden);
    }
    expect(capture).toContain('"wrappedKey"');
    expect(capture).toContain('"ciphertext"');
    const raw = (method: string, target: string, headers: HeadersInit = {}) => tlsRequest(pin(base), target, { method, headers });
    const valid = f.path('frames');
    for (const path of [`${valid}?`, `${valid}?x=1`, valid.replace('sessions', '%73essions'), valid.replace('/frames', '/./frames'),
      valid.replace('/frames', '//frames'), `${valid}/`, `${base}${valid}`, '/v7/provider/echo', '/v7/oauth/token', '/v7/inbox/intents'])
      await expectStatus(raw('GET', path), 404);
    for (const method of ['HEAD', 'DELETE', 'OPTIONS', 'PUT']) await expectStatus(raw(method, valid), 404);
    await expectStatus(raw('GET', valid, { host: 'different.invalid' }), 404);
    await expectStatus(raw('GET', valid, { upgrade: 'websocket' }), 404);
    await expectStatus(raw('GET', valid, { 'content-length': '1', authorization: tokenHeader(identities.agent.token) }), 400);
    await expect(tlsRequest({ ...pin(base), ca: selfSignedCertificate(host).cert }, valid, { method: 'GET' })).rejects.toThrow();
    await expect(tlsRequest({ ...pin(base), spki: opaque() }, valid, { method: 'GET' })).rejects.toThrow('Bad TLS pin');
    await expect(tlsRequest({ ...pin(base), origin: base.replace(host, 'wrong.fixture.invalid') }, valid, { method: 'GET' })).rejects.toThrow();
  });
});

it('keeps the installed route inventory and default app free of session routes', async () => {
  const app = build(origin, undefined, false);
  try {
    expect(app.localSession).toBeUndefined();
    expect(app.routes.filter(({ path }) => path !== '/*').map(({ method, path }) => `${method} ${path}`).sort())
      .toEqual(v7RelayRoutes.map(({ method, path }) => `${method} ${path}`).sort());
    await expectStatus(Promise.resolve(app.request(`${origin}${v7SessionPaths.frames.replace(':session', randomUUID())}`, { headers: { Host: new URL(origin).host } })), 404);
  } finally { app.closeMailbox(); }
});

const rawInit = (token: string, method: string, body?: BodyInit, extra: Record<string, string> = {}) => ({
  method, headers: { authorization: tokenHeader(token), 'content-type': v7SessionMediaType, ...extra }, ...(body === undefined ? {} : { body }),
});

it('rejects invalid roles, signed bindings, raw IDs and noncanonical or oversized HTTP input without mutating either lane', () => withFixture(async (f) => {
  const binding = f.admitted.binding;
  const clean = opaqueFrame(headerOf(binding));
  const second = opaqueFrame(headerOf(binding, 'executor'));
  const req = (token: string, path: string, body?: BodyInit, extra?: Record<string, string>) =>
    f.localTransport(pin(origin), path, rawInit(token, body === undefined ? 'GET' : 'POST', body, extra));
  for (const token of [objectCredential.token, mailboxCredential.token, identities.executor.token, 'bad']) {
    await expectStatus(req(token, f.path('frames'), wire(clean)), token === identities.executor.token ? 403 : 401);
  }
  for (const target of [f.path('frames', 'not-an-id'), f.path('frames', `A${binding.session.slice(1)}`), f.path('frames', randomUUID()), `${f.path('frames')}?`]) {
    await expectStatus(req(identities.agent.token, target), 404);
  }
  expect(matchV7SessionTarget('GET', undefined)).toBeUndefined();
  expect(matchV7SessionTarget('GET', `${f.path('frames')}\n`)).toBeUndefined();
  expect(matchV7SessionTarget('GET', f.path('frames', `${binding.session.slice(0, 14)}3${binding.session.slice(15)}`))).toBeUndefined();
  expect(matchV7SessionTarget('GET', f.path('ack'))).toBeUndefined();
  expect(matchV7SessionTarget('POST', f.path('hint'))).toBeUndefined();
  const other = tokenBinding(peer());
  const [agent, executor] = binding.peers;
  const substituted: V7SessionBinding[] = [
    { ...binding, tenant: randomUUID() }, { ...binding, relayInstance: opaque() }, { ...binding, session: randomUUID() },
    { ...binding, epoch: binding.epoch + 1 }, { ...binding, grant: opaque() }, { ...binding, expiresAt: binding.expiresAt + 1 },
    { ...binding, peers: [[other[0], agent[1], agent[2]], executor] },
    { ...binding, peers: [[agent[0], other[1], agent[2]], executor] },
    { ...binding, peers: [agent, [executor[0], executor[1], other[2]]] },
  ];
  for (const bad of substituted) await expectStatus(f.raw('agent', 'frames', opaqueFrame(headerOf(bad, 'agent', 9))), 403);
  await expectStatus(f.raw('agent', 'frames', { ...clean, signature: opaque(64) }), 403);
  await expectStatus(f.raw('agent', 'frames', { ...clean, header: { ...clean.header, command: randomUUID() } }), 403);
  await expectStatus(f.raw('agent', 'frames', { ...clean, header: { ...clean.header, subscription } }), 403);
  const malformed = ['{}', `${new TextDecoder().decode(wire(clean))}\n`, '{"format":7,"format":7}',
    JSON.stringify({ ...clean, bypass: true }), JSON.stringify({ ...clean, header: { ...clean.header, sequence: Number.MAX_SAFE_INTEGER + 2 } })];
  for (const body of malformed) await expectStatus(req(identities.agent.token, f.path('frames'), body), 400);
  for (const extra of [{ 'content-type': 'application/json' }, { 'content-encoding': 'gzip' }, { 'content-length': '01' },
    { 'content-length': String(v7SessionLimits.wireBytes + 1) }, { 'content-length': '1' }]) {
    await expectStatus(req(identities.agent.token, f.path('frames'), wire(clean), extra), 400);
  }
  await expectStatus(req(identities.agent.token, f.path('frames'), new Uint8Array(v7SessionLimits.wireBytes + 1)), 400);
  await expectStatus(f.localTransport(pin(origin), f.path('frames'), rawInit(identities.agent.token, 'POST')), 400);
  await expectStatus(f.localTransport(pin(origin), f.path('frames'), rawInit(identities.agent.token, 'GET', undefined, { 'content-encoding': 'gzip' })), 400);
  await expectStatus(f.localTransport(pin(origin), f.path('hint'), rawInit(identities.agent.token, 'GET', undefined, { 'transfer-encoding': 'chunked' })), 400);
  await expectStatus(f.raw('agent', 'ack', { ...leaseOf(clean), direction: 'executor', extra: true }), 400);
  expect(await pollWire(f.raw('executor', 'frames'))).toEqual({ format: 7, status: 'empty' });
  const [left, right] = await Promise.all([sendWire(f.raw('agent', 'frames', clean)), sendWire(f.raw('executor', 'frames', second))]);
  expect(left).toMatchObject({ status: 'queued', sequence: 1 });
  expect(right).toMatchObject({ status: 'queued', sequence: 1 });
}));

it('leases FIFO heads, deduplicates sends by authenticated content and frees capacity only on the current exact ACK', () => withFixture(async (f) => {
  const binding = f.admitted.binding;
  const first = opaqueFrame(headerOf(binding));
  const second = opaqueFrame(headerOf(binding, 'agent', 2));
  const newSignature = { ...first, signature: signWith(identities.agent.signer.privateKey, v7SessionSignBytes(first)) };
  const results = await Promise.all([sendWire(f.raw('agent', 'frames', first)), sendWire(f.raw('agent', 'frames', newSignature))]);
  expect(results.map(({ status }) => status).sort()).toEqual(['duplicate', 'queued']);
  expect(first.signature).not.toBe(newSignature.signature);
  await expectStatus(f.raw('agent', 'frames', opaqueFrame(first.header)), 409);
  expect(await sendWire(f.raw('agent', 'frames', second))).toMatchObject({ status: 'queued', sequence: 2 });
  await expectStatus(f.raw('executor', 'ack', leaseOf(first)), 409);
  const [lease, redelivery] = await Promise.all([frameWire(f.raw('executor', 'frames')), frameWire(f.raw('executor', 'frames'))]);
  expect(lease).toEqual(redelivery);
  expect(lease.receipt.digest).toBe(digestOf(first));
  expect(lease.receipt.delivery).toMatch(/^[\w-]{43}$/u);
  for (const bad of [{ ...lease.receipt, session: randomUUID() }, { ...lease.receipt, direction: 'executor' }]) {
    await expectStatus(f.raw('executor', 'ack', bad), 403);
  }
  await expectStatus(f.raw('agent', 'ack', lease.receipt), 403);
  for (const bad of [{ ...lease.receipt, digest: opaque() }, { ...lease.receipt, delivery: opaque() }, { ...lease.receipt, sequence: 2 }]) {
    await expectStatus(f.raw('executor', 'ack', bad), 409);
  }
  const [acked, replay] = await Promise.all([ackWire(f.raw('executor', 'ack', lease.receipt)), ackWire(f.raw('executor', 'ack', lease.receipt))]);
  expect(acked).toEqual({ ...lease.receipt, status: 'acked' });
  expect(replay).toEqual(acked);
  await expectStatus(f.raw('executor', 'ack', { ...lease.receipt, delivery: opaque() }), 409);
  expect(await sendWire(f.raw('agent', 'frames', newSignature))).toMatchObject({ status: 'duplicate' });
  const next = await frameWire(f.raw('executor', 'frames'));
  expect(next.frame).toEqual(second);
  expect(next.receipt.delivery).not.toEqual(lease.receipt.delivery);
  expect(await ackWire(f.raw('executor', 'ack', next.receipt))).toMatchObject({ status: 'acked' });
  for (let seq = 3; seq <= v7SessionLimits.frames + 1; seq++) {
    const item = opaqueFrame(headerOf(binding, 'agent', seq));
    expect(await sendWire(f.raw('agent', 'frames', item))).toMatchObject({ status: 'queued' });
    const { receipt } = await frameWire(f.raw('executor', 'frames'));
    await expectStatus(f.raw('executor', 'ack', receipt), 200);
  }
  await expectStatus(f.raw('executor', 'ack', lease.receipt), 409);
  await expectStatus(f.raw('agent', 'frames', newSignature), 409);
  expect(await pollWire(f.raw('executor', 'frames'))).toMatchObject({ status: 'empty' });
}));

const sizedFrame = (header: V7SessionHeader, size: number) => {
  const minimum = wire(opaqueFrame(header)).byteLength;
  const n = Math.round((size - minimum) * 3 / 4) + 17;
  for (const length of [n, n - 1, n + 1]) {
    if (length < 17 || length > 49 * 1024) continue;
    const candidate = opaqueFrame(header, length);
    if (wire(candidate).byteLength === size) return candidate;
  }
  return undefined;
};

const bothClosed = async (f: Fixture) => {
  for (const role of ['agent', 'executor'] as const) {
    expect(await pollWire(f.raw(role, 'frames'))).toEqual(v7SessionTerminal);
    await expectStatus(f.raw(role, 'hint'), 204);
    expect(await ackWire(f.raw(role, 'ack', leaseOf(opaqueFrame(headerOf(f.admitted.binding)))))).toEqual(v7SessionTerminal);
  }
  expect(f.local.admit(f.admitted)).toBe(false);
};

describe('exact canonical unacknowledged queue budgets', () => {
  it.each(['count', 'both'] as const)('closes atomically when crossing the %s limit after admitting its exact edge', (limit) => withFixture(async (f) => {
    const binding = f.admitted.binding;
    let used = 0;
    const ledger: V7SessionFrame[] = [];
    for (let i = 0; i < v7SessionLimits.frames - 2; i++) {
      const frame = opaqueFrame(headerOf(binding, i % 2 === 0 ? 'agent' : 'executor', Math.floor(i / 2) + 1));
      ledger.push(frame);
      used += wire(frame).byteLength;
    }
    const agentHead = headerOf(binding, 'agent', 32);
    const executorHead = headerOf(binding, 'executor', 32);
    if (limit === 'both') {
      const spare = v7SessionLimits.frameBytes - used;
      const half = Math.floor(spare / 2);
      const sizes = [half, half + 1, half + 2, half + 3];
      const pair = sizes.map((size) => [sizedFrame(agentHead, size), sizedFrame(executorHead, spare - size)] as const)
        .find(([a, b]) => a && b);
      const [a, b] = required(pair);
      ledger.push(required(a), required(b));
    } else {
      ledger.push(opaqueFrame(agentHead), opaqueFrame(executorHead));
    }
    const total = ledger.reduce((bytes, frame) => bytes + wire(frame).byteLength, 0);
    if (limit === 'both') expect(total).toBe(v7SessionLimits.frameBytes);
    else expect(total + wire(opaqueFrame(headerOf(binding, 'agent', 33))).byteLength).toBeLessThan(v7SessionLimits.frameBytes);
    for (const frame of ledger) expect(await sendWire(f.raw(frame.header.direction, 'frames', frame))).toMatchObject({ status: 'queued' });
    const leased = await frameWire(f.raw('executor', 'frames'));
    expect(await sendWire(f.raw('agent', 'frames', leased.frame))).toMatchObject({ status: 'duplicate' });
    expect(await sendWire(f.raw('agent', 'frames', opaqueFrame(headerOf(binding, 'agent', 33))))).toEqual(v7SessionTerminal);
    await bothClosed(f);
  }));

  it.each([false, true])('admits exactly 64 KiB with two frames and charges leased bytes until ACK (ack=%s)', (ack) => withFixture(async (f) => {
    const binding = f.admitted.binding;
    const pair = [24_000, 24_001, 24_002].map((length) => {
      const first = opaqueFrame(headerOf(binding), length);
      return { first, opposite: sizedFrame(headerOf(binding, 'executor'), v7SessionLimits.frameBytes - wire(first).byteLength) };
    }).find(({ opposite }) => opposite);
    const { first, opposite } = required(pair);
    const second = required(opposite);
    expect(wire(first).byteLength + wire(second).byteLength).toBe(v7SessionLimits.frameBytes);
    expect(await sendWire(f.raw('agent', 'frames', first))).toMatchObject({ status: 'queued' });
    const { receipt } = await frameWire(f.raw('executor', 'frames'));
    expect(await sendWire(f.raw('executor', 'frames', second))).toMatchObject({ status: 'queued' });
    const next = required(sizedFrame(headerOf(binding, 'agent', 2), wire(first).byteLength));
    if (ack) expect(await ackWire(f.raw('executor', 'ack', receipt))).toMatchObject({ status: 'acked' });
    expect(await sendWire(f.raw('agent', 'frames', next))).toMatchObject({ status: ack ? 'queued' : 'resubscribe_required' });
    if (!ack) await bothClosed(f);
  }));

  it('closes on an authenticated one-byte overflow with no partial insertion', () => withFixture(async (f) => {
    const binding = f.admitted.binding;
    const head = headerOf(binding);
    const candidate = [22_000, 22_001, 22_002, 22_003].map((length) => {
      const first = opaqueFrame(head, length);
      return { first, second: sizedFrame(headerOf(binding, 'executor'), v7SessionLimits.frameBytes + 1 - wire(first).byteLength) };
    }).find(({ second }) => second);
    const { first, second } = required(candidate);
    expect(await sendWire(f.raw('agent', 'frames', first))).toMatchObject({ status: 'queued' });
    expect(await sendWire(f.raw('executor', 'frames', required(second)))).toEqual(v7SessionTerminal);
    await bothClosed(f);
  }));
});

it('makes authenticated reorder terminal in both directions, and never resumes from the closed incarnation', () => withFixture(async (f) => {
  const binding = f.admitted.binding;
  expect(await sendWire(f.raw('agent', 'frames', opaqueFrame(headerOf(binding))))).toMatchObject({ status: 'queued' });
  expect(await sendWire(f.raw('executor', 'frames', opaqueFrame(headerOf(binding, 'executor'))))).toMatchObject({ status: 'queued' });
  const gap = opaqueFrame(headerOf(binding, 'agent', 3));
  await expectStatus(f.raw('executor', 'frames', gap), 403);
  expect(await sendWire(f.raw('agent', 'frames', gap))).toEqual(v7SessionTerminal);
  expect(await sendWire(f.raw('agent', 'frames', opaqueFrame(headerOf(binding, 'agent', 2))))).toEqual(v7SessionTerminal);
  await bothClosed(f);
  expect(f.local.admit(moveAdmission(f.admitted))).toBe(true);
  expect(await f.client('agent').send(echo)).toEqual(terminal);
}));

it('bounds out-of-band admissions by peer, instance, grant lifetime, independent signer keys and scoped credentials', () => withFixture((f) => {
  const attempt = moveAdmission(f.admitted);
  const { binding, credentials: creds } = attempt;
  const [agent, executor] = binding.peers;
  const wrongSigner = (signerSpki: string) => ({ ...attempt, credentials: { ...creds, agent: { ...creds.agent, signerSpki } } });
  for (const bad of [null, { ...attempt, binding: { ...binding, tenant: randomUUID() } },
    { ...attempt, binding: { ...binding, relayInstance: opaque() } },
    { ...attempt, binding: { ...binding, peers: [agent, [agent[0], executor[1], executor[2]]] } },
    { ...attempt, binding: { ...binding, peers: [agent, [executor[0], agent[1], executor[2]]] } },
    { ...attempt, credentials: { ...creds, executor: { ...creds.executor, tokenDigest: creds.agent.tokenDigest } } },
    { ...attempt, credentials: { ...creds, agent: f.admitted.credentials.agent } },
    { ...attempt, credentials: { ...creds, agent: { ...creds.agent, tokenDigest: objectCredential.tokenDigest } } },
    { ...attempt, credentials: { ...creds, agent: { ...creds.agent, tokenDigest: mailboxCredential.tokenDigest } } },
    { ...attempt, binding: { ...binding, expiresAt: now } }, { ...attempt, binding: { ...binding, expiresAt: now + v7SessionLimits.ttlMs + 1 } },
    wrongSigner(opaque(91)), wrongSigner(spki(keys().publicKey).toString('base64url'))]) expect(f.local.admit(bad)).toBe(false);
  for (let i = 1; i < v7SessionLimits.sessionsPerPeer; i++) expect(f.local.admit(moveAdmission(f.admitted))).toBe(true);
  expect(f.local.admit(attempt)).toBe(false);
  const swappedRole = admission(f.local.relayInstance, { agent: peer(), executor: { ...identities.agent, ...credentials() } });
  expect(f.local.admit(swappedRole)).toBe(false);
  const spare = v7SessionLimits.sessions - v7SessionLimits.sessionsPerPeer;
  for (let i = 0; i < spare; i++) {
    expect(f.local.admit(admission(f.local.relayInstance, { agent: peer(), executor: peer() }))).toBe(true);
  }
  expect(f.local.admit(admission(f.local.relayInstance, { agent: peer(), executor: peer() }))).toBe(false);
  f.tick(now + 31_000);
  expect(f.local.admit({ ...attempt, binding: { ...binding, expiresAt: now + 40_000 } })).toBe(true);
  f.stop();
  expect(f.local.admit({ ...moveAdmission(f.admitted), binding: { ...binding, session: randomUUID(), expiresAt: now + 40_000 } })).toBe(false);
}));

it.each(['expiry', 'revocation', 'rollback', 'invalid clock', 'restart'] as const)('discards leased data on %s and refuses stale admission', (reason) => withFixture(async (f) => {
  const binding = f.admitted.binding;
  const agent = f.client('agent');
  expect(await agent.send(echo)).toMatchObject({ ok: true, value: { status: 'queued' } });
  const { receipt } = await frameWire(f.raw('executor', 'frames'));
  if (reason === 'restart') {
    const replacement = fixture();
    try {
      expect(replacement.local.relayInstance).not.toEqual(f.local.relayInstance);
      expect(replacement.local.admit(f.admitted)).toBe(false);
      f.stop();
      await expectStatus(f.raw('executor', 'ack', receipt, replacement.localTransport), 404);
      expect(await f.client('executor', replacement.localTransport).poll(notConsumed)).toEqual(terminal);
      expect(await replacement.client('executor').poll(notConsumed)).toMatchObject({ ok: true, value: { status: 'empty' } });
    } finally { replacement.stop(); }
    return;
  }
  if (reason === 'expiry') {
    f.tick(binding.expiresAt);
    await expectStatus(f.raw('executor', 'ack', receipt), 404);
    await expectStatus(f.raw('executor', 'frames'), 404);
    expect(f.local.admit(f.admitted)).toBe(false);
    expect(await agent.poll(notConsumed)).toEqual(terminal);
    return;
  }
  if (reason === 'revocation') {
    f.local.revoke(randomUUID());
    f.local.revoke(binding.session);
  } else {
    f.tick(reason === 'rollback' ? now - 1 : Number.NaN);
    expect(f.local.admit(moveAdmission(f.admitted))).toBe(false);
  }
  expect(await ackWire(f.raw('executor', 'ack', receipt))).toEqual(v7SessionTerminal);
  f.tick(now + 1);
  await bothClosed(f);
  expect(await agent.poll(notConsumed)).toEqual(terminal);
}));

it('bounds concurrent body reads and rejects admitted requests that finish after expiry or revocation', () => withFixture(async (f) => {
  const binding = f.admitted.binding;
  const pending = pause();
  const startRead = (role: V7SessionRole, token: string, session: string, frame: V7SessionFrame) => {
    const body = new ReadableStream<Uint8Array>({ pull: async (controller) => {
      await pending.promise;
      controller.enqueue(wire(frame));
      controller.close();
    } });
    expect(frame.header.direction).toBe(role);
    const init = { ...rawInit(token, 'POST', body), duplex: 'half' };
    return f.localTransport(pin(origin), f.path('frames', session), init);
  };
  const reads: Promise<Response>[] = [];
  const frame = opaqueFrame(headerOf(binding));
  const localStart = () => startRead('agent', identities.agent.token, binding.session, frame);
  try {
    reads.push(localStart(), localStart());
    await expectStatus(f.raw('agent', 'frames', frame), 429);
    for (let i = 2; i < v7SessionLimits.concurrentReads; i += 2) {
      const peers = { agent: peer(), executor: peer() };
      const extra = admission(f.local.relayInstance, peers);
      expect(f.local.admit(extra)).toBe(true);
      reads.push(startRead('agent', peers.agent.token, extra.binding.session, opaqueFrame(headerOf(extra.binding))),
        startRead('executor', peers.executor.token, extra.binding.session, opaqueFrame(headerOf(extra.binding, 'executor'))));
    }
    await expectStatus(f.raw('executor', 'frames', opaqueFrame(headerOf(binding, 'executor'))), 429);
    f.local.revoke(binding.session);
    pending.resume();
    for (const read of reads.slice(0, 2)) expect(v7SessionSendSchema.parse(await (await read).json())).toEqual(v7SessionTerminal);
    for (const read of reads.slice(2)) await expectStatus(read, 403);
    const release = pause();
    const body = new ReadableStream<Uint8Array>({ pull: async (controller) => { await release.promise; controller.enqueue(wire(frame)); controller.close(); } });
    const expired = f.localTransport(pin(origin), f.path('frames'), { ...rawInit(identities.agent.token, 'POST'), body, ...{ duplex: 'half' } });
    f.tick(binding.expiresAt);
    release.resume();
    await expectStatus(expired, 404);
  } finally { pending.resume(); await Promise.allSettled(reads); }
}));

it('expires sessions in the idle sweep and reports a sanitized callback failure', async () => {
  vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
  let tick = now;
  let broken = false;
  const report = vi.fn();
  const app = build(origin, () => { if (broken) throw new Error(sentinel); return tick; }, true, report);
  const local = required(app.localSession);
  try {
    const admitted = admission(local.relayInstance);
    expect(local.admit(admitted)).toBe(true);
    broken = true;
    vi.advanceTimersByTime(v7SessionLimits.requestMs);
    expect(report).toHaveBeenCalledWith();
    broken = false;
    tick = admitted.binding.expiresAt;
    vi.advanceTimersByTime(v7SessionLimits.requestMs);
    tick--;
    const target = v7SessionPaths.frames.replace(':session', admitted.binding.session);
    expect((await app.request(`${origin}${target}`, { headers: { Host: new URL(origin).host, Authorization: tokenHeader(identities.agent.token) } })).status).toBe(404);
  } finally { local.close(); app.closeMailbox(); vi.useRealTimers(); }
});

const answer = (body: unknown, status = 200) => new Response(wire(body), { status, headers: { 'Content-Type': v7SessionMediaType } });
const delivered = (frame: V7SessionFrame) => ({ status: 'frame' as const, ...leaseOf(frame), frame });
const errorCode = (code: string) => ({ ok: false, error: { code } });

it('retries only explicit identical sends and ACKs after lost responses, without reopening or consuming twice', () => withFixture(async (f) => {
  const sendBodies: Uint8Array[] = [];
  const ackBodies: Uint8Array[] = [];
  let first = true;
  const sendReceived = pause();
  const releaseSend = pause();
  const sendTransport: V7SessionTransport = async (relay, target, requestInit) => {
    expect(requestInit.signal).toBeInstanceOf(AbortSignal);
    expect(requestInit.redirect).toBe('error');
    const response = await f.localTransport(relay, target, requestInit);
    if (requestInit.body instanceof Uint8Array) sendBodies.push(Uint8Array.from(requestInit.body));
    if (first) {
      first = false;
      expect(response.status).toBe(200);
      sendReceived.resume();
      await releaseSend.promise;
      throw new Error('Lost send response');
    }
    return response;
  };
  const agent = f.client('agent', sendTransport);
  const pending = agent.send(echo);
  await sendReceived.promise;
  try { expect(await agent.send(echo)).toMatchObject(errorCode('conflict')); } finally { releaseSend.resume(); }
  expect(await pending).toMatchObject(errorCode('internal'));
  expect(await agent.send({ ...echo, command: randomUUID() })).toMatchObject(errorCode('conflict'));
  expect(await agent.send(echo)).toMatchObject({ ok: true, value: { status: 'duplicate' } });
  expect(sendBodies).toHaveLength(2);
  expect(sendBodies[0]).toEqual(sendBodies[1]);
  const ackReceived = pause();
  const releaseAck = pause();
  let cached: unknown;
  let resend = false;
  const observe: V7SessionTransport = async (relay, target, requestInit) => {
    const response = await f.localTransport(relay, target, requestInit);
    if (target === f.path('frames')) {
      if (resend) return answer(cached);
      cached = await response.clone().json();
    }
    if (target === f.path('ack') && requestInit.body instanceof Uint8Array) {
      ackBodies.push(Uint8Array.from(requestInit.body));
      if (ackBodies.length === 1) {
        expect(response.status).toBe(200);
        ackReceived.resume();
        await releaseAck.promise;
        throw new Error('Lost ACK response');
      }
    }
    return response;
  };
  const crypto = cryptoFor('executor');
  const open = vi.fn(crypto.open);
  const executor = f.client('executor', observe, { ...crypto, open });
  const consume = vi.fn(accepted);
  const consuming = executor.poll(consume);
  await ackReceived.promise;
  try { expect(await executor.poll(notConsumed)).toMatchObject(errorCode('conflict')); } finally { releaseAck.resume(); }
  expect(await consuming).toMatchObject(errorCode('internal'));
  expect(await executor.poll(notConsumed)).toMatchObject({ ok: true, value: { status: 'acked' } });
  resend = true;
  expect(await executor.poll(notConsumed)).toMatchObject({ ok: true, value: { status: 'acked' } });
  expect(ackBodies).toHaveLength(3);
  expect(ackBodies[0]).toEqual(ackBodies[1]);
  expect(ackBodies[0]).toEqual(ackBodies[2]);
  expect(open).toHaveBeenCalledTimes(1);
  expect(consume).toHaveBeenCalledExactlyOnceWith(echo, expect.objectContaining({ command }));
}));

it('verifies delivery binding, digest and peer signature before any open, and closes locally on an authenticated gap', () => withFixture(async (f) => {
  const binding = f.admitted.binding;
  const head = headerOf(binding);
  const frame = await sealedMessage(head, echo);
  const envelope = delivered(frame);
  const wrongDirection = opaqueFrame({ ...head, direction: 'executor' });
  const wrongBinding = opaqueFrame({ ...head, binding: { ...binding, grant: opaque() } });
  const variants = [
    { ...envelope, session: randomUUID() }, { ...envelope, direction: 'executor' }, { ...envelope, sequence: 2 }, { ...envelope, digest: opaque() },
    { ...envelope, frame: wrongDirection, digest: digestOf(wrongDirection) }, { ...envelope, frame: wrongBinding, digest: digestOf(wrongBinding) },
    { ...envelope, frame: { ...frame, signature: opaque(64) } },
  ];
  const actual = cryptoFor('executor');
  const open = vi.fn(actual.open);
  const verifySignature = vi.fn(actual.verify);
  for (const payload of variants) {
    const exchange = vi.fn<V7SessionTransport>().mockImplementation(() => Promise.resolve(answer(payload)));
    const client = f.client('executor', exchange, { ...actual, open, verify: verifySignature });
    expect(await client.poll(notConsumed)).toMatchObject(refused);
    expect(exchange).toHaveBeenCalledTimes(1);
  }
  expect(verifySignature).toHaveBeenCalledTimes(1);
  expect(open).not.toHaveBeenCalled();
  const gap = opaqueFrame({ ...head, sequence: 2 });
  const exchange = vi.fn<V7SessionTransport>().mockImplementation(() => Promise.resolve(answer(delivered(gap))));
  const client = f.client('executor', exchange, { ...actual, open });
  expect(await client.poll(notConsumed)).toEqual(terminal);
  expect(await client.poll(notConsumed)).toEqual(terminal);
  expect(await client.send(reply)).toEqual(terminal);
  expect(exchange).toHaveBeenCalledTimes(1);
  expect(open).not.toHaveBeenCalled();
}));

it('refuses incorrect HPKE context, recipient, local mapping and unsubscribed events without sending an ACK', () => withFixture(async (f) => {
  const header = headerOf(f.admitted.binding);
  const ctx = v7SessionSealContext(header);
  const event: V7SessionMessage = { command, subscription, payload: { kind: 'event', text: sentinel } };
  const replyToUnknown = { ...reply, command: randomUUID() };
  const otherSubscription = randomUUID();
  const unknownEvent = { ...event, subscription: otherSubscription };
  const good = await sealedMessage(header, echo);
  const decoy = await sealV7DataKey(keys().publicKey, ctx.info, ctx.aad, randomBytes(32));
  const cases = [
    await sealedMessage(header, echo, { ...ctx, aad: wire(['wrong-aad']) }),
    signed({ format: 7, header, nonce: good.nonce, ciphertext: good.ciphertext, ...decoy }, identities.agent.signer.privateKey),
    signed({ ...good, ciphertext: opaque(48), header }, identities.agent.signer.privateKey),
    await sealedMessage(header, { ...echo, command: randomUUID() }),
    await sealedMessage(header, { ...echo, subscription }),
    await sealedMessage(header, reply),
    await sealedMessage({ ...header, subscription }, { ...echo, subscription, payload: { kind: 'subscribe' } }),
    await sealedMessage({ ...header, direction: 'executor', command: replyToUnknown.command }, replyToUnknown),
    await sealedMessage({ ...header, direction: 'executor', subscription: otherSubscription }, unknownEvent),
    await sealedMessage({ ...header, direction: 'executor', subscription }, event),
  ];
  for (const frame of cases) {
    const role = frame.header.direction === 'agent' ? 'executor' : 'agent';
    const exchange = vi.fn<V7SessionTransport>().mockImplementation(() => Promise.resolve(answer(delivered(frame))));
    const client = f.client(role, exchange);
    const activeSubscriptions = new Set<string>();
    const consume = (message: V7SessionMessage) => message.command === command && message.subscription !== null && activeSubscriptions.has(message.subscription);
    expect(await client.poll(consume)).toMatchObject(refused);
    expect(exchange).toHaveBeenCalledTimes(1);
    expect(exchange.mock.calls[0]?.[1]).toBe(f.path('frames'));
  }
  const client = f.client('executor', () => Promise.resolve(answer(delivered(good))), { ...cryptoFor('executor'), open: () => Promise.resolve(wire({ bogus: true })) });
  expect(await client.poll(notConsumed)).toMatchObject(refused);
  const throwing = f.client('executor', () => Promise.resolve(answer(delivered(good))), { ...cryptoFor('executor'), open: () => Promise.reject(new Error(sentinel)) });
  expect(await throwing.poll(notConsumed)).toMatchObject(errorCode('internal'));
}));

it('ignores forged hints and refuses unexpected origin, noncanonical replies, invalid shapes, media types and sizes', () => withFixture(async (f) => {
  const responses = [
    () => Response.redirect('https://different.invalid/', 302),
    () => Object.defineProperty(answer({ format: 7, status: 'empty' }), 'redirected', { value: true }),
    () => Object.defineProperty(answer({ format: 7, status: 'empty' }), 'url', { value: 'https://different.invalid/' }),
    () => new Response('event: wake\ndata: 1\n\n', { headers: { 'Content-Type': 'text/event-stream' } }),
    () => new Response(wire({ format: 7, status: 'empty' }), { headers: { 'Content-Type': v7SessionMediaType, 'Content-Encoding': 'gzip' } }),
    () => new Response(null, { headers: { 'Content-Type': v7SessionMediaType } }),
    () => new Response(new Uint8Array(v7SessionLimits.wireBytes + 1), { headers: { 'Content-Type': v7SessionMediaType } }),
    () => answer({ format: 7, error: 'conflict' }, 400),
    () => new Response('{"status":"empty","format":7}', { headers: { 'Content-Type': v7SessionMediaType } }),
    () => answer({ format: 7, status: 'resubscribe_required', retry: true }),
  ];
  for (const respond of responses) {
    const request = vi.fn<V7SessionTransport>().mockImplementationOnce(() => Promise.resolve(respond())).mockImplementation(f.localTransport);
    const executor = f.client('executor', request);
    expect((await executor.poll(notConsumed)).ok).toBe(false);
    expect(await executor.poll(notConsumed)).toMatchObject({ ok: true, value: { status: 'empty' } });
    expect(request.mock.calls.map((call) => call[1])).toEqual([f.path('frames'), f.path('frames')]);
  }
  const ports = { transport: f.localTransport, crypto: cryptoFor('agent'), clock: () => now, isCurrent: accepted };
  const cfg = f.clientConfig('agent');
  for (const bad of [{ ...cfg, relay: { ...cfg.relay, origin: 'http://fixture.invalid' } }, { ...cfg, token: 'invalid' }, { ...cfg, role: 'owner' }]) {
    expect(createV7SessionClient(bad, ports)).toMatchObject(errorCode('validation'));
  }
}));

it('pins each response to the exact outstanding send or ACK identity', () => withFixture(async (f) => {
  const binding = f.admitted.binding;
  const frame = await sealedMessage(headerOf(binding), echo);
  const id = { format: 7, session: binding.session, direction: 'agent', sequence: 1, digest: digestOf(frame) };
  const sealed = v7SessionSealSchema.parse({ nonce: frame.nonce, ciphertext: frame.ciphertext, enc: frame.enc, wrappedKey: frame.wrappedKey });
  const changed = [{ session: randomUUID() }, { direction: 'executor' }, { sequence: 2 }, { digest: opaque() }];
  const crypto = cryptoFor('agent');
  for (const diff of changed) {
    const request = vi.fn<V7SessionTransport>().mockImplementation(() => Promise.resolve(answer({ ...id, ...diff, status: 'queued' })));
    expect(await f.client('agent', request, { ...crypto, seal: () => Promise.resolve(sealed) }).send(echo)).toMatchObject(errorCode('conflict'));
  }
  const envelope = delivered(frame);
  const receipt = v7SessionAckSchema.parse(leaseOf(frame, envelope.delivery));
  const request = vi.fn<V7SessionTransport>()
    .mockImplementationOnce(() => Promise.resolve(answer(envelope)))
    .mockImplementationOnce(() => Promise.resolve(answer({ ...receipt, delivery: opaque(), status: 'acked' })))
    .mockImplementation(() => Promise.resolve(answer({ ...receipt, status: 'acked' })));
  const executor = f.client('executor', request);
  expect(await executor.poll(accepted)).toMatchObject(errorCode('conflict'));
  expect(await executor.poll(notConsumed)).toMatchObject({ ok: true, value: { status: 'acked' } });
  expect(request.mock.calls[1]?.[2].body).toEqual(request.mock.calls[2]?.[2].body);
}));

it('rejects invalid client payloads and crypto responses without issuing HTTPS', () => withFixture(async (f) => {
  const actual = cryptoFor('agent');
  const exchange = vi.fn<V7SessionTransport>();
  const client = f.client('agent', exchange);
  expect(await client.send(reply)).toMatchObject(errorCode('validation'));
  expect(await client.send({ ...echo, subscription })).toMatchObject(errorCode('validation'));
  expect(await client.send({ ...echo, payload: { kind: 'echo', text: 'a'.repeat(4097) } })).toMatchObject(errorCode('validation'));
  const invalid = f.client('agent', exchange, { ...actual, sign: () => Promise.resolve('bad') });
  expect(await invalid.send(echo)).toMatchObject(errorCode('internal'));
  const staleWrap = f.client('agent', exchange, { ...actual, seal: async (...args) => ({ ...await actual.seal(...args), extra: true }) });
  expect(await staleWrap.send(echo)).toMatchObject(errorCode('internal'));
  const broken = f.client('agent', exchange, { ...actual, seal: () => Promise.reject(new Error(sentinel)) });
  expect(await broken.send(echo)).toMatchObject(errorCode('internal'));
  expect(exchange).not.toHaveBeenCalled();
}));

it.each(['seal', 'sign', 'exchange'] as const)('client invalidation across asynchronous send %s prevents continuation', (stage) => withFixture(async (f) => {
  const actual = cryptoFor('agent');
  const signFrame = vi.fn(async (...args: Parameters<V7SessionCrypto['sign']>) => {
    const signature = await actual.sign(...args);
    if (stage === 'sign') f.tick(Number.NaN);
    return signature;
  });
  const crypto = { ...actual, sign: signFrame, seal: async (...args: Parameters<V7SessionCrypto['seal']>) => {
    const sealed = await actual.seal(...args);
    if (stage === 'seal') f.revokeClient();
    return sealed;
  } };
  const exchange = vi.fn<V7SessionTransport>().mockImplementation(async (...args) => {
    const response = await f.localTransport(...args);
    if (stage === 'exchange') f.tick(now - 1);
    return response;
  });
  const agent = f.client('agent', exchange, crypto);
  expect(await agent.send(echo)).toEqual(terminal);
  expect(signFrame).toHaveBeenCalledTimes(stage === 'seal' ? 0 : 1);
  expect(exchange).toHaveBeenCalledTimes(stage === 'exchange' ? 1 : 0);
  expect(await agent.send(echo)).toEqual(terminal);
}));

it.each(['poll', 'verify', 'open', 'consume', 'ack', 'terminal ack'] as const)('client closes safely if invalidated during %s', (stage) => withFixture(async (f) => {
  const binding = f.admitted.binding;
  expect(await f.client('agent').send(echo)).toMatchObject({ ok: true, value: { status: 'queued' } });
  const transport = vi.fn<V7SessionTransport>().mockImplementation(async (pinValue, target, requestInit) => {
    const result = await f.localTransport(pinValue, target, requestInit);
    if (target === f.path('frames') && stage === 'poll') f.tick(binding.expiresAt);
    if (target === f.path('ack')) {
      if (stage === 'ack') f.revokeClient();
      if (stage === 'terminal ack') return answer(v7SessionTerminal);
    }
    return result;
  });
  const actual = cryptoFor('executor');
  const crypto = { ...actual, verify: vi.fn(async (...args: Parameters<V7SessionCrypto['verify']>) => {
    const verified = await actual.verify(...args);
    if (stage === 'verify') f.revokeClient();
    return verified;
  }), open: vi.fn(async (...args: Parameters<V7SessionCrypto['open']>) => {
    const opened = await actual.open(...args);
    if (stage === 'open') f.revokeClient();
    return opened;
  }) };
  const consume = vi.fn(() => { if (stage === 'consume') f.revokeClient(); return true; });
  const client = f.client('executor', transport, crypto);
  expect(await client.poll(consume)).toEqual(terminal);
  expect(crypto.verify).toHaveBeenCalledTimes(stage === 'poll' ? 0 : 1);
  expect(crypto.open).toHaveBeenCalledTimes(stage === 'poll' || stage === 'verify' ? 0 : 1);
  expect(consume).toHaveBeenCalledTimes(stage === 'consume' || stage.endsWith('ack') ? 1 : 0);
  expect(transport).toHaveBeenCalledTimes(stage.endsWith('ack') ? 2 : 1);
  expect(await client.poll(notConsumed)).toEqual(terminal);
}));

it('samples the default clock and rechecks expiry at the operation boundary', async () => {
  const defaultClock = build(origin);
  try {
    expect(required(defaultClock.localSession).admit({ ...admission(required(defaultClock.localSession).relayInstance), binding: {
      ...admission(required(defaultClock.localSession).relayInstance).binding, expiresAt: Date.now() - 1,
    } })).toBe(false);
  } finally { defaultClock.localSession?.close(); defaultClock.closeMailbox(); }
  let ticks = 0;
  let expireAt = Infinity;
  const f = fixture(origin, () => ++ticks >= expireAt ? now + 31_000 : now);
  try {
    expireAt = ticks + 2;
    await expectStatus(f.raw('executor', 'frames'), 404);
  } finally { f.stop(); }
});
