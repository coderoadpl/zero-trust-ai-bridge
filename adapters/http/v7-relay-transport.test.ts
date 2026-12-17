import { createHash, randomBytes, X509Certificate } from 'node:crypto';
import { EventEmitter, once } from 'node:events';
import type { IncomingHttpHeaders, IncomingMessage, ServerResponse } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { createServer as createNetServer, type Server } from 'node:net';
import { TLSSocket } from 'node:tls';

import { afterEach, describe, expect, it, vi } from 'vitest';

import { sealV7EffectPermit } from '#adapters/v7-executor/effect-permit.ts';
import { v7MailboxLimits, v7MailboxMediaType } from '#core/contract/v7-mailbox.ts';

import { selfSignedCertificate } from '../../e2e/self-signed-certificate.js';
import { sendV7RelayRequest } from './v7-relay-transport.ts';

const relayHost = 'relay.test';
const identity = selfSignedCertificate(relayHost);
const stranger = selfSignedCertificate(relayHost);
const spkiOf = (cert: string) =>
  createHash('sha256').update(new X509Certificate(cert).publicKey.export({ type: 'spki', format: 'der' })).digest('base64url');
const token = randomBytes(32).toString('base64url');
const start = 1_700_000_000_000;
const clock = () => start;
const deadline = start + 5_000;
const permit = sealV7EffectPermit({ pin: randomBytes(16).toString('base64url'), generation: 1, clockFloor: start });

type Arrival = { method: string | undefined; url: string | undefined; headers: IncomingHttpHeaders; body: Buffer; servername: unknown };
type Reply = (response: ServerResponse, request: IncomingMessage) => void;

const portOf = (server: Server) => {
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Missing relay fixture address');
  return address.port;
};

const opened: (() => Promise<void>)[] = [];
afterEach(async () => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  await Promise.all(opened.splice(0).map((close) => close()));
});

const startRelay = async (reply: Reply = (response) => { response.end('{"format":7,"status":"ok"}'); }, maxVersion?: 'TLSv1.2') => {
  const arrivals: Arrival[] = [];
  const events = new EventEmitter();
  const arrived = once(events, 'arrival');
  const handshakes = { attempts: 0, secured: 0 };
  const server = createHttpsServer({ cert: identity.cert, key: identity.key, ...(maxVersion ? { maxVersion } : {}) }, (request, response) => {
    const chunks: Buffer[] = [];
    request.on('data', (chunk: Buffer) => { chunks.push(chunk); });
    request.on('end', () => {
      const servername: unknown = request.socket instanceof TLSSocket ? Reflect.get(request.socket, 'servername') : undefined;
      arrivals.push({ method: request.method, url: request.url, headers: request.headers, body: Buffer.concat(chunks), servername });
      events.emit('arrival');
      reply(response, request);
    });
  });
  server.on('connection', () => { handshakes.attempts++; });
  server.on('secureConnection', () => { handshakes.secured++; });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = portOf(server);
  opened.push(() => new Promise<void>((resolve) => { server.closeAllConnections(); server.close(() => { resolve(); }); }));
  return { arrivals, arrived, handshakes, port, peer: { format: 7, origin: `https://${relayHost}:${port}`, port, address: '127.0.0.1', spki: spkiOf(identity.cert), ca: identity.cert } };
};

const always = () => vi.fn((_signal: AbortSignal, issue: (value: typeof permit) => 'request-issued' | undefined) => {
  issue(permit);
  return Promise.resolve();
});
const get = { method: 'GET', path: '/v7/health' } as const;

describe('v7 runtime-owned relay transport', () => {
  it('opens one pinned TLS 1.3 connection, then issues the request on it with the bearer, authority and server name', async () => {
    const relay = await startRelay((response) => { response.writeHead(201); response.end('{"format":7}'); });
    const authorize = always();
    const body = new TextEncoder().encode('{"format":7,"kind":"post"}');
    const answer = await sendV7RelayRequest(relay.peer, token, { method: 'POST', path: '/v7/mailbox/intents', body }, deadline, clock, authorize, new AbortController().signal);
    expect(answer).toEqual({ status: 'answered', code: 201, body: new TextEncoder().encode('{"format":7}') });
    expect(authorize).toHaveBeenCalledTimes(2);
    expect(relay.handshakes).toEqual({ attempts: 1, secured: 1 });
    expect(relay.arrivals).toHaveLength(1);
    expect(relay.arrivals[0]).toMatchObject({ method: 'POST', url: '/v7/mailbox/intents', servername: relayHost, body: Buffer.from(body),
      headers: { host: `${relayHost}:${relay.port}`, authorization: `Bearer ${token}`, 'content-type': v7MailboxMediaType, 'content-length': String(body.byteLength),
        accept: 'application/json', 'user-agent': 'ztab-v7-executor' } });
  });

  it('sends a bodyless GET without a content type', async () => {
    const relay = await startRelay();
    const answer = await sendV7RelayRequest(relay.peer, token, get, deadline, clock, always());
    expect(answer).toEqual({ status: 'answered', code: 200, body: new TextEncoder().encode('{"format":7,"status":"ok"}') });
    expect(relay.arrivals[0]?.headers).not.toHaveProperty('content-type');
    expect(relay.arrivals[0]?.headers).not.toHaveProperty('content-length');
  });

  it.each([
    ['no clock reading', undefined, {}],
    ['an expired deadline', deadline, {}],
    ['a peer without format', start, { peer: { format: undefined } }],
    ['an IP literal origin', start, { peer: { origin: 'https://127.0.0.1' } }],
    ['a non-https origin', start, { peer: { origin: 'http://relay.test' } }],
    ['a peer without a connect port', start, { peer: { port: undefined } }],
    ['a connect port that disagrees with the origin', start, { peer: { port: 1 } }],
    ['an origin without a port and a non-default connect port', start, { peer: { origin: 'https://relay.test' } }],
    ['an origin with a port and the default connect port', start, { peer: { port: 443 } }],
    ['a malformed token', start, { token: 'short' }],
    ['a path outside v7', start, { request: { ...get, path: '/admin' } }],
    ['a path with traversal', start, { request: { ...get, path: '/v7/../admin' } }],
    ['an unknown method', start, { request: { ...get, method: 'DELETE' } }],
    ['an oversized body', start, { request: { method: 'POST', path: '/v7/mailbox/intents', body: new Uint8Array(v7MailboxLimits.requestBytes + 1) } }],
  ] as const)('refuses %s before any authorization or socket', async (_case, now, change) => {
    const relay = await startRelay();
    const authorize = always();
    const peer = 'peer' in change ? { ...relay.peer, ...change.peer } : relay.peer;
    const answer = await sendV7RelayRequest(peer, 'token' in change ? change.token : token, 'request' in change ? change.request : get, deadline, () => now, authorize);
    expect(answer).toEqual({ status: 'failed' });
    expect(authorize).not.toHaveBeenCalled();
    expect(relay.handshakes.attempts).toBe(0);
  });

  it('does not authorize or connect with a signal canceled before the exchange', async () => {
    const relay = await startRelay();
    const authorize = always();
    expect(await sendV7RelayRequest(relay.peer, token, get, deadline, clock, authorize, AbortSignal.abort())).toEqual({ status: 'failed' });
    expect(authorize).not.toHaveBeenCalled();
    expect(relay.handshakes.attempts).toBe(0);
  });

  it.each([
    ['a different pinned key', (peer: Record<string, unknown>) => ({ ...peer, spki: spkiOf(stranger.cert) })],
    ['a different trust anchor', (peer: Record<string, unknown>) => ({ ...peer, ca: stranger.cert })],
    ['a different host name', (peer: Record<string, unknown>) => ({ ...peer, origin: String(peer.origin).replace(relayHost, 'other.test') })],
  ] as const)('refuses an unverified peer with %s and issues no request', async (_case, change) => {
    const relay = await startRelay();
    const authorize = always();
    expect(await sendV7RelayRequest(change(relay.peer), token, get, deadline, clock, authorize)).toEqual({ status: 'failed' });
    expect(authorize).toHaveBeenCalledOnce();
    expect(relay.arrivals).toEqual([]);
  });

  it('refuses a relay that only negotiates TLS 1.2', async () => {
    const relay = await startRelay(undefined, 'TLSv1.2');
    const authorize = always();
    expect(await sendV7RelayRequest(relay.peer, token, get, deadline, clock, authorize)).toEqual({ status: 'failed' });
    expect(authorize).toHaveBeenCalledOnce();
    expect(relay.arrivals).toEqual([]);
  });

  it('checks the negotiated protocol after the handshake before authorizing a request', async () => {
    const relay = await startRelay();
    vi.spyOn(TLSSocket.prototype, 'getProtocol').mockReturnValue('TLSv1.2');
    const authorize = always();
    expect(await sendV7RelayRequest(relay.peer, token, get, deadline, clock, authorize)).toEqual({ status: 'failed' });
    expect(authorize).toHaveBeenCalledOnce();
    expect(relay.arrivals).toEqual([]);
  });

  it('fails without a socket when the connect authorization does not proceed or throws', async () => {
    const relay = await startRelay();
    expect(await sendV7RelayRequest(relay.peer, token, get, deadline, clock, () => Promise.resolve())).toEqual({ status: 'failed' });
    expect(await sendV7RelayRequest(relay.peer, token, get, deadline, clock, () => Promise.reject(new Error('seat write failed')))).toEqual({ status: 'failed' });
    expect(relay.handshakes.attempts).toBe(0);
  });

  it('does not open a socket when the exchange is canceled while the connect is being authorized', async () => {
    const relay = await startRelay();
    const cancel = new AbortController();
    const authorize = vi.fn((_signal: AbortSignal, issue: (value: typeof permit) => 'request-issued' | undefined) => {
      cancel.abort();
      issue(permit);
      return Promise.resolve();
    });
    expect(await sendV7RelayRequest(relay.peer, token, get, deadline, clock, authorize, cancel.signal)).toEqual({ status: 'failed' });
    expect(relay.handshakes.attempts).toBe(0);
  });

  it.each([
    ['does not proceed', () => Promise.resolve()],
    ['throws', () => Promise.reject(new Error('seat write failed'))],
    ['is canceled before it proceeds', (issue: () => unknown, cancel: AbortController) => { cancel.abort(); issue(); return Promise.resolve(); }],
  ] as const satisfies readonly (readonly [string, (issue: () => unknown, cancel: AbortController) => Promise<void>])[])('issues no request on a verified connection when the request authorization %s', async (_case, second) => {
    const relay = await startRelay();
    const cancel = new AbortController();
    let calls = 0;
    const authorize = vi.fn((_signal: AbortSignal, issue: (value: typeof permit) => 'request-issued' | undefined) => {
      calls++;
      if (calls === 1) {
        issue(permit);
        return Promise.resolve();
      }
      return second(() => issue(permit), cancel);
    });
    expect(await sendV7RelayRequest(relay.peer, token, get, deadline, clock, authorize, cancel.signal)).toEqual({ status: 'failed' });
    expect(authorize).toHaveBeenCalledTimes(2);
    expect(relay.handshakes.attempts).toBe(1);
    expect(relay.arrivals).toEqual([]);
  });

  it('reports an uncertain outcome once a request was issued and the exchange is canceled', async () => {
    const relay = await startRelay(() => undefined);
    const cancel = new AbortController();
    const pending = sendV7RelayRequest(relay.peer, token, get, deadline, clock, always(), cancel.signal);
    await relay.arrived;
    cancel.abort();
    expect(await pending).toEqual({ status: 'uncertain_outcome' });
  });

  it.each([
    ['an oversized answer', (response: ServerResponse) => { response.end(Buffer.alloc(v7MailboxLimits.requestBytes + 1)); }],
    ['a truncated answer', (response: ServerResponse) => {
      response.writeHead(200, { 'content-length': '100' });
      response.write('{"format"');
      setImmediate(() => { response.socket?.destroy(); });
    }],
    ['a dropped connection', (_response: ServerResponse, request: IncomingMessage) => { request.socket.destroy(); }],
  ] as const)('reports an uncertain outcome for %s', async (_case, reply) => {
    const relay = await startRelay(reply);
    expect(await sendV7RelayRequest(relay.peer, token, get, deadline, clock, always())).toEqual({ status: 'uncertain_outcome' });
    expect(relay.arrivals).toHaveLength(1);
  });

  it('bounds an issued request by the remaining effect budget', async () => {
    const relay = await startRelay(() => undefined);
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const pending = sendV7RelayRequest(relay.peer, token, get, start + 3_000, clock, always());
    await relay.arrived;
    await vi.advanceTimersByTimeAsync(3_000);
    expect(await pending).toEqual({ status: 'uncertain_outcome' });
  });

  it('stops a connection that does not finish its handshake without authorizing a request', async () => {
    const server = createNetServer((socket) => { socket.resume(); });
    const connected = once(server, 'connection');
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    opened.push(() => new Promise<void>((resolve) => { server.close(() => { resolve(); }); }));
    const relay = await startRelay();
    const authorize = always();
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const pending = sendV7RelayRequest({ ...relay.peer, origin: `https://${relayHost}:${portOf(server)}`, port: portOf(server) }, token, get, deadline, clock, authorize);
    await connected;
    await vi.advanceTimersByTimeAsync(2_001);
    expect(await pending).toEqual({ status: 'failed' });
    expect(authorize).toHaveBeenCalledOnce();
  });

  it('connects to the default https port at the pinned address when the origin has no port', async () => {
    const relay = await startRelay();
    const authorize = always();
    expect(await sendV7RelayRequest({ ...relay.peer, origin: `https://${relayHost}`, port: 443 }, token, get, deadline, clock, authorize)).toEqual({ status: 'failed' });
    expect(authorize).toHaveBeenCalledOnce();
    expect(relay.handshakes.attempts).toBe(0);
  });
});
