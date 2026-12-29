import { chmod, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer, type ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { expect, it, vi } from 'vitest';

import { createBrokerClient, loadBrokerCallerToken } from './broker-client.js';

const callerToken = 'fake-broker-caller-token-0123456789abcdef';
const callInput = { operation: 'ha.state.get', parameters: { entityId: 'camera.front' } } as const;
const unavailableMessage = 'Broker is not reachable or returned invalid data';
const healthFailure = { ok: false, error: { code: 'provider_error', message: unavailableMessage } };
const notSentFailure = { ok: false, error: { code: 'provider_error', message: unavailableMessage, details: { requestSent: false } } };
const uncertainFailure = (details: { reason?: string; requestSent: true }) =>
  ({ ok: false, error: { code: 'uncertain_outcome', message: 'The broker call may have reached the provider', details } });

const withStub = async (respond: (res: ServerResponse) => void, run: (port: number, seen: readonly string[]) => Promise<void>) => {
  const seen: string[] = [];
  const stub = createServer((req, res) => {
    seen.push(req.url ?? '');
    req.resume();
    req.once('end', () => { respond(res); });
  });
  await new Promise<void>((resolve) => { stub.listen(0, '127.0.0.1', resolve); });
  try {
    const address = stub.address();
    if (address === null || typeof address === 'string') throw new Error('No local address');
    await run(address.port, seen);
  } finally {
    await new Promise<void>((resolve) => { stub.close(() => { resolve(); }); stub.closeAllConnections(); });
  }
};

it('bounds broker calls and fails closed on unhealthy, malformed and redirected responses', async () => {
  let handler = (res: ServerResponse) => res.writeHead(200).end('{"commit":null}');
  const seen: string[] = [];
  const authorizations: (string | undefined)[] = [];
  const stub = createServer((req, res) => {
    seen.push(req.url ?? '');
    authorizations.push(req.headers.authorization);
    req.resume();
    handler(res);
  });
  await new Promise<void>((resolve) => { stub.listen(0, '127.0.0.1', resolve); });
  const address = stub.address();
  if (address === null || typeof address === 'string') throw new Error('No local address');
  const port = address.port;
  const broker = createBrokerClient(`http://127.0.0.1:${port}`, callerToken);
  const input = { operation: 'ha.state.get', parameters: { entityId: 'camera.front' } } as const;
  const expectsFailure = { ok: false, error: { code: 'provider_error', message: 'Broker is not reachable or returned invalid data' } };
  try {
    await expect(broker.health()).resolves.toEqual({ ok: true, value: { commit: null } });
    expect(seen).toEqual(['/health']);
    await expect(broker.call({ ...input, parameters: { entityId: 'x'.repeat(17_000) } })).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(seen).toEqual(['/health']);
    handler = (res) => res.writeHead(403).end('fake-noisy-provider-error');
    await expect(broker.call(input)).resolves.toEqual({ ok: false, error: { code: 'forbidden', message: 'Broker refused the operation', details: { requestSent: false } } });
    handler = (res) => res.writeHead(401, { 'www-authenticate': 'Bearer' }).end('{"error":"unauthorized"}');
    await expect(broker.call(input)).resolves.toEqual({ ok: false, error: { code: 'provider_error', message: 'Broker refused the ZTAB caller credential', details: { requestSent: false } } });
    handler = (res) => res.writeHead(302, { location: `http://127.0.0.1:${port}/unexpected` }).end();
    await expect(broker.call(input)).resolves.toEqual(uncertainFailure({ requestSent: true }));
    handler = (res) => res.writeHead(200).end('fake-malformed-response');
    await expect(broker.call(input)).resolves.toEqual(uncertainFailure({ requestSent: true }));
    handler = (res) => res.writeHead(200).end('{"commit":"fake-noisy-provider-error"}');
    await expect(broker.health()).resolves.toEqual(expectsFailure);
    handler = (res) => res.writeHead(200).end('"' + 'x'.repeat(300_000) + '"');
    await expect(broker.call(input)).resolves.toEqual(uncertainFailure({ requestSent: true }));
    expect(seen).toEqual(['/health', '/call', '/call', '/call', '/call', '/health', '/call']);
    expect(authorizations).toEqual([undefined, ...Array<string>(4).fill(`Bearer ${callerToken}`), undefined, `Bearer ${callerToken}`]);
  } finally { await new Promise<void>((resolve) => { stub.close(() => { resolve(); }); }); }
  await expect(broker.health()).resolves.toEqual(expectsFailure);
});

it('times out a slow health response without shortening the broker call budget', async () => {
  const stub = createServer((req, res) => {
    req.resume();
    const timer = setTimeout(() => res.writeHead(200).end(req.url === '/health' ? '{"commit":null}' : '{"state":"idle"}'), 2_500);
    res.once('close', () => { clearTimeout(timer); });
  });
  await new Promise<void>((resolve) => { stub.listen(0, '127.0.0.1', resolve); });
  const address = stub.address();
  if (address === null || typeof address === 'string') throw new Error('No local address');
  const broker = createBrokerClient(`http://127.0.0.1:${address.port}`, callerToken);
  try {
    const [health, call] = await Promise.all([
      broker.health(),
      broker.call({ operation: 'ha.state.get', parameters: { entityId: 'camera.front' } }),
    ]);
    expect(health).toMatchObject({ ok: false, error: { code: 'provider_error' } });
    expect(call).toEqual({ ok: true, value: { state: 'idle' } });
  } finally { await new Promise<void>((resolve) => { stub.close(() => { resolve(); }); }); }
}, 15_000);

it('fails closed for a malformed call and for every address form that has no broker behind it', async () => {
  const expectsFailure = { ok: false, error: { code: 'provider_error', message: 'Broker is not reachable or returned invalid data' } };
  const closed = createServer();
  await new Promise<void>((resolve) => { closed.listen(0, '127.0.0.1', resolve); });
  const address = closed.address();
  if (address === null || typeof address === 'string') throw new Error('No local address');
  await new Promise<void>((resolve) => { closed.close(() => { resolve(); }); });
  await expect(createBrokerClient(`http://127.0.0.1:${address.port}`, callerToken).call({ operation: 'ha.state.get', parameters: { level: Number.NaN } }))
    .resolves.toEqual({ ok: false, error: { code: 'validation', message: 'Invalid broker operation', details: { requestSent: false } } });
  for (const origin of [`http://[::1]:${address.port}`, `http://localhost:${address.port}`, 'https://127.0.0.1', 'http://broker.invalid']) {
    await expect(createBrokerClient(origin, callerToken).health()).resolves.toEqual(expectsFailure);
  }
}, 15_000);

it('refuses a weak caller token and loads only a private, well-formed token file', async () => {
  for (const weak of ['', 'short', 'x'.repeat(31), `${'x'.repeat(40)} y`]) {
    expect(() => createBrokerClient('http://127.0.0.1:1', weak)).toThrow('Broker caller token');
  }
  const dir = await mkdtemp(join(tmpdir(), 'ztab-broker-caller-'));
  try {
    const file = join(dir, 'caller');
    await expect(loadBrokerCallerToken(file)).rejects.toThrow('must be an existing regular file');
    await expect(loadBrokerCallerToken(dir)).rejects.toThrow('must be an existing regular file');
    await writeFile(file, `${callerToken}\n`, { mode: 0o600 });
    await expect(loadBrokerCallerToken(file)).resolves.toBe(callerToken);
    await chmod(file, 0o640);
    await expect(loadBrokerCallerToken(file)).rejects.toThrow('must have mode 0600; found 640');
    await writeFile(file, 'short', { mode: 0o600 });
    await chmod(file, 0o600);
    await expect(loadBrokerCallerToken(file)).rejects.toThrow('32 to 512 printable ASCII characters');
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

it.each([400, 404, 413])('reports broker status %i as a call that never reached the provider', async (status) => {
  await withStub((res) => res.writeHead(status).end('{"error":"fake-refusal"}'), async (port, seen) => {
    const broker = createBrokerClient(`http://127.0.0.1:${port}`, callerToken);
    await expect(broker.call(callInput)).resolves.toEqual(notSentFailure);
    await expect(broker.health()).resolves.toEqual(healthFailure);
    expect(seen).toEqual(['/call', '/health']);
  });
});

it.each<[string, (res: ServerResponse) => void]>([
  ['a 502 status', (res) => res.writeHead(502).end('{"error":"provider_unavailable"}')],
  ['a 302 status', (res) => res.writeHead(302, { location: '/unexpected' }).end()],
  ['an oversized body', (res) => res.writeHead(200).end(`"${'x'.repeat(300_000)}"`)],
  ['malformed JSON', (res) => res.writeHead(200).end('fake-malformed-response')],
  ['JSON outside the output schema', (res) => res.writeHead(200).end('{"commit":1e999}')],
  ['a body cut off by a reset', (res) => { res.writeHead(200, { 'content-length': '100' }); res.write('{', () => { res.destroy(); }); }],
])('reports a broker call answered with %s as uncertain', async (_name, respond) => {
  await withStub(respond, async (port, seen) => {
    const broker = createBrokerClient(`http://127.0.0.1:${port}`, callerToken);
    await expect(broker.call(callInput)).resolves.toEqual(uncertainFailure({ requestSent: true }));
    await expect(broker.health()).resolves.toEqual(healthFailure);
    expect(seen).toEqual(['/call', '/health']);
  });
});

it('reports a broker call reset after the request was received as uncertain', async () => {
  await withStub((res) => { res.destroy(); }, async (port, seen) => {
    const broker = createBrokerClient(`http://127.0.0.1:${port}`, callerToken);
    await expect(broker.call(callInput)).resolves.toEqual(uncertainFailure({ reason: 'connection_lost', requestSent: true }));
    await expect(broker.health()).resolves.toEqual(healthFailure);
    expect(seen).toEqual(['/call', '/health']);
  });
});

it('reports a broker call that times out after the request was received as uncertain', async () => {
  let deadline = new AbortController();
  const timeout = vi.spyOn(AbortSignal, 'timeout').mockImplementation(() => {
    deadline = new AbortController();
    return deadline.signal;
  });
  try {
    await withStub(() => { deadline.abort(); }, async (port, seen) => {
      const broker = createBrokerClient(`http://127.0.0.1:${port}`, callerToken);
      await expect(broker.call(callInput)).resolves.toEqual(uncertainFailure({ reason: 'timeout', requestSent: true }));
      await expect(broker.health()).resolves.toEqual(healthFailure);
      expect(seen).toEqual(['/call', '/health']);
    });
  } finally { timeout.mockRestore(); }
});

it('reports a broker call that fails before the request is sent as not sent', async () => {
  let closedPort = 0;
  await withStub((res) => res.end(), async (port, seen) => {
    closedPort = port;
    await expect(createBrokerClient(`https://127.0.0.1:${port}`, callerToken).call(callInput)).resolves.toEqual(notSentFailure);
    expect(seen).toEqual([]);
  });
  for (const origin of [`http://127.0.0.1:${closedPort}`, 'http://broker.invalid']) {
    await expect(createBrokerClient(origin, callerToken).call(callInput)).resolves.toEqual(notSentFailure);
  }
}, 15_000);
