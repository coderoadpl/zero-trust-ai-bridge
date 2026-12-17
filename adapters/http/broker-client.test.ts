import { createServer, type ServerResponse } from 'node:http';

import { expect, it } from 'vitest';

import { createBrokerClient } from './broker-client.js';

it('bounds broker calls and fails closed on unhealthy, malformed and redirected responses', async () => {
  let handler = (res: ServerResponse) => res.writeHead(200).end('{"commit":null}');
  const seen: string[] = [];
  const stub = createServer((req, res) => {
    seen.push(req.url ?? '');
    req.resume();
    handler(res);
  });
  await new Promise<void>((resolve) => { stub.listen(0, '127.0.0.1', resolve); });
  const address = stub.address();
  if (address === null || typeof address === 'string') throw new Error('No local address');
  const port = address.port;
  const broker = createBrokerClient(`http://127.0.0.1:${port}`);
  const input = { operation: 'ha.state.get', parameters: { entityId: 'camera.front' } } as const;
  const expectsFailure = { ok: false, error: { code: 'provider_error', message: 'Broker is not reachable or returned invalid data' } };
  try {
    await expect(broker.health()).resolves.toEqual({ ok: true, value: { commit: null } });
    expect(seen).toEqual(['/health']);
    await expect(broker.call({ ...input, parameters: { entityId: 'x'.repeat(17_000) } })).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(seen).toEqual(['/health']);
    handler = (res) => res.writeHead(403).end('fake-noisy-provider-error');
    await expect(broker.call(input)).resolves.toEqual({ ok: false, error: { code: 'forbidden', message: 'Broker refused the operation', details: { requestSent: false } } });
    handler = (res) => res.writeHead(302, { location: `http://127.0.0.1:${port}/unexpected` }).end();
    await expect(broker.call(input)).resolves.toEqual(expectsFailure);
    handler = (res) => res.writeHead(200).end('fake-malformed-response');
    await expect(broker.call(input)).resolves.toEqual(expectsFailure);
    handler = (res) => res.writeHead(200).end('{"commit":"fake-noisy-provider-error"}');
    await expect(broker.health()).resolves.toEqual(expectsFailure);
    handler = (res) => res.writeHead(200).end('"' + 'x'.repeat(300_000) + '"');
    await expect(broker.call(input)).resolves.toEqual(expectsFailure);
    expect(seen).toEqual(['/health', '/call', '/call', '/call', '/health', '/call']);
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
  const broker = createBrokerClient(`http://127.0.0.1:${address.port}`);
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
  await expect(createBrokerClient(`http://127.0.0.1:${address.port}`).call({ operation: 'ha.state.get', parameters: { level: Number.NaN } }))
    .resolves.toEqual({ ok: false, error: { code: 'validation', message: 'Invalid broker operation', details: { requestSent: false } } });
  for (const origin of [`http://[::1]:${address.port}`, `http://localhost:${address.port}`, 'https://127.0.0.1', 'http://broker.invalid']) {
    await expect(createBrokerClient(origin).health()).resolves.toEqual(expectsFailure);
  }
}, 15_000);
