import * as nodeCrypto from 'node:crypto';
import { createServer, request as httpRequest, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { createBroker, parseCatalogue } from './server.ts';

vi.mock('node:crypto', async (importOriginal) => {
  const actual = await importOriginal<typeof nodeCrypto>();
  return { ...actual, timingSafeEqual: vi.fn(actual.timingSafeEqual) };
});

const callerToken = 'fake-broker-caller-token-0123456789abcdef';
const authorized = { authorization: `Bearer ${callerToken}` };

const entries = [
  { operation: 'ha.state.get', resource: 'camera.front', parameters: { entityId: 'camera.front' }, response: { entity_id: true, state: true, attributes: { access_token: true, entity_picture: true, camera: { labels: true, apiKey: true, links: true } } } },
  { operation: 'ha.state.list', resource: 'camera.front', parameters: {}, response: { entity_id: true, state: true } },
  { operation: 'ha.service.call', resource: 'light.turn_on', parameters: { domain: 'light', service: 'turn_on', entityId: 'light.first', data: { brightness: 20, transition: 2 } }, response: { entity_id: true } },
  { operation: 'ha.service.call', resource: 'light.turn_on', parameters: { domain: 'light', service: 'turn_on', entityId: 'light.second', data: { brightness: 10, transition: 2 } }, response: { entity_id: true } },
];

const camera = {
  entity_id: 'camera.front', state: 'idle', secret: 'fake-not-exported',
  attributes: {
    access_token: 'fake-camera-token', entity_picture: '/api/camera_proxy/camera.front?%74oken=fake-camera-token',
    camera: { labels: ['front'], apiKey: 'fake-api-key', links: ['/redacted?api_key=fake-api-key', 'fake-real-provider-token', 'https://user:fake@camera.invalid', '/fragment#refresh_token=fake', '/local/safe'] },
  },
};

const bind = async (server: Server) => {
  await new Promise<void>((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('No HTTP address');
  const { port }: AddressInfo = address;
  return `http://127.0.0.1:${port}`;
};

const close = (server: Server) => new Promise<void>((resolve) => { server.close(() => { resolve(); }); });

describe('closed broker catalogue', () => {
  const servers: Server[] = [];
  const calls: string[] = [];
  let url = '';
  let upstream = '';
  let response: unknown;
  const broker = async (catalogue: unknown, providerToken = 'fake-real-provider-token') => {
    const server = createBroker({
      catalogue: parseCatalogue(catalogue), commit: 'a'.repeat(40), providerToken, callerToken,
      exchange: (request) => new Promise((resolve, reject) => {
        const outgoing = httpRequest(upstream + request.path, { method: request.method }, (body) => {
          resolve({ ok: body.statusCode === 200, body });
        });
        outgoing.on('error', reject);
        outgoing.end(request.body);
      }),
    });
    servers.push(server);
    return bind(server);
  };
  const call = (operation: string, parameters: unknown, base = url) => fetch(`${base}/call`, {
    method: 'POST', headers: authorized, body: JSON.stringify({ operation, parameters }),
  });
  beforeEach(async () => {
    response = camera;
    calls.length = 0;
    const stub = createServer((req, res) => {
      calls.push(`${req.method ?? ''} ${req.url ?? ''}`);
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify(response));
    });
    servers.push(stub);
    upstream = await bind(stub);
    url = await broker(entries);
  });
  afterEach(async () => { await Promise.all(servers.splice(0).map(close)); });

  it('has an empty default, rejects unknown operations, entities, extra keys and cross-tuple combinations', async () => {
    const empty = await broker([]);
    for (const result of await Promise.all([
      call('ha.state.get', { entityId: 'camera.front' }, empty),
      call('ha.user.list', {}),
      call('ha.state.get', { entityId: 'camera.back' }),
      call('ha.state.get', { entityId: 'camera.front', extra: true }),
      call('ha.service.call', { domain: 'light', service: 'turn_on', entityId: 'light.first', data: { brightness: 10, transition: 2 } }),
    ])) expect(result.status).toBe(403);
    expect(calls).toEqual([]);
  });

  it('allows only enumerated keys and strips credential fields and token URLs recursively', async () => {
    const result = await call('ha.state.get', { entityId: 'camera.front' });
    expect(result.status).toBe(200);
    await expect(result.json()).resolves.toEqual({
      entity_id: 'camera.front', state: 'idle', attributes: { camera: { labels: ['front'], links: ['/local/safe'] } },
    });
    expect(calls).toEqual(['GET /api/states/camera.front']);
  });

  it('omits projected credential names and encoded copies of the provider token', async () => {
    const names = ['access_key', 'accessKey', 'client_key', 'ssh_key', 'deploy_keys', 'api_key_id', 'private_key_id', 'passphrase', 'pwd', 'pin', 'session_id', 'sid', 'jwt', 'otp', 'psk', 'webhook_id', 'oauth', 'nonce'];
    const attributes = Object.fromEntries(names.map((name) => [name, 'fake-credential-value']));
    const providerToken = 'fixture+token/with=chars';
    const testUrl = await broker([{ ...entries[0], response: { attributes: Object.fromEntries([...names, 'links'].map((name) => [name, true])) } }], providerToken);
    response = { ...camera, attributes: { ...attributes, links: [
      '/path/' + encodeURIComponent(providerToken),
      '/path?other=%broken&next=fixture%2Btoken%2Fwith%3Dchars',
      '/path#route?other=%broken&next=fixture%2Btoken%2Fwith%3Dchars',
      '/path?next=%broken',
    ] } };
    await expect((await call('ha.state.get', { entityId: 'camera.front' }, testUrl)).json()).resolves.toEqual({ attributes: { links: ['/path?next=%broken'] } });
  });

  it('limits list output to enumerated entities and maps an exact write tuple to a fixed route', async () => {
    response = [camera, { ...camera, entity_id: 'camera.back' }];
    await expect((await call('ha.state.list', {})).json()).resolves.toEqual([{ entity_id: 'camera.front', state: 'idle' }]);
    const result = await call('ha.service.call', { service: 'turn_on', domain: 'light', data: { transition: 2, brightness: 20 }, entityId: 'light.first' });
    expect(result.status).toBe(200);
    expect(calls).toEqual(['GET /api/states', 'POST /api/services/light/turn_on']);
  });

  it('projects a large state list without raising the projected response limit', async () => {
    const largeState = 'a'.repeat(300_000);
    response = [camera, { entity_id: 'camera.back', state: largeState }];
    const admitted = await call('ha.state.list', {});
    expect(admitted.status).toBe(200);
    await expect(admitted.json()).resolves.toEqual([{ entity_id: 'camera.front', state: 'idle' }]);
    response = [{ ...camera, state: largeState }];
    expect((await call('ha.state.list', {})).status).toBe(502);
    response = [camera, { entity_id: 'camera.back', state: 'a'.repeat(8 * 1024 * 1024) }];
    const refused = await call('ha.state.list', {});
    expect(refused.status).toBe(502);
    await expect(refused.json()).resolves.toEqual({ error: 'provider_unavailable' });
  });

  it('rejects oversized bodies and exposes only the validated commit on health', async () => {
    response = { entity_id: 'camera.front', state: 'a'.repeat(300_000) };
    const result = await call('ha.state.get', { entityId: 'camera.front' });
    expect(result.status).toBe(502);
    await expect(result.json()).resolves.toEqual({ error: 'provider_unavailable' });
    expect((await call('ha.state.get', { entityId: 'a'.repeat(20_000) })).status).toBe(413);
    await expect((await fetch(`${url}/health`)).json()).resolves.toEqual({ commit: 'a'.repeat(40) });
  });

  it('refuses malformed requests, wrong response subjects and unknown paths', async () => {
    expect((await fetch(`${url}/call`, { method: 'POST', headers: authorized, body: '{' })).status).toBe(400);
    expect((await fetch(`${url}/call`, { method: 'POST', headers: authorized, body: '{}' })).status).toBe(400);
    expect((await fetch(`${url}/call?extra=value`, { method: 'POST' })).status).toBe(404);
    response = { ...camera, entity_id: 'camera.back' };
    expect((await call('ha.state.get', { entityId: 'camera.front' })).status).toBe(502);
    expect((await call('ha.state.list', {})).status).toBe(502);
  });

  it('refuses /call without the dedicated caller bearer before reading the body or reaching the provider', async () => {
    const body = JSON.stringify({ operation: 'ha.state.get', parameters: { entityId: 'camera.front' } });
    const attempts: (Record<string, string> | undefined)[] = [
      undefined,
      { authorization: '' },
      { authorization: `Bearer ${callerToken}x` },
      { authorization: `Bearer ${callerToken.slice(0, -1)}` },
      { authorization: `bearer ${callerToken}` },
      { authorization: `Basic ${callerToken}` },
      { authorization: `Bearer  ${callerToken}` },
      { authorization: 'Bearer fake-real-provider-token' },
    ];
    for (const headers of attempts) {
      const refused = await fetch(`${url}/call`, { method: 'POST', body, ...(headers === undefined ? {} : { headers }) });
      expect(refused.status).toBe(401);
      expect(refused.headers.get('www-authenticate')).toBe('Bearer');
      await expect(refused.json()).resolves.toEqual({ error: 'unauthorized' });
    }
    const oversized = await fetch(`${url}/call`, { method: 'POST', body: 'x'.repeat(20_000) });
    expect(oversized.status).toBe(401);
    expect(calls).toEqual([]);
    expect((await fetch(`${url}/health`)).status).toBe(200);
    const granted = await fetch(`${url}/call`, { method: 'POST', headers: authorized, body });
    expect(granted.status).toBe(200);
    expect(calls).toEqual(['GET /api/states/camera.front']);
  });

  it('compares the presented caller bearer in constant time', async () => {
    const compare = vi.mocked(nodeCrypto.timingSafeEqual);
    compare.mockClear();
    expect((await fetch(`${url}/call`, { method: 'POST', headers: { authorization: 'Bearer wrong-token' }, body: '{}' })).status).toBe(401);
    expect((await fetch(`${url}/call`, { method: 'POST', body: '{}' })).status).toBe(401);
    expect((await fetch(`${url}/call`, { method: 'POST', headers: authorized, body: '{}' })).status).toBe(400);
    expect(compare).toHaveBeenCalledTimes(3);
    for (const [presented, expected] of compare.mock.calls) {
      expect(presented.byteLength).toBe(32);
      expect(expected.byteLength).toBe(32);
    }
  });

  it('refuses to build a broker without a strong caller token', () => {
    const options = { catalogue: [], commit: '', exchange: () => Promise.reject(new Error('unused')) };
    for (const weak of ['', 'short', 'x'.repeat(31), `${'x'.repeat(40)} y`, 'x'.repeat(513)]) {
      expect(() => createBroker({ ...options, callerToken: weak })).toThrow('Invalid caller token');
    }
  });

  it('rejects unknown routes and inconsistent catalogue tuples at load', () => {
    expect(() => parseCatalogue([{ operation: 'ha.token.get', resource: 'token', parameters: {}, response: {} }])).toThrow();
    expect(() => parseCatalogue([{ ...entries[0], resource: 'camera.back' }])).toThrow();
    expect(() => parseCatalogue([{ ...entries[0], response: { attributes: ['friendly_name'] } }])).toThrow();
    expect(() => parseCatalogue({})).toThrow('Invalid catalogue');
    expect(() => parseCatalogue([entries[0], entries[0]])).toThrow('Invalid catalogue tuple');
    expect(() => parseCatalogue([{ ...entries[1], parameters: { entityId: 'camera.front' } }])).toThrow('Invalid catalogue tuple');
    expect(() => parseCatalogue([{ ...entries[2], parameters: { domain: 'light', service: 'turn_on', entityId: 'light.first', data: { area_id: 'all' } } }])).toThrow('Invalid catalogue tuple');
  });
});
