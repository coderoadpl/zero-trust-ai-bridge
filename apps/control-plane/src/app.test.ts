import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';

import { describe, expect, it, vi } from 'vitest';

import { generateV7KeyPair } from '#adapters/crypto/v7-keys.ts';
import { sealV7StoredVersion } from '#adapters/crypto/v7-record.ts';
import { encodeV7StoredVersion, parseV7StoredVersion, v7SigningBytes, v7TrialStaticHeader } from '#core/contract/v7-record.ts';
import { v7RelayMediaType, v7RelayPaths, v7RelayRoutes } from '#core/contract/v7-relay.ts';

import { buildV7Relay } from './app.ts';
import { createV7ObjectAuthority, relayAuthorization } from './authority.ts';
import { parseV7RelayEnv } from './config.ts';

const scope = (bytes = randomBytes(32)) => ({ token: bytes.toString('base64url'), hash: createHash('sha256').update(bytes).digest('base64url') });
const reader = scope();
const writer = scope();
const env = {
  ZTAB_V7_DATA: '/var/lib/ztab-v7', ZTAB_V7_ORIGIN: 'https://test-v7.invalid',
  ZTAB_V7_TENANT: '00000000-0000-4000-8000-000000000001',
  ZTAB_V7_SIGNER_SPKI: generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
  ZTAB_V7_READER_SHA256: reader.hash, ZTAB_V7_WRITER_SHA256: writer.hash,
};

const valid = parseV7RelayEnv({ ...env, PATH: '/usr/bin' });
if (!valid.success) throw new Error('Invalid v7 test configuration');

describe('positive v7 relay surface', () => {
  it('only mounts the configured declared routes and does not infer a base path, credentials or origin', async () => {
    const log = vi.fn();
    const app = buildV7Relay(valid.data, { put: () => Promise.resolve(false), get: () => Promise.reject(new Error('private diagnostic')) },
      createV7ObjectAuthority(valid.data), log);
    expect(app.routes.filter(({ method }) => method !== 'ALL').map(({ method, path }) => `${method} ${path}`).sort())
      .toEqual(v7RelayRoutes.filter(({ path }) => !path.includes(':inbox')).map(({ method, path }) => `${method} ${path}`).sort());
    const host = new URL(env.ZTAB_V7_ORIGIN).host;
    const request = (path: string, method: string, headers?: Record<string, string>) =>
      app.request(`${env.ZTAB_V7_ORIGIN}${path}`, { method, headers: { Host: host, ...headers } });
    expect((await request(v7RelayPaths.health, 'GET')).status).toBe(200);
    expect((await app.request(`${env.ZTAB_V7_ORIGIN}${v7RelayPaths.health}`)).status).toBe(404);
    expect((await request(v7RelayPaths.health, 'HEAD')).status).toBe(404);
    expect((await request(`${v7RelayPaths.health}?a=1`, 'GET')).status).toBe(404);
    expect((await request(v7RelayPaths.health, 'GET', { Upgrade: 'websocket' })).status).toBe(404);
    expect((await request('/ztab/v7/health', 'GET')).status).toBe(404);
    expect((await request('/v7/objects/invalid', 'GET', { Authorization: `Bearer ${reader.token}` })).status).toBe(400);
    const failure = await request(v7RelayPaths.object.replace(':id', scope().hash), 'GET', { Authorization: `Bearer ${reader.token}` });
    expect(failure.status).toBe(500);
    expect(await failure.json()).toEqual({ format: 7, error: 'internal' });
    expect(log).toHaveBeenCalledExactlyOnceWith();
    app.closeMailbox();
  });

  it('reports a saturated store without changing the positive route or admitting an encoded body', async () => {
    const tenantId = env.ZTAB_V7_TENANT;
    const author = generateV7KeyPair(tenantId, 'owner-signing');
    const wire = await sealV7StoredVersion(v7TrialStaticHeader({ tenantId, poolId: tenantId, secretId: tenantId }), new Uint8Array([36]), {
      author: author.privateKey, executor: generateV7KeyPair(tenantId, 'executor-recipient').publicKey,
      recovery: generateV7KeyPair(tenantId, 'recovery-recipient').publicKey,
    });
    if (!wire.ok) throw new Error('Invalid v7 test record');
    const put = vi.fn().mockResolvedValue(false);
    const app = buildV7Relay(valid.data, { put, get: () => Promise.resolve(undefined) }, { accepts: () => true }, vi.fn());
    const id = scope().hash;
    const url = `${env.ZTAB_V7_ORIGIN}${v7RelayPaths.object.replace(':id', id)}`;
    const request = (options?: { encoded?: boolean; empty?: boolean }) => app.request(url, {
      method: 'PUT', headers: { Host: new URL(url).host, Authorization: `Bearer ${writer.token}`,
        'Content-Type': v7RelayMediaType, ...(options?.encoded ? { 'Content-Encoding': 'gzip' } : {}) },
      ...(options?.empty ? {} : { body: Uint8Array.from(wire.value) }),
    });
    expect((await request({ encoded: true })).status).toBe(400);
    expect((await request({ empty: true })).status).toBe(400);
    expect(put).not.toHaveBeenCalled();
    const limited = await request();
    expect(limited.status).toBe(429);
    expect(await limited.json()).toEqual({ format: 7, error: 'rate_limited' });
    expect(put).toHaveBeenCalledExactlyOnceWith(id, wire.value);
  });

  it('authenticates the full signed object before storage and only returns it to the reader', async () => {
    const tenantId = env.ZTAB_V7_TENANT;
    const author = generateV7KeyPair(tenantId, 'owner-signing');
    const wire = await sealV7StoredVersion(v7TrialStaticHeader({ tenantId, poolId: tenantId, secretId: tenantId }), new Uint8Array([37]), {
      author: author.privateKey, executor: generateV7KeyPair(tenantId, 'executor-recipient').publicKey,
      recovery: generateV7KeyPair(tenantId, 'recovery-recipient').publicKey,
    });
    if (!wire.ok) throw new Error('Invalid v7 test record');
    const parsed = parseV7StoredVersion(wire.value);
    if (!parsed.ok) throw new Error('Invalid signed test record');
    const configured = { ...valid.data,
      ZTAB_V7_SIGNER_SPKI: author.publicKey.key.export({ type: 'spki', format: 'der' }).toString('base64url'),
    };
    const foreign = createV7ObjectAuthority({ ...configured, ZTAB_V7_TENANT: '00000000-0000-4000-8000-000000000002' });
    const id = scope(Buffer.from(v7SigningBytes(parsed.value.body))).hash;
    expect(foreign.accepts(id, parsed.value)).toBe(false);
    expect(createV7ObjectAuthority(valid.data).accepts(id, parsed.value)).toBe(false);
    const objects = new Map<string, Uint8Array>();
    const app = buildV7Relay(configured, {
      get: (key) => Promise.resolve(objects.get(key)),
      put: (key, bytes) => { objects.set(key, bytes); return Promise.resolve(true); },
    }, createV7ObjectAuthority(configured), vi.fn());
    const host = new URL(env.ZTAB_V7_ORIGIN).host;
    const request = (key: string, method: string, headers: Record<string, string>, bytes?: Uint8Array) =>
      app.request(`${env.ZTAB_V7_ORIGIN}${v7RelayPaths.object.replace(':id', key)}`, {
        method, headers: { Host: host, ...headers }, ...(bytes ? { body: Uint8Array.from(bytes) } : {}),
      });
    const read = { Authorization: `Bearer ${reader.token}` };
    const write = { Authorization: `Bearer ${writer.token}`, 'Content-Type': v7RelayMediaType };
    expect((await request(id, 'GET', {})).status).toBe(401);
    expect((await request(id, 'GET', read)).status).toBe(404);
    expect((await request(id, 'PUT', read, wire.value)).status).toBe(401);
    expect((await request('not-an-id', 'PUT', write, wire.value)).status).toBe(400);
    expect((await request(id, 'PUT', { ...write, 'Content-Type': 'application/json' }, wire.value)).status).toBe(400);
    expect((await request(id, 'PUT', { ...write, 'Content-Length': 'invalid' }, wire.value)).status).toBe(400);
    expect((await request(id, 'PUT', { ...write, 'Content-Length': '65537' }, wire.value)).status).toBe(400);
    expect((await request(id, 'PUT', write, new Uint8Array([37]))).status).toBe(400);
    const forged = encodeV7StoredVersion({ ...parsed.value, signature: Buffer.alloc(64).toString('base64url') });
    expect((await request(id, 'PUT', write, forged)).status).toBe(403);
    expect((await request(scope().hash, 'PUT', write, wire.value)).status).toBe(403);
    expect(objects.size).toBe(0);
    expect(await (await request(id, 'PUT', write, wire.value)).json()).toEqual({ format: 7, id });
    const retrieved = await request(id, 'GET', read);
    expect(retrieved.headers.get('Content-Type')).toBe(v7RelayMediaType);
    expect(new Uint8Array(await retrieved.arrayBuffer())).toEqual(wire.value);
  });

  it('enforces the complete positive configuration inventory and distinct credentials', () => {
    expect(Object.keys(valid.data).sort()).toEqual([...Object.keys(env), 'ZTAB_V7_LISTEN_HOST', 'ZTAB_V7_LISTEN_PORT'].sort());
    for (const [name, value] of Object.entries({ ZTAB_LEGACY_UNKNOWN: '', ZTAB_PUBLIC_BASE_PATH: '/ztab',
      ZTAB_V7_UNKNOWN: 'true', ZTAB_MASTER_KEY: 'legacy', WEB_DIST_DIR: '/tmp/legacy', CLI_DIST_DIR: '/tmp/legacy',
      APP_COMMIT_SHA: 'legacy', DATABASE_URL: 'legacy', GOOGLE_CLIENT_SECRET: 'legacy', ZTAB_V7_ORIGIN: 'https://old.invalid/ztab',
      ZTAB_V7_LISTEN_HOST: 'legacy', ZTAB_V7_LISTEN_PORT: '65536', ZTAB_V7_DATA: '/volume/../other',
      ZTAB_V7_WRITER_SHA256: reader.hash,
    })) expect(parseV7RelayEnv({ ...env, [name]: value }).success, name).toBe(false);
    expect(relayAuthorization(undefined, reader.hash)).toBe(false);
    expect(relayAuthorization('Bearer invalid', reader.hash)).toBe(false);
    expect(relayAuthorization(`Bearer ${reader.token}`, reader.hash)).toBe(true);
    expect(relayAuthorization(`Bearer ${writer.token}`, reader.hash)).toBe(false);
    expect(() => createV7ObjectAuthority({ ...valid.data, ZTAB_V7_SIGNER_SPKI: Buffer.alloc(91).toString('base64url') })).toThrow();
    const otherCurve = generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).publicKey.export({ type: 'spki', format: 'der' });
    expect(() => createV7ObjectAuthority({ ...valid.data, ZTAB_V7_SIGNER_SPKI: otherCurve.toString('base64url') })).toThrow('Invalid v7 public authority');
  });
});
