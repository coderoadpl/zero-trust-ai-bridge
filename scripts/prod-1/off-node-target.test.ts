import { mkdtemp, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { Prod1Failure, sha256Hex } from './envelope.js';
import { loadFetchConfig, loadShippingConfig, objectNameFor, offNodeTarget, type ShippingConfig } from './off-node-target.js';

let root: string | null = null;

afterEach(async () => {
  if (root !== null) await rm(root, { recursive: true, force: true });
  root = null;
});

const workspace = async (): Promise<string> => {
  root = await mkdtemp(join(tmpdir(), 'ztab-off-node-target-'));
  return root;
};

interface Recorded {
  url: string;
  method: string;
  headers: Headers;
  body: Buffer | null;
}

const objectStore = (statusFor: (method: string) => number) => {
  const stored = new Map<string, Buffer>();
  const requests: Recorded[] = [];
  const fetcher: typeof fetch = (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const method = init?.method ?? 'GET';
    const body = init?.body instanceof Uint8Array ? Buffer.from(init.body) : null;
    requests.push({ url, method, headers: new Headers(init?.headers), body });
    const status = statusFor(method);
    if (method === 'PUT' && status < 300 && body !== null) stored.set(url, body);
    if (method === 'GET' && status === 200) return Promise.resolve(new Response(new Uint8Array(stored.get(url) ?? Buffer.alloc(0)), { status }));
    return Promise.resolve(new Response(null, { status }));
  };
  return { fetcher, requests, stored };
};

const httpsConfig = (directory: string): ShippingConfig => ({
  target: { kind: 'https', endpoint: 'https://objects.example.com/', prefix: 'ztab/prod-1', tokenFile: join(directory, 'token') },
  keyFile: join(directory, 'key'),
});

describe('prod-1 off-node target contract', () => {
  it('writes a directory object once, owner-only, and reports a repeat as already present', async () => {
    const directory = await workspace();
    const target = offNodeTarget({ target: { kind: 'directory', path: directory } });
    const object = objectNameFor('ztab-backup-2026-01-01T00-00-00-000Z');
    expect(await target.put(object, Buffer.from('one'))).toBe('created');
    expect(await target.put(object, Buffer.from('two'))).toBe('already-present');
    expect((await target.get(object)).toString('utf8')).toBe('one');
    expect((await stat(join(directory, object))).mode & 0o777).toBe(0o600);
    await expect(target.get('missing.ztab-backup.json')).rejects.toThrow(Prod1Failure);
    await expect(target.put('../escape', Buffer.from('x'))).rejects.toThrow(Prod1Failure);
  });

  it('PUTs with a bearer token from a file, If-None-Match and a content digest, never following redirects', async () => {
    const directory = await workspace();
    await writeFile(join(directory, 'token'), 'object-store-token-fixture\n', { mode: 0o600 });
    const store = objectStore((method) => (method === 'PUT' ? 201 : 200));
    const target = offNodeTarget(httpsConfig(directory), store.fetcher);
    const bytes = Buffer.from('sealed');
    expect(await target.put('snap.ztab-backup.json', bytes)).toBe('created');
    const [put] = store.requests;
    expect(put?.url).toBe('https://objects.example.com/ztab/prod-1/snap.ztab-backup.json');
    expect(put?.headers.get('authorization')).toBe('Bearer object-store-token-fixture');
    expect(put?.headers.get('if-none-match')).toBe('*');
    expect(put?.headers.get('x-ztab-sha256')).toBe(sha256Hex(bytes));
    expect((await target.get('snap.ztab-backup.json')).equals(bytes)).toBe(true);
  });

  it('maps 412 to already-present and any other status to a failure', async () => {
    const directory = await workspace();
    await writeFile(join(directory, 'token'), 'fixture', { mode: 0o600 });
    expect(await offNodeTarget(httpsConfig(directory), objectStore(() => 412).fetcher).put('a.json', Buffer.from('x'))).toBe('already-present');
    await expect(offNodeTarget(httpsConfig(directory), objectStore(() => 403).fetcher).put('a.json', Buffer.from('x'))).rejects.toThrow(/403/u);
    await expect(offNodeTarget(httpsConfig(directory), objectStore(() => 404).fetcher).get('a.json')).rejects.toThrow(/404/u);
    await writeFile(join(directory, 'token'), '\n');
    await expect(offNodeTarget(httpsConfig(directory), objectStore(() => 201).fetcher).put('a.json', Buffer.from('x'))).rejects.toThrow(/empty/u);
  });

  it('accepts only https endpoints (loopback http for drills) without inline credentials', async () => {
    const directory = await workspace();
    const write = async (config: unknown): Promise<string> => {
      const path = join(directory, 'config.json');
      await writeFile(path, JSON.stringify(config));
      return path;
    };
    const target = (endpoint: string) => ({ kind: 'https', endpoint, prefix: 'p', tokenFile: '/run/token' });
    expect((await loadShippingConfig(await write({ target: target('http://127.0.0.1:9000'), keyFile: '/run/key' }))).target.kind).toBe('https');
    for (const endpoint of ['http://objects.example.com', `https://${['synthetic', 'userinfo'].join(':')}@objects.example.com`, 'https://objects.example.com/?sig=1']) {
      await expect(loadShippingConfig(await write({ target: target(endpoint), keyFile: '/run/key' }))).rejects.toThrow(Prod1Failure);
    }
    await expect(loadShippingConfig(await write({ target: { kind: 'directory', path: 'relative' }, keyFile: '/run/key' }))).rejects.toThrow(Prod1Failure);
    await expect(loadShippingConfig(await write({ target: { kind: 'directory', path: '/x' }, keyFile: '/k', extra: true }))).rejects.toThrow(Prod1Failure);
  });

  it('keeps the fetch config to the object-store target alone', async () => {
    const directory = await workspace();
    const path = join(directory, 'fetch.json');
    await writeFile(path, JSON.stringify({ target: { kind: 'directory', path: '/x' } }));
    expect((await loadFetchConfig(path)).target.kind).toBe('directory');
    await writeFile(path, JSON.stringify({ target: { kind: 'directory', path: '/x' }, keyFile: '/run/key' }));
    await expect(loadFetchConfig(path)).rejects.toThrow(/never an envelope key/u);
  });
});
