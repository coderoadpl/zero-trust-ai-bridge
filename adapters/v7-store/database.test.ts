import { createHash, randomUUID, sign } from 'node:crypto';
import { cp, mkdir, mkdtemp, readdir, readFile, readlink, rm, rmdir, stat, symlink, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { PGlite } from '@electric-sql/pglite';
import { describe, expect, it, vi } from 'vitest';

import { generateV7KeyPair } from '#adapters/crypto/v7-keys.ts';
import { v7ObjectId } from '#adapters/crypto/v7-object-id.ts';
import { sealV7StoredVersion } from '#adapters/crypto/v7-record.ts';
import { encodeV7StoredVersion, parseV7StoredVersion, v7SigningBytes, v7TrialStaticHeader } from '#core/contract/v7-record.ts';
import { v7ObjectLimits } from '#core/contract/v7-relay.ts';

import { openV7ObjectStore, v7MarkerLease } from './database.ts';

const identity = ['https://v7.invalid', 'trial-tenant', 'trial-signer'] as const;
const id = (i: number) => createHash('sha256').update(String(i)).digest('base64url');
const withDirectory = async (test: (directory: string) => Promise<void>) => {
  const directory = await mkdtemp(join(tmpdir(), 'ztab-v7-store-'));
  try {
    await test(directory);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
};

describe('v7-only persisted object limits', () => {
  it('reserves the final count once across concurrent requests, and does not charge idempotent retries', () => withDirectory(async (directory) => {
    const db = await openV7ObjectStore(directory, identity);
    try {
      const wire = new Uint8Array([36]);
      expect(await db.store.get(id(-1))).toBeUndefined();
      for (let i = 0; i < v7ObjectLimits.count - 1; i++) expect(await db.store.put(id(i), wire)).toBe(true);
      const final = [id(256), id(257)];
      const attempted = await Promise.all(final.map((objectId) => db.store.put(objectId, wire)));
      expect(attempted.filter(Boolean)).toHaveLength(1);
      expect(await db.store.put(id(0), wire)).toBe(true);
      expect(await db.store.put(id(0), new Uint8Array([37]))).toBe(false);
      expect(await db.store.get(id(0))).toEqual(wire);
      expect(await db.store.get(final[attempted.indexOf(false)] ?? '')).toBeUndefined();
      await expect(openV7ObjectStore(directory, identity)).rejects.toMatchObject({ code: 'EEXIST' });
    } finally {
      await db.close();
    }
  }), 20_000);

  it('keeps the first canonical row for a signed body even when its signature changes at capacity', () => withDirectory(async (directory) => {
    const tenantId = '00000000-0000-4000-8000-000000000001';
    const header = v7TrialStaticHeader({ tenantId, poolId: tenantId, secretId: tenantId });
    const keys = {
      author: generateV7KeyPair(tenantId, 'owner-signing').privateKey,
      executor: generateV7KeyPair(tenantId, 'executor-recipient').publicKey,
      recovery: generateV7KeyPair(tenantId, 'recovery-recipient').publicKey,
    };
    const first = await sealV7StoredVersion(header, new Uint8Array([36]), keys);
    const other = await sealV7StoredVersion(header, new Uint8Array([37]), keys);
    if (!first.ok || !other.ok) throw new Error('Invalid v7 store fixture');
    const record = parseV7StoredVersion(first.value);
    if (!record.ok) throw new Error('Invalid stored record');
    const objectId = v7ObjectId(record.value.body);
    const alternate = encodeV7StoredVersion({ ...record.value,
      signature: sign('sha256', v7SigningBytes(record.value.body), {
        key: keys.author.key, dsaEncoding: 'ieee-p1363',
      }).toString('base64url') });
    expect(alternate).not.toEqual(first.value);
    const db = await openV7ObjectStore(directory, identity);
    try {
      expect(await db.store.put(objectId, first.value)).toBe(true);
      for (let i = 0; i < v7ObjectLimits.count - 1; i++) expect(await db.store.put(id(i), new Uint8Array([36]))).toBe(true);
      expect(await db.store.put(id(-1), new Uint8Array([37]))).toBe(false);
      expect(await db.store.put(objectId, new Uint8Array([37]))).toBe(false);
      expect(await db.store.put(objectId, other.value)).toBe(false);
      expect(await db.store.put(objectId, alternate)).toBe(true);
      expect(await db.store.get(objectId)).toEqual(first.value);
    } finally {
      await db.close();
    }
  }), 20_000);

  it('enforces exact aggregate and per-object byte limits independently of count', () => withDirectory(async (directory) => {
    const db = await openV7ObjectStore(directory, identity);
    try {
      const wire = new Uint8Array(v7ObjectLimits.objectBytes).fill(88);
      await expect(db.store.put(id(-1), new Uint8Array(wire.length + 1))).rejects.toMatchObject({ code: '23514' });
      for (let i = 0; i < v7ObjectLimits.totalBytes / wire.byteLength; i++) expect(await db.store.put(id(i), wire)).toBe(true);
      expect(await db.store.put(id(100), new Uint8Array([36]))).toBe(false);
      expect(await db.store.get(id(100))).toBeUndefined();
      expect(await db.store.put(id(0), wire)).toBe(true);
    } finally {
      await db.close();
    }
  }), 20_000);

  it('refuses ambiguous PID namespaces and legacy writer markers without deleting them', () => withDirectory(async (root) => {
    const db = await openV7ObjectStore(root, identity);
    await db.close();
    const boot = (await readFile('/proc/sys/kernel/random/boot_id', 'utf8')).trim();
    const actual = await readlink('/proc/self/ns/pid');
    const other = actual === 'pid:[1]' ? 2 : 1;
    const marker = join(root, `.v7-lock-${boot}.${other}.${process.pid}.0.${randomUUID()}`);
    await mkdir(marker);
    await expect(openV7ObjectStore(root, identity)).rejects.toMatchObject({ code: 'EEXIST' });
    await expect(mkdir(marker)).rejects.toMatchObject({ code: 'EEXIST' });
    await rm(marker, { recursive: true });
    const legacy = join(root, 'running');
    const format = await readFile(legacy);
    await writeFile(legacy, '');
    await expect(openV7ObjectStore(root, identity)).rejects.toThrow('Invalid v7 volume');
    expect(await readFile(legacy, 'utf8')).toBe('');
    await writeFile(legacy, format);
    const recovered = await openV7ObjectStore(root, identity);
    await recovered.close();
  }), 20_000);

  it('recovers from a crashed writer in another PID namespace only after its lease expires', () => withDirectory(async (root) => {
    const db = await openV7ObjectStore(root, identity);
    await db.close();
    const boot = (await readFile('/proc/sys/kernel/random/boot_id', 'utf8')).trim();
    const other = (await readlink('/proc/self/ns/pid')) === 'pid:[1]' ? 2 : 1;
    const crashed = `.v7-lock-${boot}.${other}.1.0.${randomUUID()}`;
    await mkdir(join(root, crashed));
    const refreshed = new Date(Date.now() - v7MarkerLease.staleMs + 5_000);
    await utimes(join(root, crashed), refreshed, refreshed);
    await expect(openV7ObjectStore(root, identity)).rejects.toMatchObject({ code: 'EEXIST' });
    expect(await readdir(root)).toContain(crashed);
    const expired = new Date(refreshed.getTime() - 5_000);
    await utimes(join(root, crashed), expired, expired);
    const recovered = await openV7ObjectStore(root, identity);
    try {
      expect(await readdir(root)).not.toContain(crashed);
    } finally {
      await recovered.close();
    }
  }), 20_000);

  it('keeps its own marker lease fresh while open and reports a lease it can no longer refresh', () => withDirectory(async (root) => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    let now = Date.parse('2026-12-01T00:00:00.000Z');
    const lost = vi.fn<(error: unknown) => void>();
    const db = await openV7ObjectStore(root, identity, { now: () => now, onLost: lost });
    try {
      const marker = (await readdir(root)).find((name) => name.startsWith('.v7-lock-'));
      if (!marker) throw new Error('Missing writer marker');
      await vi.waitFor(async () => { expect((await stat(join(root, marker))).mtimeMs).toBe(now); });
      now += v7MarkerLease.refreshMs;
      await vi.advanceTimersByTimeAsync(v7MarkerLease.refreshMs);
      await vi.waitFor(async () => { expect((await stat(join(root, marker))).mtimeMs).toBe(now); });
      await rmdir(join(root, marker));
      await vi.advanceTimersByTimeAsync(v7MarkerLease.refreshMs);
      await vi.waitFor(() => { expect(lost).toHaveBeenCalledWith(expect.objectContaining({ code: 'ENOENT' })); });
    } finally {
      vi.useRealTimers();
      await db.close();
    }
  }), 20_000);

  it('boots a stopped snapshot at the same origin and refuses legacy or ambiguous formats', () => withDirectory(async (root) => {
    const valid = join(root, 'valid');
    await mkdir(valid, { mode: 0o700 });
    const db = await openV7ObjectStore(valid, identity);
    await db.store.put(id(1), new Uint8Array([2]));
    await db.close();
    const snapshot = join(root, 'snapshot');
    await cp(valid, snapshot, { recursive: true });
    const copy = await openV7ObjectStore(snapshot, identity);
    expect(await copy.store.get(id(1))).toEqual(new Uint8Array([2]));
    await copy.close();
    await expect(openV7ObjectStore(snapshot, ['https://other.invalid', identity[1], identity[2]])).rejects.toThrow('Invalid v7 volume');
    const legacy = join(root, 'legacy');
    await mkdir(legacy, { mode: 0o700 });
    await writeFile(join(legacy, 'legacy.dat'), 'legacy');
    await expect(openV7ObjectStore(legacy, identity)).rejects.toThrow('Invalid v7 volume');
    expect(await readFile(join(legacy, 'legacy.dat'), 'utf8')).toBe('legacy');
    await writeFile(join(legacy, 'mailbox'), 'not a mailbox directory');
    await expect(openV7ObjectStore(legacy, identity)).rejects.toThrow('Invalid v7 mailbox volume');
    const wrongFormat = join(root, 'wrong');
    await mkdir(wrongFormat);
    await mkdir(join(wrongFormat, 'objects'));
    await writeFile(join(wrongFormat, 'format'), 'legacy');
    await expect(openV7ObjectStore(wrongFormat, identity)).rejects.toThrow('Invalid v7 volume');
    const link = join(root, 'link');
    await symlink(valid, link);
    await expect(openV7ObjectStore(link, identity)).rejects.toThrow('Invalid v7 volume');
    const noDatabase = join(root, 'listed-without-database');
    await mkdir(noDatabase, { mode: 0o700 });
    await mkdir(join(noDatabase, 'objects', 'PG_VERSION'), { recursive: true, mode: 0o700 });
    await cp(join(valid, 'format'), join(noDatabase, 'format'));
    await expect(openV7ObjectStore(noDatabase, identity)).rejects.toThrow('Invalid v7 volume');
    const disguised = join(root, 'disguised');
    await mkdir(disguised, { mode: 0o700 });
    await cp(join(valid, 'format'), join(disguised, 'format'));
    const legacyDatabase = await PGlite.create(join(disguised, 'objects'));
    await legacyDatabase.exec('CREATE TABLE legacy_secrets (value TEXT)');
    await legacyDatabase.close();
    await expect(openV7ObjectStore(disguised, identity)).rejects.toThrow();
  }), 20_000);
});
