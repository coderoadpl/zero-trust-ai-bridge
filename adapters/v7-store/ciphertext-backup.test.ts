import { createHash, ECDH, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import * as fs from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';

import { PGlite } from '@electric-sql/pglite';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { generateV7KeyPair } from '#adapters/crypto/v7-keys.ts';
import { sealV7StoredVersion } from '#adapters/crypto/v7-record.ts';
import { encodeV7StoredVersion, parseV7StoredVersion, v7SigningBytes, v7TrialStaticHeader, type V7StoredVersion } from '#core/contract/v7-record.ts';
import { v7ObjectLimits } from '#core/contract/v7-relay.ts';
import { v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';

import { exportV7CiphertextBackup, importV7CiphertextBackup } from './ciphertext-backup.ts';
import * as database from './database.ts';

vi.mock('node:fs/promises', { spy: true });
const realFs = await vi.importActual<typeof fs>('node:fs/promises');
const { openV7ObjectStore } = database;
afterEach(() => vi.restoreAllMocks());

const kind = 'ciphertext-backup';
const archiveError = 'Invalid v7 ciphertext archive';
const tenantId = 'c0ffee00-cafe-4000-8000-000000000001';
const otherTenantId = 'c0ffee00-cafe-4000-8000-000000000002';
const plaintext = 'synthetic-provider-value-not-an-archive-field';
const author = generateV7KeyPair(tenantId, 'owner-signing');
const executor = generateV7KeyPair(tenantId, 'executor-recipient');
const recovery = generateV7KeyPair(tenantId, 'recovery-recipient');
const backup = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const unrelatedKey = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const spki = (key: KeyObject) => key.export({ type: 'spki', format: 'der' }).toString('base64url');
const signerKid = createHash('sha256').update(author.publicKey.key.export({ type: 'spki', format: 'der' })).digest('base64url');
const context = { origin: 'https://backup.invalid', tenantId, signerKid, sourceSha: 'a'.repeat(40) };
const identity = [context.origin, context.tenantId, context.signerKid] as const;
const pins = { context, archiveSignerSpki: spki(backup.publicKey), objectSignerSpki: spki(author.publicKey.key) };
const sha256 = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
const signWith = (bytes: Uint8Array, key: KeyObject) => sign('sha256', bytes, { key, dsaEncoding: 'ieee-p1363' });
const signArchive = (bytes: Uint8Array) => Promise.resolve(signWith(bytes, backup.privateKey));
const config = (archivePath: string) => ({ ...pins, archivePath, signArchive });
const objectId = (body: V7StoredVersion['body']) => createHash('sha256').update(v7SigningBytes(body)).digest('base64url');
const syntheticId = (index: number) => createHash('sha256').update(`${index}`).digest('base64url');
const rowOf = (wire: Uint8Array) => {
  const parsed = parseV7StoredVersion(wire);
  if (!parsed.ok) throw new Error('Invalid test object');
  const id = objectId(parsed.value.body);
  return { id, wire, record: parsed.value, entry: { id, bytes: wire.byteLength, sha256: sha256(wire) } };
};
const stored = async (version: number) => {
  const header = { ...v7TrialStaticHeader({ tenantId, poolId: tenantId, secretId: tenantId }), version };
  const sealed = await sealV7StoredVersion(header, Buffer.from(plaintext), {
    author: author.privateKey, executor: executor.publicKey, recovery: recovery.publicKey,
  });
  if (!sealed.ok) throw new Error('Cannot create archive fixture');
  return rowOf(sealed.value);
};
const sorted = <Rows extends Awaited<ReturnType<typeof stored>>[]>(rows: Rows): Rows =>
  rows.sort((a, b) => Buffer.compare(Buffer.from(a.id), Buffer.from(b.id)));
const fixture = (root: string) => ({ archivePath: join(root, 'archive.json'), candidateParent: join(root, 'candidates'), source: join(root, 'source') });
const withTree = async (test: (paths: ReturnType<typeof fixture>, root: string) => Promise<void>) => {
  const root = await fs.mkdtemp(join(tmpdir(), 'ztab-ciphertext-backup-'));
  try {
    const paths = fixture(root);
    await fs.mkdir(paths.source, { mode: 0o700 });
    await fs.mkdir(paths.candidateParent, { mode: 0o700 });
    await test(paths, root);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
};
const bodyFor = (inventory: ReturnType<typeof rowOf>['entry'][]) => ({
  ...context, storeFormat: 7, count: inventory.length, totalBytes: inventory.reduce((sum, item) => sum + item.bytes, 0), inventory,
});
const envelope = (body: ReturnType<typeof bodyFor>, objects: string[], key = backup.privateKey) => ({
  manifest: { format: 7, kind, body, signature: signWith(v7CanonicalBytes([v7Protocol, kind, body.tenantId, body]), key).toString('base64url') },
  objects,
});
const encoded = (row: { wire: Uint8Array }) => Buffer.from(row.wire).toString('base64url');
const request = (paths: ReturnType<typeof fixture>, rows: ReturnType<typeof rowOf>['entry'][], archiveSha256: string) => ({
  ...pins, candidateParent: paths.candidateParent, archivePath: paths.archivePath, inventory: rows, archiveSha256,
});
const saveArchive = async (path: string, value: unknown) => {
  const wire = v7CanonicalBytes(value);
  await fs.writeFile(path, wire, { mode: 0o600 });
  return sha256(wire);
};

const interceptOpen = (hook: (path: string, file: fs.FileHandle) => void | Promise<void>) => {
  vi.mocked(fs.open).mockImplementation(async (path, flags, mode) => {
    const file = await realFs.open(path, flags, mode);
    await hook(String(path), file);
    return file;
  });
};

const withStore = async (source: string, run: (db: Awaited<ReturnType<typeof openV7ObjectStore>>) => Promise<void>) => {
  const db = await openV7ObjectStore(source, identity);
  try {
    await run(db);
  } finally {
    await db.close();
  }
};

describe('v7 logical ciphertext backup', () => {
  it('exports one consistent ordered snapshot during a competing put and restores only the exact ciphertext into a new volume', () => withTree(async (paths, root) => {
    const rows = sorted(await Promise.all([stored(1), stored(2)]));
    const concurrent = await stored(3);
    const mailbox = join(paths.source, 'mailbox');
    await fs.writeFile(join(root, 'config'), 'credential-config-canary');
    await withStore(paths.source, async (db) => {
      await fs.mkdir(mailbox);
      await fs.writeFile(join(mailbox, 'pending-ack'), 'mailbox-canary');
      for (const row of rows.toReversed()) expect(await db.store.put(row.id, row.wire)).toBe(true);
      const inventory = rows.map((row) => row.entry);
      const observed = await db.readBackupSnapshot();
      expect(observed).toEqual({ format: 7, identity, objects: rows.map(({ id, wire }) => ({ id, wire })) });
      observed.objects[0]?.wire.fill(0);
      const signOnce = vi.fn(async (preimage: Uint8Array) => {
        expect(await db.store.put(concurrent.id, concurrent.wire)).toBe(true);
        expect(preimage).toEqual(v7CanonicalBytes([v7Protocol, kind, tenantId, bodyFor(inventory)]));
        return signArchive(preimage);
      });
      const result = await exportV7CiphertextBackup(db, { ...config(paths.archivePath), signArchive: signOnce });
      expect(signOnce).toHaveBeenCalledTimes(1);
      const bytes = await fs.readFile(paths.archivePath);
      expect(result).toEqual({ sha256: sha256(bytes), count: rows.length, totalBytes: bodyFor(inventory).totalBytes });
      expect((await fs.stat(paths.archivePath)).mode & 0o777).toBe(0o600);
      expect(bytes.toString()).not.toMatch(/mailbox-canary|credential-config-canary|synthetic-provider-value|pending-ack/u);
      const imported = await importV7CiphertextBackup(request(paths, inventory, result.sha256));
      expect(imported).toEqual({ ...result, candidateDirectory: join(paths.candidateParent, basename(imported.candidateDirectory)) });
      expect((await fs.stat(imported.candidateDirectory)).mode & 0o777).toBe(0o700);
      expect(await fs.readdir(imported.candidateDirectory)).not.toContain('mailbox');
      await withStore(imported.candidateDirectory, async (candidate) => {
        expect((await candidate.readBackupSnapshot()).objects).toEqual(rows.map(({ id, wire }) => ({ id, wire })));
        expect(await candidate.store.get(concurrent.id)).toBeUndefined();
      });
      expect(await db.store.get(concurrent.id)).toEqual(concurrent.wire);
      expect(await fs.readFile(join(mailbox, 'pending-ack'), 'utf8')).toBe('mailbox-canary');
    });
  }), 30_000);

  it('round-trips an empty snapshot without overwriting an earlier archive or any previous candidate', () => withTree(async (paths, root) => {
    await fs.mkdir(join(paths.candidateParent, 'existing'));
    await withStore(paths.source, async (db) => {
      const exported = await exportV7CiphertextBackup(db, config(paths.archivePath));
      expect(exported).toMatchObject({ count: 0, totalBytes: 0 });
      const previous = await fs.readFile(paths.archivePath);
      await expect(exportV7CiphertextBackup(db, config(paths.archivePath))).rejects.toMatchObject({ code: 'EEXIST' });
      const symlink = join(root, 'symlink.json');
      await fs.symlink(paths.archivePath, symlink);
      await expect(exportV7CiphertextBackup(db, config(symlink))).rejects.toMatchObject({ code: 'EEXIST' });
      expect(await fs.readlink(symlink)).toBe(paths.archivePath);
      expect(await fs.readFile(paths.archivePath)).toEqual(previous);
      expect(await fs.readdir(root)).toEqual(['archive.json', 'candidates', 'source', 'symlink.json']);
      const importRequest = request(paths, [], exported.sha256);
      const first = await importV7CiphertextBackup(importRequest);
      const second = await importV7CiphertextBackup(importRequest);
      expect(first.candidateDirectory).not.toBe(second.candidateDirectory);
      expect(await fs.readdir(paths.candidateParent)).toContain('existing');
      await withStore(second.candidateDirectory, async (candidate) => {
        expect((await candidate.readBackupSnapshot()).objects).toEqual([]);
      });
    });
  }), 30_000);

  it('refuses signed archive mutations, rollback, bad objects and mismatched independent evidence before creating any candidate', () => withTree(async (paths) => {
    const [first, second] = sorted(await Promise.all([stored(1), stored(2)]));
    const inventory = [first.entry, second.entry];
    const body = bodyFor(inventory);
    const objects = [encoded(first), encoded(second)];
    const good = envelope(body, objects);
    const goodHash = sha256(v7CanonicalBytes(good));
    const reject = async (value: unknown, independent = inventory) => {
      const hash = await saveArchive(paths.archivePath, value);
      await expect(importV7CiphertextBackup(request(paths, independent, hash))).rejects.toThrow();
      expect(await fs.readdir(paths.candidateParent)).toEqual([]);
    };
    await reject(envelope(body, objects, unrelatedKey.privateKey));
    await reject(envelope({ ...body, origin: 'https://other.invalid' }, objects));
    await reject(envelope({ ...body, tenantId: otherTenantId }, objects));
    await reject(envelope({ ...body, sourceSha: 'b'.repeat(40) }, objects));
    await reject(envelope({ ...body, signerKid: syntheticId(0) }, objects));
    await reject(envelope({ ...body, count: 1 }, objects));
    await reject(envelope({ ...body, totalBytes: body.totalBytes - 1 }, objects));
    await reject(envelope({ ...body, storeFormat: 6 }, objects));
    await reject(envelope(bodyFor(inventory.toReversed()), objects.toReversed()));
    await reject(envelope(bodyFor([first.entry, first.entry]), [encoded(first), encoded(first)]));
    await reject(envelope(body, objects.toReversed()));
    await reject(envelope(body, [encoded(first)]));
    await reject(envelope(body, [...objects, encoded(first)]));
    await reject({ ...good, sessions: [] });
    await reject({ ...good, manifest: { ...good.manifest, format: 6 } });
    await reject({ ...good, manifest: { ...good.manifest, signature: 'unsigned' } });
    await reject({ ...good, manifest: { ...good.manifest, body: { ...body, token: plaintext } } });
    await reject(good, []);
    await reject(good, inventory.toReversed());
    await reject(good, [first.entry, { ...second.entry, bytes: second.entry.bytes - 1 }]);
    const invalidObject = async (wire: Uint8Array, id = first.id, sha = sha256(wire)) => {
      const row = { id, bytes: wire.byteLength, sha256: sha };
      await reject(envelope(bodyFor([row]), [encoded({ wire })]), [row]);
    };
    await invalidObject(first.wire, syntheticId(0));
    await invalidObject(first.wire, first.id, '0'.repeat(64));
    await invalidObject(Buffer.from('{"legacy":true}'));
    await invalidObject(encodeV7StoredVersion({ ...first.record, signature: Buffer.alloc(64).toString('base64url') }));
    const foreign = { ...first.record.body, header: { ...first.record.body.header, tenantId: otherTenantId } };
    await invalidObject(encodeV7StoredVersion({ ...first.record, body: foreign,
      signature: signWith(v7SigningBytes(foreign), author.privateKey.key).toString('base64url') }), objectId(foreign));
    const wrongKid = { ...first.record.body, signerKid: syntheticId(0) };
    await invalidObject(encodeV7StoredVersion({ ...first.record, body: wrongKid,
      signature: signWith(v7SigningBytes(wrongKid), author.privateKey.key).toString('base64url') }), objectId(wrongKid));
    await saveArchive(paths.archivePath, envelope(bodyFor([first.entry]), [encoded(first)]));
    await expect(importV7CiphertextBackup(request(paths, inventory, goodHash))).rejects.toThrow(archiveError);
    await saveArchive(paths.archivePath, good);
    await expect(importV7CiphertextBackup({ ...request(paths, inventory, goodHash), archiveSha256: '' })).rejects.toThrow();
    await expect(importV7CiphertextBackup({ ...request(paths, inventory, goodHash), archiveSignerSpki: spki(unrelatedKey.publicKey) })).rejects.toThrow(archiveError);
    await expect(importV7CiphertextBackup({ ...request(paths, inventory, goodHash), objectSignerSpki: spki(unrelatedKey.publicKey) })).rejects.toThrow('Invalid v7 backup key pins');
    expect(await fs.readdir(paths.candidateParent)).toEqual([]);
  }), 20_000);

  it('rejects role reuse, non-P-256 and noncanonical keys, and untrusted or oversize archive paths', () => withTree(async (paths, root) => {
    const bytes = v7CanonicalBytes(envelope(bodyFor([]), []));
    const normal = request(paths, [], sha256(bytes));
    await fs.writeFile(paths.archivePath, bytes);
    const unpadded = Buffer.from(spki(backup.publicKey), 'base64url');
    const compressed = z.instanceof(Uint8Array).parse(ECDH.convertKey(unpadded.subarray(-65), 'prime256v1', undefined, undefined, 'compressed'));
    const noncanonical = Buffer.concat([Buffer.from('3039301306072a8648ce3d020106082a8648ce3d030107032200', 'hex'), compressed, Buffer.alloc(32)]);
    const ed = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' });
    const paddedEd = Buffer.concat([ed, Buffer.alloc(91 - ed.length)]);
    for (const pin of [paddedEd, noncanonical]) {
      await expect(importV7CiphertextBackup({ ...normal, archiveSignerSpki: pin.toString('base64url') })).rejects.toThrow('Invalid v7 backup key');
    }
    await expect(importV7CiphertextBackup({ ...normal, archiveSignerSpki: pins.objectSignerSpki })).rejects.toThrow('Invalid v7 backup key pins');
    const redirect = join(root, 'redirect');
    await fs.symlink(paths.candidateParent, redirect);
    await expect(importV7CiphertextBackup({ ...normal, candidateParent: redirect })).rejects.toThrow('Invalid v7 backup directory');
    await expect(importV7CiphertextBackup({ ...normal, archivePath: redirect })).rejects.toThrow(archiveError);
    await fs.mkdir(join(paths.candidateParent, 'nested'), { mode: 0o700 });
    await expect(importV7CiphertextBackup({ ...normal, candidateParent: join(redirect, 'nested') })).rejects.toThrow('Invalid v7 backup directory');
    await fs.chmod(paths.candidateParent, 0o755);
    await expect(importV7CiphertextBackup(normal)).rejects.toThrow('Invalid v7 backup directory');
    await fs.truncate(paths.archivePath, 0);
    await expect(importV7CiphertextBackup(normal)).rejects.toThrow(archiveError);
    await fs.truncate(paths.archivePath, 6 * 1024 * 1024 + 1);
    await expect(importV7CiphertextBackup(normal)).rejects.toThrow(archiveError);
    const nonCanonicalBytes = Buffer.concat([bytes, Buffer.from('\n')]);
    await fs.writeFile(paths.archivePath, nonCanonicalBytes);
    await expect(importV7CiphertextBackup({ ...normal, archiveSha256: sha256(nonCanonicalBytes) })).rejects.toThrow(archiveError);
    expect(await fs.readdir(paths.candidateParent)).toEqual(['nested']);
  }));

  it('rejects short reads and a file replaced between listing and opening', () => withTree(async (paths) => {
    const digest = await saveArchive(paths.archivePath, envelope(bodyFor([]), []));
    const importRequest = request(paths, [], digest);
    interceptOpen((path, file) => {
      if (path === paths.archivePath) vi.spyOn(file, 'read').mockResolvedValueOnce({ bytesRead: 0, buffer: Buffer.alloc(0) });
    });
    await expect(importV7CiphertextBackup(importRequest)).rejects.toThrow(archiveError);
    vi.mocked(fs.open).mockImplementationOnce(async (path, flags, mode) => {
      const sameBytes = await realFs.readFile(path);
      await realFs.rename(path, join(paths.candidateParent, 'replaced'));
      await realFs.writeFile(path, sameBytes, { mode: 0o600 });
      return realFs.open(path, flags, mode);
    });
    await expect(importV7CiphertextBackup(importRequest)).rejects.toThrow(archiveError);
    expect(await fs.readdir(paths.candidateParent)).toEqual(['replaced']);
  }));

  it('binds the snapshot to the opened identity and refuses malformed stored rows without publication', () => withTree(async (paths, root) => {
    const mutable = [...identity] satisfies [string, string, string];
    const db = await openV7ObjectStore(paths.source, mutable);
    try {
      mutable[0] = 'https://swapped.invalid';
      expect((await db.readBackupSnapshot()).identity).toEqual(identity);
      await expect(exportV7CiphertextBackup(db, { ...config(paths.archivePath), context: { ...context, origin: mutable[0] } })).rejects.toThrow(archiveError);
      expect(await db.store.put(syntheticId(0), Buffer.from('not a stored version'))).toBe(true);
      await expect(exportV7CiphertextBackup(db, config(paths.archivePath))).rejects.toThrow(archiveError);
      expect(await fs.readdir(root)).toEqual(['candidates', 'source']);
    } finally {
      await db.close();
    }
  }));

  it.each(['count', 'totalBytes'] as const)('checks the exact %s snapshot limit and rejects an over-quota volume before loading wires', (limit) => withTree(async (paths) => {
    const size = limit === 'count' ? 1 : v7ObjectLimits.objectBytes;
    const count = limit === 'count' ? v7ObjectLimits.count : v7ObjectLimits.totalBytes / size;
    await withStore(paths.source, async (db) => {
      for (let index = 0; index < count; index += 1) expect(await db.store.put(syntheticId(index), Buffer.alloc(size))).toBe(true);
      const snapshot = await db.readBackupSnapshot();
      expect(snapshot.objects).toHaveLength(count);
      expect(snapshot.objects.every(({ wire }) => wire.length === size)).toBe(true);
      expect(await db.store.put(syntheticId(count), Buffer.alloc(1))).toBe(false);
    });
    const raw = await PGlite.create(join(paths.source, 'objects'));
    try {
      await raw.query('INSERT INTO public.sealed_objects (id, wire) VALUES ($1, $2)', [syntheticId(count), Buffer.alloc(1)]);
    } finally {
      await raw.close();
    }
    await withStore(paths.source, async (db) => {
      await expect(db.readBackupSnapshot()).rejects.toBeInstanceOf(z.ZodError);
    });
  }), 30_000);

  it.each(['write', 'file sync', 'stage bytes', 'link', 'directory sync', 'final bytes', 'final inode'] as const)(
    'reports no success on interrupted or inconsistent publication: %s', (failure) => withTree(async (paths, root) => {
      const previous = join(root, 'previous.json');
      await fs.writeFile(previous, 'previous-good-archive');
      await withStore(paths.source, async (db) => {
        interceptOpen((path, file) => {
          if (basename(path).startsWith('.ciphertext-backup-')) {
            if (failure === 'write') vi.spyOn(file, 'writeFile').mockRejectedValue(new Error('interrupted write'));
            if (failure === 'file sync') vi.spyOn(file, 'sync').mockRejectedValue(new Error('interrupted fsync'));
            if (failure === 'stage bytes') vi.spyOn(file, 'sync').mockImplementation(() => file.truncate(1));
          }
          if (path === root && failure === 'directory sync') vi.spyOn(file, 'sync').mockRejectedValue(new Error('interrupted directory fsync'));
        });
        if (failure === 'link') vi.mocked(fs.link).mockRejectedValueOnce(new Error('interrupted link'));
        if (failure === 'final bytes' || failure === 'final inode') {
          vi.mocked(fs.link).mockImplementationOnce(async (staged, path) => {
            await realFs.link(staged, path);
            if (failure === 'final bytes') await realFs.truncate(path, 1);
            else {
              await realFs.unlink(path);
              await realFs.copyFile(staged, path);
            }
          });
        }
        await expect(exportV7CiphertextBackup(db, config(paths.archivePath))).rejects.toThrow();
        expect(await fs.readFile(previous, 'utf8')).toBe('previous-good-archive');
        expect((await fs.readdir(root)).some((name) => name.startsWith('.ciphertext-backup-'))).toBe(false);
        const ambiguous = ['directory sync', 'final bytes', 'final inode'].includes(failure);
        expect((await fs.readdir(root)).includes('archive.json')).toBe(ambiguous);
      });
    }), 20_000,
  );

  it.each(['put refused', 'put interrupted', 'reopen interrupted', 'reopen mismatch'] as const)('disposes only the unpublished candidate: %s', (failure) => withTree(async (paths) => {
    const row = await stored(1);
    const inventory = [row.entry];
    const digest = await saveArchive(paths.archivePath, envelope(bodyFor(inventory), [encoded(row)]));
    await fs.mkdir(join(paths.candidateParent, 'existing'));
    const openCandidate = vi.spyOn(database, 'openV7ObjectStore');
    if (failure === 'put refused' || failure === 'put interrupted') {
      openCandidate.mockImplementationOnce(async (directory, pin) => {
        const db = await openV7ObjectStore(directory, pin);
        return { ...db, store: { ...db.store, put: failure === 'put refused' ? () => Promise.resolve(false) : () => Promise.reject(new Error('interrupted put')) } };
      });
    } else {
      openCandidate.mockImplementationOnce(openV7ObjectStore).mockImplementationOnce(async (directory, pin) => {
        if (failure === 'reopen interrupted') throw new Error('interrupted reopen');
        const db = await openV7ObjectStore(directory, pin);
        return { ...db, readBackupSnapshot: async () => ({ ...await db.readBackupSnapshot(), objects: [] }) };
      });
    }
    await expect(importV7CiphertextBackup(request(paths, inventory, digest))).rejects.toThrow({
      'put refused': archiveError, 'put interrupted': 'interrupted put',
      'reopen interrupted': 'interrupted reopen', 'reopen mismatch': archiveError,
    }[failure]);
    expect(openCandidate).toHaveBeenCalledTimes(failure.startsWith('put') ? 1 : 2);
    expect(await fs.readdir(paths.candidateParent)).toEqual(['existing']);
    expect(sha256(await fs.readFile(paths.archivePath))).toBe(digest);
  }), 20_000);
});
