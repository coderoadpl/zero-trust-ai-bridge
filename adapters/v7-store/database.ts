import { constants } from 'node:fs';
import { lstat, open, readdir, stat, statfs, utimes } from 'node:fs/promises';
import { join } from 'node:path';

import { PGlite } from '@electric-sql/pglite';
import { z } from 'zod';

import { parseV7StoredVersion, v7SigningBytes } from '#core/contract/v7-record.ts';
import { v7ObjectIdSchema, v7ObjectLimits } from '#core/contract/v7-relay.ts';
import type { V7ObjectStore } from '#core/server/v7-objects.ts';

import { acquireV7ProcessLock, isV7ProcessLockMarker, type V7ForeignHolderProbe } from '#adapters/crypto/v7-process-lock.ts';

import { v7MailboxDirectory } from './mailbox.ts';

const formatFile = 'format';
const dataDir = 'objects';
const lockFile = 'running';
const lockFormat = Buffer.from('ztab-v7-process-lock:1\n');
const localFilesystem = new Set([0xef53, 0x58465342, 0x9123683e, 0x01021994]);
const sharedBuffers = 'shared_buffers=16MB';
const idCheck = 'length(id) = 43';
const versionCheck = 'version = 7';
const wireCheck = `octet_length(wire) BETWEEN 1 AND ${v7ObjectLimits.objectBytes}`;

const writeFormat = async (file: string, databaseFormat: Buffer) => {
  const handle = await open(file, 'wx', 0o600);
  try {
    await handle.writeFile(databaseFormat);
    await handle.sync();
  } finally {
    await handle.close();
  }
};

const checkFormat = async (file: string, databaseFormat: Buffer) => {
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await handle.stat();
    const buffer = Buffer.alloc(databaseFormat.length);
    if (!stat.isFile() || stat.size !== buffer.byteLength) throw new Error('Invalid v7 volume');
    const { bytesRead } = await handle.read(buffer);
    if (bytesRead !== buffer.byteLength || !buffer.equals(databaseFormat)) throw new Error('Invalid v7 volume');
  } finally {
    await handle.close();
  }
};

const migrate = (db: PGlite) => db.exec(`
  BEGIN;
  CREATE TABLE public.store_format (version INTEGER PRIMARY KEY CHECK (${versionCheck}));
  INSERT INTO public.store_format VALUES (7);
  CREATE TABLE public.sealed_objects (
    id TEXT PRIMARY KEY CHECK (${idCheck}),
    wire BYTEA NOT NULL CHECK (${wireCheck})
  );
  COMMIT;
`);

const inPublic = `FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'`;
const relation = (name: string) => z.strictObject({ name: z.literal(name), kind: z.literal('r'), persistence: z.literal('p'),
  inherited: z.literal(false), partition: z.literal(false) });
const column = (table: string, name: string, type: string) => z.strictObject({ table_name: z.literal(table), name: z.literal(name),
  type: z.literal(type), required: z.literal(true), generated: z.literal(''), identity: z.literal('') });
const constraint = (table: string, definition: string) => z.strictObject({ table_name: z.literal(table), definition: z.literal(definition),
  validated: z.literal(true), enforced: z.literal(true), deferred: z.literal(false) });

const verifyDatabase = async (db: PGlite) => {
  z.tuple([relation('sealed_objects'), relation('store_format')]).parse((await db.query(`
    SELECT c.relname AS name, c.relkind AS kind, c.relpersistence AS persistence,
      c.relhassubclass AS inherited, c.relispartition AS partition
    ${inPublic} WHERE c.relkind NOT IN ('i', 'I') ORDER BY c.relname
  `)).rows);
  z.tuple([column('sealed_objects', 'id', 'text'), column('sealed_objects', 'wire', 'bytea'), column('store_format', 'version', 'integer')])
    .parse((await db.query(`
      SELECT c.relname AS table_name, a.attname AS name, pg_catalog.format_type(a.atttypid, a.atttypmod) AS type,
        a.attnotnull AS required, a.attgenerated AS generated, a.attidentity AS identity
      ${inPublic} JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid
      WHERE c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped ORDER BY c.relname, a.attnum
    `)).rows);
  z.tuple([
    constraint('sealed_objects', `CHECK ((${idCheck}))`), constraint('sealed_objects', 'PRIMARY KEY (id)'),
    constraint('sealed_objects', `CHECK (((octet_length(wire) >= 1) AND (octet_length(wire) <= ${v7ObjectLimits.objectBytes})))`),
    constraint('store_format', 'PRIMARY KEY (version)'), constraint('store_format', `CHECK ((${versionCheck}))`),
  ]).parse((await db.query(`
    SELECT c.relname AS table_name, pg_catalog.pg_get_constraintdef(k.oid) AS definition,
      k.convalidated AS validated, k.conenforced AS enforced, k.condeferrable AS deferred
    ${inPublic} JOIN pg_catalog.pg_constraint k ON k.conrelid = c.oid
    WHERE k.contype <> 'n' ORDER BY c.relname, k.conname
  `)).rows);
  z.tuple([z.strictObject({ version: z.literal(7) })]).parse((await db.query('SELECT version FROM public.store_format')).rows);
};

const sameBody = (first: Uint8Array, next: Uint8Array) => {
  if (Buffer.from(first).equals(next)) return true;
  const previous = parseV7StoredVersion(first);
  const candidate = parseV7StoredVersion(next);
  return previous.ok && candidate.ok && Buffer.from(v7SigningBytes(previous.value.body)).equals(v7SigningBytes(candidate.value.body));
};

const repository = (db: PGlite): V7ObjectStore => ({
  put: (id, wire) => db.transaction(async (tx) => {
    await tx.exec('LOCK TABLE public.sealed_objects IN EXCLUSIVE MODE');
    const prior = await tx.query('SELECT wire FROM public.sealed_objects WHERE id = $1', [id]);
    const existing = z.tuple([z.strictObject({ wire: z.instanceof(Uint8Array) })]).safeParse(prior.rows);
    if (existing.success) return sameBody(existing.data[0].wire, wire);
    z.tuple([]).parse(prior.rows);
    const saved = await tx.query(`INSERT INTO public.sealed_objects (id, wire)
      SELECT $1::text, $2::bytea WHERE EXISTS (
        SELECT 1 FROM public.sealed_objects HAVING count(*) < $3::integer
        AND coalesce(sum(octet_length(wire)), 0) + octet_length($2::bytea) <= $4::integer
      ) RETURNING id`, [id, wire, v7ObjectLimits.count, v7ObjectLimits.totalBytes]);
    return z.array(z.strictObject({ id: v7ObjectIdSchema })).max(1).parse(saved.rows).length === 1;
  }),
  get: async (id) => {
    const result = await db.query('SELECT wire FROM public.sealed_objects WHERE id = $1', [id]);
    return z.array(z.strictObject({ wire: z.instanceof(Uint8Array) })).max(1).parse(result.rows)[0]?.wire;
  },
});

const backupLength = z.int().min(1).max(v7ObjectLimits.objectBytes);
const backupPreflight = z.array(z.strictObject({ id: v7ObjectIdSchema, bytes: backupLength }))
  .max(v7ObjectLimits.count)
  .refine((rows) => rows.reduce((total, { bytes }) => total + bytes, 0) <= v7ObjectLimits.totalBytes);
const backupRow = z.strictObject({ id: v7ObjectIdSchema,
  wire: z.instanceof(Uint8Array).refine(({ byteLength }) => backupLength.safeParse(byteLength).success) });

const readBackupRows = (db: PGlite) => db.transaction(async (tx) => {
  await tx.exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY');
  const preflight = backupPreflight.parse((await tx.query(`SELECT id, octet_length(wire) AS bytes
    FROM public.sealed_objects ORDER BY id COLLATE "C" LIMIT $1`, [v7ObjectLimits.count + 1])).rows);
  return z.array(backupRow).length(preflight.length).parse((await tx.query(`SELECT id, wire
    FROM public.sealed_objects ORDER BY id COLLATE "C"`)).rows)
    .map(({ id, wire }) => ({ id, wire: Uint8Array.from(wire) }));
});

export const v7MarkerLease = { refreshMs: 10_000, staleMs: 60_000 } as const;

type V7MarkerLeaseClock = () => number;

const isMissing = (error: unknown) => error instanceof Error && 'code' in error && error.code === 'ENOENT';

const foreignMarkerLeaseProbe = (directory: string, now: V7MarkerLeaseClock): V7ForeignHolderProbe => async (marker) => {
  try {
    const { mtimeMs } = await stat(join(directory, marker));
    return now() - mtimeMs < v7MarkerLease.staleMs;
  } catch (error) {
    if (isMissing(error)) return false;
    throw error;
  }
};

const refreshMarkerLease = async (directory: string, marker: string, now: V7MarkerLeaseClock, onLost: (error: unknown) => void) => {
  const path = join(directory, marker);
  let held = true;
  const refresh = async () => {
    const at = new Date(now());
    await utimes(path, at, at);
  };
  await refresh();
  const timer = setInterval(() => {
    refresh().catch((error: unknown) => {
      if (held) onLost(error);
    });
  }, v7MarkerLease.refreshMs);
  timer.unref();
  return () => {
    held = false;
    clearInterval(timer);
  };
};

const crashOnLostLease = (error: unknown) => {
  queueMicrotask(() => { throw error; });
};

export const openV7ObjectStore = async (directory: string, identity: readonly [origin: string, tenant: string, signer: string],
  lease: { now: V7MarkerLeaseClock; onLost: (error: unknown) => void } = { now: Date.now, onLost: crashOnLostLease }) => {
  const openedIdentity = [identity[0], identity[1], identity[2]] as const;
  const databaseFormat = Buffer.from(JSON.stringify(['ztab-control-plane', 7, ...openedIdentity]));
  const info = await lstat(directory);
  if (!info.isDirectory() || info.uid !== process.getuid?.() || (info.mode & 0o022) !== 0 || !localFilesystem.has((await statfs(directory)).type)) {
    throw new Error('Invalid v7 volume');
  }
  const held = await acquireV7ProcessLock(directory, foreignMarkerLeaseProbe(directory, lease.now));
  if (!held.ok) throw Object.assign(new Error('Ambiguous v7 volume writer'), { code: 'EEXIST' });
  let stopRefreshing = () => {};
  const release = async () => {
    stopRefreshing();
    await held.value.release();
  };
  let db: PGlite | undefined;
  try {
    stopRefreshing = await refreshMarkerLease(directory, held.value.marker, lease.now, lease.onLost);
    const lock = join(directory, lockFile);
    try {
      await writeFormat(lock, lockFormat);
    } catch (error) {
      if (!(error instanceof Error && 'code' in error && error.code === 'EEXIST')) throw error;
      await checkFormat(lock, lockFormat);
    }
    const entries = (await readdir(directory)).filter((name) => name !== lockFile && !isV7ProcessLockMarker(name));
    const fresh = entries.length === 0;
    const objectEntries = entries.filter((name) => name !== v7MailboxDirectory);
    if (entries.length !== objectEntries.length && !(await lstat(join(directory, v7MailboxDirectory))).isDirectory()) {
      throw new Error('Invalid v7 mailbox volume');
    }
    const data = join(directory, dataDir);
    if (fresh) {
      await writeFormat(join(directory, formatFile), databaseFormat);
    } else {
      if (objectEntries.length !== 2 || !objectEntries.includes(dataDir) || !objectEntries.includes(formatFile) || !(await lstat(data)).isDirectory()) {
        throw new Error('Invalid v7 volume');
      }
      await checkFormat(join(directory, formatFile), databaseFormat);
      if (!(await lstat(join(data, 'PG_VERSION'))).isFile()) throw new Error('Invalid v7 volume');
    }
    db = await PGlite.create(data, {
      initDbStartParams: [`--set=${sharedBuffers}`, '--wal-segsize=1'],
      startParams: [...PGlite.defaultStartParams, '-c', sharedBuffers],
    });
    await db.exec('SET search_path = pg_catalog');
    if (fresh) await migrate(db);
    await verifyDatabase(db);
    const connection = db;
    return {
      store: repository(connection),
      readBackupSnapshot: async () => ({ format: 7 as const, identity: [...openedIdentity] as const, objects: await readBackupRows(connection) }),
      close: async () => {
        await connection.close();
        await release();
      },
    };
  } catch (error) {
    await db?.close();
    await release();
    throw error;
  }
};
