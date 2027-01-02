import { mkdir, stat } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { PGlite } from '@electric-sql/pglite';
import { sql, type SQL } from 'drizzle-orm';
import { drizzle as drizzleNodePg } from 'drizzle-orm/node-postgres';
import { drizzle as drizzlePglite } from 'drizzle-orm/pglite';
import { migrate as migratePglite } from 'drizzle-orm/pglite/migrator';
import pg from 'pg';
import { z } from 'zod';

import type {
  EncryptorPort,
  GlobalRateLimitPort,
  HasherPort,
  HealthPort,
  KeyRotationCounts,
  LedgerRepositories,
  NotificationOutboxPort,
  RateLimitPort,
  ServerEnv,
  StatusEventPublisher,
} from '#core/server/index.js';

import { applyPostgresMigrations } from './apply-migrations.js';
import { countLegacyEncryptedBlobs, upgradeLegacyEncryptedBlobs } from './encrypted-columns.js';
import { createNotificationOutbox } from './notification-outbox.js';
import { createGlobalRateLimitPort, createRateLimitPort } from './rate-limit.js';
import { createLedgerRepositories } from './repositories.js';
import * as schema from './schema.js';
import { createSecretMaterialReader, type SecretMaterialReader } from './secret-repository.js';

export const MIGRATIONS_TABLE = '__drizzle_migrations';
export const migrationsFolder = fileURLToPath(new URL('../../drizzle', import.meta.url));
const privateDirectoryMode = 0o700;

export interface DbHandle {
  health: HealthPort;
  repositories: LedgerRepositories;
  rateLimits: RateLimitPort;
  globalRateLimits: GlobalRateLimitPort;
  notificationOutbox: NotificationOutboxPort;
  secretMaterial: SecretMaterialReader;
  legacyCiphertext: LegacyCiphertext;
  migrate: () => Promise<void>;
  migrationsSchema: string;
  execute: (query: SQL) => Promise<unknown>;
  dumpDataDirGzip?: () => Promise<Blob | File>;
  migrationsHead: () => Promise<string | null>;
  close: () => Promise<void>;
}

interface LegacyCiphertext {
  count: () => Promise<number>;
  upgrade: () => Promise<KeyRotationCounts>;
}

const legacyCiphertextFor = (db: Parameters<typeof countLegacyEncryptedBlobs>[0], encryptor: EncryptorPort): LegacyCiphertext => ({
  count: () => countLegacyEncryptedBlobs(db),
  upgrade: () => upgradeLegacyEncryptedBlobs(db, (blob, context) => encryptor.upgradeLegacyBlob(blob, context)),
});

interface QueryableDb {
  execute: (query: SQL) => Promise<unknown>;
}

type LockResult<Output> = { ok: true; value: Output } | { ok: false; reason: 'conflict' };

const firstRow = (result: unknown): unknown => {
  if (Array.isArray(result)) return result[0];
  if (typeof result === 'object' && result !== null && 'rows' in result && Array.isArray(result.rows)) {
    return result.rows[0];
  }
  return null;
};

const locked = (result: unknown): boolean => {
  const row = firstRow(result);
  return typeof row === 'object' && row !== null && 'locked' in row && row.locked === true;
};

const migrationHash = (result: unknown): string | null => {
  const row = firstRow(result);
  return typeof row === 'object' && row !== null && 'hash' in row && typeof row.hash === 'string' ? row.hash : null;
};

const readMigrationsHead = async (db: QueryableDb, migrationsSchema: string): Promise<string | null> =>
  migrationHash(await db.execute(sql`
    select hash from ${sql.identifier(migrationsSchema)}.${sql.identifier(MIGRATIONS_TABLE)} order by created_at desc limit 1
  `));

const healthPort = (db: QueryableDb): HealthPort => ({
  pingDatabase: async () => {
    try {
      await db.execute(sql`select 1`);
      return true;
    } catch {
      return false;
    }
  },
});

const assertPrivateDirectory = async (directory: string): Promise<void> => {
  const info = await stat(directory);
  const mode = info.mode & 0o777;
  if (mode !== privateDirectoryMode) {
    throw new Error(`ZTAB_DB_PATH must have mode 0700; found ${mode.toString(8)}`);
  }
};

interface AdvisoryLockSession {
  tryLock: () => Promise<boolean>;
  unlock: () => Promise<void>;
  close: () => void;
}

type AdvisoryLockSessionFactory = (projectId: string) => Promise<AdvisoryLockSession>;

const projectExecutionLocker = (openSession: AdvisoryLockSessionFactory) => {
  const held = new Set<string>();
  return async <Output>(projectId: string, run: () => Promise<Output>): Promise<LockResult<Output>> => {
    if (held.has(projectId)) return { ok: false, reason: 'conflict' };
    held.add(projectId);
    try {
      const session = await openSession(projectId);
      try {
        if (!(await session.tryLock())) return { ok: false, reason: 'conflict' };
        try {
          return { ok: true, value: await run() };
        } finally {
          await session.unlock();
        }
      } finally {
        session.close();
      }
    } finally {
      held.delete(projectId);
    }
  };
};

const pgliteHandle = async (
  dataDir: string,
  migrationsSchema: string,
  encryptor: EncryptorPort,
  hasher: HasherPort,
  loadDataDir: Blob | File | undefined,
  events: StatusEventPublisher | undefined,
): Promise<DbHandle> => {
  const directory = resolve(dataDir);
  await mkdir(directory, { recursive: true, mode: privateDirectoryMode });
  await assertPrivateDirectory(directory);
  const client = loadDataDir === undefined ? new PGlite(directory) : new PGlite(directory, { loadDataDir });
  const db = drizzlePglite(client, { schema });
  const executionLocker = projectExecutionLocker((projectId) =>
    Promise.resolve({
      tryLock: async () =>
        locked(await db.execute(sql`select pg_try_advisory_lock(hashtextextended(${projectId}, 0)) as locked`)),
      unlock: async () => {
        await db.execute(sql`select pg_advisory_unlock(hashtextextended(${projectId}, 0))`);
      },
      close: () => {},
    }),
  );
  return {
    health: healthPort(db),
    repositories: createLedgerRepositories(db, encryptor, hasher, executionLocker, events),
    rateLimits: createRateLimitPort(db),
    globalRateLimits: createGlobalRateLimitPort(db),
    notificationOutbox: createNotificationOutbox(db),
    secretMaterial: createSecretMaterialReader(db, encryptor),
    legacyCiphertext: legacyCiphertextFor(db, encryptor),
    migrate: () => migratePglite(db, { migrationsFolder, migrationsSchema }),
    migrationsSchema,
    execute: (query) => db.execute(query),
    dumpDataDirGzip: async () => {
      await client.syncToFs();
      return client.dumpDataDir('gzip');
    },
    migrationsHead: () => readMigrationsHead(db, migrationsSchema),
    close: () => client.close(),
  };
};

interface DbOptions {
  pgliteLoadDataDir?: Blob | File;
  events?: StatusEventPublisher;
  onIdleError?: () => void;
}

const confirmedUnlock = z.object({ rows: z.tuple([z.object({ unlocked: z.literal(true) })]) });

const nodePgHandle = (connectionString: string, migrationsSchema: string, encryptor: EncryptorPort, hasher: HasherPort, { events, onIdleError }: DbOptions): DbHandle => {
  const pool = new pg.Pool({ connectionString });
  pool.on('error', () => onIdleError?.());
  const db = drizzleNodePg(pool, { schema });
  const executionLocker = projectExecutionLocker(async (projectId) => {
    const client = await pool.connect();
    let discard = false;
    return {
      tryLock: async () =>
        locked(await client.query('select pg_try_advisory_lock(hashtextextended($1, 0)) as locked', [projectId])),
      unlock: async () => {
        discard = true;
        confirmedUnlock.parse(await client.query('select pg_advisory_unlock(hashtextextended($1, 0)) as unlocked', [projectId]));
        discard = false;
      },
      close: () => {
        client.release(discard);
      },
    };
  });
  return {
    health: healthPort(db),
    repositories: createLedgerRepositories(db, encryptor, hasher, executionLocker, events),
    rateLimits: createRateLimitPort(db),
    globalRateLimits: createGlobalRateLimitPort(db),
    notificationOutbox: createNotificationOutbox(db),
    secretMaterial: createSecretMaterialReader(db, encryptor),
    legacyCiphertext: legacyCiphertextFor(db, encryptor),
    migrate: () => applyPostgresMigrations(pool, { migrationsFolder, migrationsSchema, migrationsTable: MIGRATIONS_TABLE }),
    migrationsSchema,
    execute: (query) => db.execute(query),
    migrationsHead: () => readMigrationsHead(db, migrationsSchema),
    close: () => pool.end(),
  };
};

export const createDb = async (
  env: ServerEnv,
  encryptor: EncryptorPort,
  hasher: HasherPort,
  options: DbOptions = {},
): Promise<DbHandle> => {
  if (env.ZTAB_DB_DRIVER === 'pglite') return pgliteHandle(env.ZTAB_DB_PATH, env.ZTAB_DB_MIGRATIONS_SCHEMA, encryptor, hasher, options.pgliteLoadDataDir, options.events);
  if (env.DATABASE_URL === undefined) {
    throw new Error('DATABASE_URL is required when ZTAB_DB_DRIVER=postgres');
  }
  return nodePgHandle(env.DATABASE_URL, env.ZTAB_DB_MIGRATIONS_SCHEMA, encryptor, hasher, options);
};
