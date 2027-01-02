import { chmod, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { sql } from 'drizzle-orm';
import pg from 'pg';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { createAesGcmEncryptor } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import { serverEnvSchema } from '#core/server/index.js';

import { createDb } from './client.js';

const tempDirs: string[] = [];
const masterKey = Buffer.alloc(32).toString('base64');
const encryptor = createAesGcmEncryptor(masterKey);

const tempDataDir = async (): Promise<string> => {
  const dir = await mkdtemp(join(tmpdir(), 'ztab-db-'));
  tempDirs.push(dir);
  return dir;
};

afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

const fakePostgres = async () => {
  const env = serverEnvSchema.parse({
    ZTAB_MASTER_KEY: masterKey,
    ZTAB_DB_DRIVER: 'postgres',
    DATABASE_URL: 'postgres://db.invalid/ztab',
  });
  const onIdleError = vi.fn();
  const query = vi.fn(() => Promise.resolve({ rows: [{ value: 1 }] }));
  const lockQuery = vi.fn<() => Promise<unknown>>();
  const release = vi.fn();
  const pool = Object.assign(new pg.Pool(), {
    query,
    connect: () => Promise.resolve({ query: lockQuery, release }),
  });
  const constructor = vi.spyOn(pg, 'Pool').mockImplementation(() => pool);
  try {
    const db = await createDb(env, encryptor, sha256Hasher, { onIdleError });
    return { db, pool, onIdleError, query, lockQuery, release };
  } finally {
    constructor.mockRestore();
  }
};

describe('Postgres pool', () => {
  it('handles an idle error once without forwarding details or hiding query failures', async () => {
    const { db, pool, onIdleError, query } = await fakePostgres();
    try {
      expect(() => pool.emit('error', new Error('planted-idle-detail'))).not.toThrow();
      expect(onIdleError).toHaveBeenCalledExactlyOnceWith();
      await expect(db.execute(sql`select 1 as value`)).resolves.toEqual({ rows: [{ value: 1 }] });
      const failure = new Error('query failed');
      query.mockRejectedValueOnce(failure);
      await expect(db.execute(sql`select 1`)).rejects.toMatchObject({ cause: failure });
      expect(onIdleError).toHaveBeenCalledTimes(1);
    } finally {
      await db.close();
    }
  });

  it('discards the lock client once when advisory unlock rejects', async () => {
    const { db, lockQuery, release } = await fakePostgres();
    const failure = new Error('unlock failed');
    lockQuery.mockResolvedValueOnce({ rows: [{ locked: true }] }).mockRejectedValueOnce(failure);
    try {
      await expect(db.repositories.projects.withExecutionLock('project', () => Promise.resolve(1))).rejects.toBe(failure);
      expect(release).toHaveBeenCalledExactlyOnceWith(true);
      await expect(db.health.pingDatabase()).resolves.toBe(true);
    } finally {
      await db.close();
    }
  });

  it('discards a session when Postgres reports the advisory lock was not held', async () => {
    const { db, lockQuery, release } = await fakePostgres();
    lockQuery.mockResolvedValueOnce({ rows: [{ locked: true }] }).mockResolvedValueOnce({ rows: [{ unlocked: false }] });
    try {
      await expect(db.repositories.projects.withExecutionLock('project', () => Promise.resolve(1))).rejects.toThrow();
      expect(release).toHaveBeenCalledExactlyOnceWith(true);
    } finally {
      await db.close();
    }
  });

  it('returns a successfully unlocked client to the pool', async () => {
    const { db, lockQuery, release } = await fakePostgres();
    lockQuery.mockResolvedValueOnce({ rows: [{ locked: true }] }).mockResolvedValueOnce({ rows: [{ unlocked: true }] });
    try {
      await expect(db.repositories.projects.withExecutionLock('project', () => Promise.resolve(1))).resolves.toEqual({ ok: true, value: 1 });
      expect(release).toHaveBeenCalledTimes(1);
      expect(release).not.toHaveBeenCalledWith(true);
    } finally {
      await db.close();
    }
  });
});

describe('createDb', () => {
  it('migrates and answers a health ping on the embedded PGlite driver', async () => {
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: await tempDataDir() });
    const db = await createDb(env, encryptor, sha256Hasher);
    try {
      await db.migrate();
      await expect(db.health.pingDatabase()).resolves.toBe(true);
    } finally {
      await db.close();
    }
  }, 30_000);

  it('reports an unreachable Postgres as a failed ping', async () => {
    const env = serverEnvSchema.parse({
      ZTAB_MASTER_KEY: masterKey,
      ZTAB_DB_DRIVER: 'postgres',
      DATABASE_URL: 'postgres://ztab:ztab@127.0.0.1:1/ztab',
    });
    const db = await createDb(env, encryptor, sha256Hasher);
    try {
      await expect(db.health.pingDatabase()).resolves.toBe(false);
    } finally {
      await db.close();
    }
  });

  it('refuses the postgres driver without a connection string', async () => {
    await expect(
      createDb(
        {
          ZTAB_HOST: '127.0.0.1',
          ZTAB_PORT: 47_310,
          APP_COMMIT_SHA: 'local',
          DATABASE_URL: undefined,
          ZTAB_DB_DRIVER: 'postgres',
          ZTAB_DB_MIGRATIONS_SCHEMA: 'drizzle',
          ZTAB_DB_PATH: './data',
          ZTAB_GMAIL_ADAPTER: 'real',
          ZTAB_DRIVE_ADAPTER: 'real',
          ZTAB_DRIVE_ENABLE_DOC_REPLACE: false,
          ZTAB_FAKE_GMAIL_CALL_LOG: undefined,
          ZTAB_FAKE_DRIVE_CALL_LOG: undefined,
          ZTAB_FAKE_DRIVE_STATE_FILE: undefined,
          ZTAB_HTTP_ADAPTER: 'real',
          ZTAB_FAKE_HTTP_CALL_LOG: undefined,
          ZTAB_FAKE_HTTP_STATE_FILE: undefined,
          ZTAB_HTTP_CONNECT_TIMEOUT_MS: 5000,
          ZTAB_HTTP_TIMEOUT_MS: 30_000,
          ZTAB_HTTP_MAX_REQUEST_BYTES: 262_144,
          ZTAB_HTTP_MAX_RESPONSE_BYTES: 2_097_152,
          ZTAB_HTTP_PREVIEW_MAX_CHARS: 20_000,
          ZTAB_HTTP_USER_AGENT: undefined,
          ZTAB_WS_AGENT_AUTH: 'device-proof',
          ZTAB_WS_MAX_FRAME_BYTES: 1_048_576,
          ZTAB_WS_MAX_PER_CREDENTIAL: 4,
          ZTAB_WS_MAX_SESSIONS: 32,
          ZTAB_WS_IDLE_TIMEOUT_MS: 600_000,
          ZTAB_WS_MAX_SESSION_MS: 43_200_000,
          ZTAB_WS_HANDSHAKE_TIMEOUT_MS: 10_000,
          ZTAB_OWNER_ALLOW_REMOTE: false,
          ZTAB_OWNER_PEER_ALLOWLIST: '127.0.0.0/8,::1/128',
          ZTAB_OWNER_SETUP_CODE_FILE: './data/owner-setup-code',
          ZTAB_SESSION_IDLE_MINUTES: 30,
          ZTAB_SESSION_ABSOLUTE_HOURS: 12,
          ZTAB_PUBLIC_ORIGIN: undefined,
          ZTAB_PUBLIC_BASE_PATH: '',
          ZTAB_KILL_SWITCH: 'off',
          ZTAB_MASTER_KEY: masterKey,
          ZTAB_AUDIT_ANCHOR_FILE: undefined,
          ZTAB_BACKUP_DIR: undefined,
          ZTAB_BACKUP_INTERVAL_HOURS: 6,
          ZTAB_BACKUP_KEEP: 3,
          ZTAB_OAUTH_APP_STATUS: 'testing',
          ZTAB_NOTIFY_WEBHOOK_URL: undefined,
          ZTAB_NOTIFY_WEBHOOK_SECRET_FILE: undefined,
          ZTAB_APPROVAL_TTL_MINUTES: 60,
          ZTAB_GOOGLE_RETRY_ATTEMPTS: 3,
          ZTAB_LEDGER_RETENTION_DAYS: 30,
          ZTAB_GLOBAL_REQUESTS_PER_MINUTE: 3000,
          ZTAB_GLOBAL_OWNER_REQUESTS_PER_MINUTE: 120,
          ZTAB_FAILED_AUTH_PER_MINUTE: 20,
          ZTAB_MAX_ATTEMPTS: 3,
          ZTAB_MAX_BATCH_ITEMS: 1000,
          ZTAB_MAX_BODY_BYTES: 1_048_576,
          ZTAB_DRIVE_MAX_CONTENT_BYTES: 5_242_880,
          ZTAB_DRIVE_PREVIEW_MAX_CHARS: 20_000,
          ZTAB_PREVIEW_TTL_MINUTES: 15,
          ZTAB_PROJECT_TTL_HOURS: 72,
          ZTAB_CONTAINMENT_MEMO_SECONDS: 30,
          ZTAB_CONTAINMENT_MAX_DEPTH: 32,
          ZTAB_SWEEP_INTERVAL_SECONDS: 3600,
          ZTAB_SECRET_MAX_GRACE_HOURS: 168,
          ZTAB_SECRET_DEFAULT_CALLS_PER_MINUTE: 60,
          ZTAB_SECRET_DEFAULT_CALLS_PER_DAY: 2000,
          GOOGLE_CLIENT_ID: undefined,
          GOOGLE_CLIENT_SECRET: undefined,
          WEB_DIST_DIR: 'dist/web',
        },
        encryptor,
        sha256Hasher,
      ),
    ).rejects.toThrow('DATABASE_URL');
  });

  it('refuses an embedded database directory that is not owner-private', async () => {
    const dataDir = await tempDataDir();
    await chmod(dataDir, 0o755);
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir });

    await expect(createDb(env, encryptor, sha256Hasher)).rejects.toThrow('ZTAB_DB_PATH must have mode 0700');
  });
});
