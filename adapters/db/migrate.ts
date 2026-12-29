import { sql } from 'drizzle-orm';
import { readMigrationFiles } from 'drizzle-orm/migrator';
import { z } from 'zod';

import { createAesGcmEncryptor } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/index.js';
import { serverEnvSchema, type ServerEnv } from '#core/server/index.js';

import { createDb, MIGRATIONS_TABLE, migrationsFolder, type DbHandle } from './client.js';

const migrationHistoryPresence = z.object({ rows: z.tuple([z.object({ present: z.boolean() })]) });
const appliedMigrationHistory = z.object({ rows: z.array(z.object({ hash: z.string(), appliedAt: z.string().nullable() })) });

export class MigrationPreflightError extends Error {
  readonly code = 'preflight_failed';
}

const assertMigrationHistory = async (db: Pick<DbHandle, 'execute' | 'migrationsSchema'>, stage: 'migrate' | 'boot'): Promise<string | null> => {
  const migrations = readMigrationFiles({ migrationsFolder });
  const presence = migrationHistoryPresence.parse(await db.execute(sql`
    select to_regclass(${`${db.migrationsSchema}.${MIGRATIONS_TABLE}`}) is not null as present
  `));
  const applied = presence.rows[0].present
    ? appliedMigrationHistory.safeParse(await db.execute(sql`
        select hash, created_at::text as "appliedAt"
        from ${sql.identifier(db.migrationsSchema)}.${sql.identifier(MIGRATIONS_TABLE)} order by created_at, id
      `))
    : null;
  if (applied !== null && !applied.success) throw new MigrationPreflightError('Invalid database migration history');
  const rows = applied?.data.rows ?? [];
  for (const [index, row] of rows.entries()) {
    const expected = migrations[index];
    if (expected === undefined || row.hash !== expected.hash || row.appliedAt !== String(expected.folderMillis)) {
      throw new MigrationPreflightError(`Unknown database migration at position ${String(index + 1)}; start with a build that knows this database`);
    }
  }
  if (stage === 'boot' && rows.length !== migrations.length) {
    throw new MigrationPreflightError('Database migrations are pending; run the migration entry before starting the server');
  }
  return rows.at(-1)?.hash ?? null;
};

export const assertCurrentMigrations = (db: DbHandle): Promise<string | null> => assertMigrationHistory(db, 'boot');

export const upgradeLegacyCiphertextFlag = '--upgrade-legacy-ciphertext';

export const assertNoLegacyCiphertext = async (db: Pick<DbHandle, 'legacyCiphertext'>): Promise<void> => {
  const legacy = await db.legacyCiphertext.count();
  if (legacy > 0) {
    throw new MigrationPreflightError(
      `Database holds ${String(legacy)} legacy encrypted payloads without context binding; run the migration entry with ${upgradeLegacyCiphertextFlag} before starting the server`,
    );
  }
};

export const migrate = async (env: ServerEnv, options: { upgradeLegacyCiphertext?: boolean } = {}): Promise<number> => {
  const db = await createDb(env, createAesGcmEncryptor(env.ZTAB_MASTER_KEY), sha256Hasher);
  try {
    await assertMigrationHistory(db, 'migrate');
    await db.migrate();
    return options.upgradeLegacyCiphertext === true ? (await db.legacyCiphertext.upgrade()).total : 0;
  } finally {
    await db.close();
  }
};

if (import.meta.url === `file://${process.argv[1]}`) {
  try {
    const env = serverEnvSchema.parse(process.env);
    const upgraded = await migrate(env, { upgradeLegacyCiphertext: process.argv.slice(2).includes(upgradeLegacyCiphertextFlag) });
    console.log(`Migrations applied (${env.ZTAB_DB_DRIVER})`);
    if (upgraded > 0) console.log(`Legacy encrypted payloads upgraded: ${String(upgraded)}`);
  } catch (cause) {
    if (cause instanceof MigrationPreflightError) {
      process.stderr.write(`${cause.code}: ${cause.message}\n`);
      process.exit(EXIT_CODE_BY_ERROR_CODE[cause.code]);
    }
    process.stderr.write('Migration failed\n');
    process.exit(1);
  }
}
