import { readMigrationFiles } from 'drizzle-orm/migrator';
import pg from 'pg';

interface PostgresMigrationOptions {
  migrationsFolder: string;
  migrationsSchema: string;
  migrationsTable: string;
}

// why: drizzle's own migrator always sends CREATE SCHEMA, which PostgreSQL refuses to a role without CREATE on the database even when the schema exists; ledger and order stay the same
export const applyPostgresMigrations = async (
  pool: pg.Pool,
  { migrationsFolder, migrationsSchema, migrationsTable }: PostgresMigrationOptions,
): Promise<void> => {
  const schema = pg.escapeIdentifier(migrationsSchema);
  const ledger = `${schema}.${pg.escapeIdentifier(migrationsTable)}`;
  const migrations = readMigrationFiles({ migrationsFolder });
  const client = await pool.connect();
  try {
    const existing = await client.query('SELECT 1 FROM pg_namespace WHERE nspname = $1', [migrationsSchema]);
    if (existing.rowCount === 0) await client.query(`CREATE SCHEMA IF NOT EXISTS ${schema}`);
    await client.query(`CREATE TABLE IF NOT EXISTS ${ledger} (id SERIAL PRIMARY KEY, hash text NOT NULL, created_at bigint)`);
    const { rows } = await client.query<{ created_at: string }>(`SELECT created_at FROM ${ledger} ORDER BY created_at DESC LIMIT 1`);
    const last = rows[0] === undefined ? undefined : Number(rows[0].created_at);
    await client.query('BEGIN');
    try {
      for (const migration of migrations) {
        if (last !== undefined && last >= migration.folderMillis) continue;
        for (const statement of migration.sql) await client.query(statement);
        await client.query(`INSERT INTO ${ledger} (hash, created_at) VALUES ($1, $2)`, [migration.hash, migration.folderMillis]);
      }
      await client.query('COMMIT');
    } catch (cause) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw cause;
    }
  } finally {
    client.release();
  }
};
