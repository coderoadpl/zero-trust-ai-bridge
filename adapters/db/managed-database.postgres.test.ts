import { randomBytes } from 'node:crypto';

import pg from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { z } from 'zod';

import { createAesGcmEncryptor } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import { serverEnvSchema } from '#core/server/index.js';

import { createDb } from './client.js';
import { assertCurrentMigrations, migrate } from './migrate.js';

const laneUrl = new URL(z.url().parse(process.env.DATABASE_URL));
const suffix = `managed_${process.pid}`;
const role = `ztab_${suffix}`;
const serverRole = `ztab_server_${suffix}`;
const database = `ztab_${suffix}`;
const password = randomBytes(24).toString('base64url');
const masterKey = randomBytes(32).toString('base64');
const admin = new pg.Client({ connectionString: laneUrl.toString() });

const urlFor = (asRole?: string): string => {
  const url = new URL(laneUrl);
  url.pathname = `/${database}`;
  if (asRole !== undefined) {
    url.username = asRole;
    url.password = password;
  }
  return url.toString();
};
const envFor = (migrationsSchema: string, asRole = role) =>
  serverEnvSchema.parse({
    ZTAB_MASTER_KEY: masterKey,
    ZTAB_DB_DRIVER: 'postgres',
    ZTAB_DB_MIGRATIONS_SCHEMA: migrationsSchema,
    DATABASE_URL: urlFor(asRole),
  });
const inDatabase = async <Output>(run: (client: pg.Client) => Promise<Output>): Promise<Output> => {
  const client = new pg.Client({ connectionString: urlFor() });
  await client.connect();
  try {
    return await run(client);
  } finally {
    await client.end();
  }
};
const ledgerRows = (schema: string): Promise<number> =>
  inDatabase(
    async (client) => (await client.query(`select 1 from ${client.escapeIdentifier(schema)}.__drizzle_migrations`)).rowCount ?? 0,
  );
const expectMigratedOnce = async (schema: string): Promise<void> => {
  const env = envFor(schema);
  await migrate(env);
  const applied = await ledgerRows(schema);
  expect(applied).toBeGreaterThan(0);

  await inDatabase(async (client) => {
    const [ledgerSchema, server] = [client.escapeIdentifier(schema), client.escapeIdentifier(serverRole)];
    await client.query(`grant usage on schema ${ledgerSchema} to ${server}`);
    await client.query(`grant select on ${ledgerSchema}.__drizzle_migrations to ${server}`);
  });
  const db = await createDb(envFor(schema, serverRole), createAesGcmEncryptor(masterKey), sha256Hasher);
  try {
    expect(await assertCurrentMigrations(db)).toBe(await db.migrationsHead());
  } finally {
    await db.close();
  }

  await migrate(env);
  expect(await ledgerRows(schema)).toBe(applied);
};

beforeAll(async () => {
  await admin.connect();
  for (const name of [role, serverRole]) {
    await admin.query(`create role ${admin.escapeIdentifier(name)} login password ${admin.escapeLiteral(password)}`);
  }
});

beforeEach(async () => {
  await admin.query(`create database ${admin.escapeIdentifier(database)} template template0`);
  await inDatabase((client) => client.query(`grant usage, create on schema public to ${client.escapeIdentifier(role)}`));
});

afterEach(async () => {
  await admin.query(`drop database if exists ${admin.escapeIdentifier(database)}`);
});

afterAll(async () => {
  for (const name of [role, serverRole]) await admin.query(`drop role if exists ${admin.escapeIdentifier(name)}`);
  await admin.end();
});

describe('a role that may not create schemas', () => {
  it('is refused a ledger schema that does not exist', async () => {
    await expect(migrate(envFor('drizzle'))).rejects.toThrow(/permission denied for database/u);
  });

  it('migrates into a ledger schema created for it, lets a read-only role check it, and applies nothing twice', async () => {
    await inDatabase((client) => client.query(`create schema drizzle authorization ${client.escapeIdentifier(role)}`));
    await expectMigratedOnce('drizzle');
  });

  it('migrates with the ledger in public, lets a read-only role check it, and applies nothing twice', async () => {
    await expectMigratedOnce('public');
  });
});
