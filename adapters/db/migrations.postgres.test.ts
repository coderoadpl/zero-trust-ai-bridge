import pg from 'pg';
import { z } from 'zod';

import {
  connectionlessMigrationSuite,
  executionBindingBackfillSuite,
  releaseLeaseOpenedMigrationSuite,
  releaseMigrationSuite,
  releaseNotificationMigrationSuite,
  websocketAuditMigrationSuite,
  type RawDatabase,
} from './migration-backfill-suite.js';

const laneUrl = new URL(z.url().parse(process.env.DATABASE_URL));
const adminUrl = new URL(laneUrl);
adminUrl.pathname = '/postgres';

let databaseCount = 0;

const openPostgres = async (): Promise<RawDatabase> => {
  databaseCount += 1;
  const name = `${laneUrl.pathname.slice(1)}_migrations_${process.pid}_${databaseCount}`;
  const admin = new pg.Client({ connectionString: adminUrl.toString() });
  await admin.connect();
  await admin.query(`create database ${admin.escapeIdentifier(name)} template template0`);
  const databaseUrl = new URL(laneUrl);
  databaseUrl.pathname = `/${name}`;
  const client = new pg.Client({ connectionString: databaseUrl.toString() });
  await client.connect();
  return {
    run: async (statement) => {
      await client.query(statement);
    },
    rows: async (query) => (await client.query<Record<string, unknown>>(query)).rows,
    close: async () => {
      await client.end();
      await admin.query(`drop database if exists ${admin.escapeIdentifier(name)}`);
      await admin.end();
    },
  };
};

executionBindingBackfillSuite('Postgres', openPostgres);
connectionlessMigrationSuite('Postgres', openPostgres);
releaseMigrationSuite('Postgres', openPostgres);
releaseNotificationMigrationSuite('Postgres', openPostgres);
releaseLeaseOpenedMigrationSuite('Postgres', openPostgres);
websocketAuditMigrationSuite('Postgres', openPostgres);
