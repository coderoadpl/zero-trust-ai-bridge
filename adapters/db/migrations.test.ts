import { PGlite } from '@electric-sql/pglite';

import {
  connectionlessMigrationSuite,
  executionBindingBackfillSuite,
  releaseLeaseOpenedMigrationSuite,
  releaseMigrationSuite,
  releaseNotificationMigrationSuite,
  websocketAuditMigrationSuite,
  type RawDatabase,
} from './migration-backfill-suite.js';

const openPglite = (): Promise<RawDatabase> => {
  const db = new PGlite();
  return Promise.resolve({
    run: async (statement) => {
      await db.exec(statement);
    },
    rows: async (query) => (await db.query(query)).rows,
    close: () => db.close(),
  });
};

executionBindingBackfillSuite('PGlite', openPglite);
connectionlessMigrationSuite('PGlite', openPglite);
releaseMigrationSuite('PGlite', openPglite);
releaseNotificationMigrationSuite('PGlite', openPglite);
releaseLeaseOpenedMigrationSuite('PGlite', openPglite);
websocketAuditMigrationSuite('PGlite', openPglite);
