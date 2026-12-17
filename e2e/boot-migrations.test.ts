import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { PGlite } from '@electric-sql/pglite';
import { expect, it } from 'vitest';

import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/index.js';

import { ephemeralPort } from '../scripts/server-harness.js';

const repoRoot = fileURLToPath(new URL('../', import.meta.url));

it('both the PGlite init entry and server refuse an unknown applied migration below a known head', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'ztab-boot-migrations-'));
  try {
    const webDist = join(directory, 'web');
    const dataDir = join(directory, 'db');
    await mkdir(webDist);
    await writeFile(join(webDist, 'index.html'), '<script src="/assets/index-a.js"></script>');
    const env = {
      PATH: process.env.PATH,
      WEB_DIST_DIR: webDist,
      ZTAB_DB_DRIVER: 'pglite',
      ZTAB_DB_PATH: dataDir,
      ZTAB_MASTER_KEY: Buffer.alloc(32).toString('base64'),
      ZTAB_PORT: String(await ephemeralPort()),
    };
    const run = (entry: string) => spawnSync(process.execPath, ['--import', 'tsx', entry], {
      cwd: repoRoot,
      env,
      encoding: 'utf8',
      // why: a hang guard for three cold tsx starts under a loaded gate host; the test asserts exit codes, not speed
      timeout: 25_000,
    });
    const migrated = run('adapters/db/migrate.ts');
    expect(migrated.status, migrated.stderr).toBe(0);
    const db = new PGlite(dataDir);
    try {
      await db.exec("update drizzle.__drizzle_migrations set hash = repeat('f', 64) where id = 1");
    } finally {
      await db.close();
    }
    for (const entry of ['apps/server/src/entry.node.ts', 'adapters/db/migrate.ts']) {
      const result = run(entry);
      expect(result.error, `${entry}: ${result.stdout}${result.stderr}`).toBeUndefined();
      expect(result.status).toBe(EXIT_CODE_BY_ERROR_CODE.preflight_failed);
      expect(result.stderr).toContain('Unknown database migration');
      expect(result.stdout).not.toContain('server.listening');
      expect(result.stdout).not.toContain('Migrations applied');
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}, 90_000);
