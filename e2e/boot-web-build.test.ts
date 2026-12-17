import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('../', import.meta.url));

it('the server entry refuses to boot on a web build made for another base path', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'ztab-boot-web-build-'));
  try {
    const webDist = join(directory, 'web');
    await mkdir(webDist);
    await writeFile(join(webDist, 'index.html'), '<script src="/ztab/assets/index-a.js"></script>');

    const result = spawnSync(join(repoRoot, 'node_modules/.bin/tsx'), ['apps/server/src/entry.node.ts'], {
      cwd: repoRoot,
      env: {
        PATH: process.env.PATH,
        WEB_DIST_DIR: webDist,
        ZTAB_DB_DRIVER: 'pglite',
        ZTAB_DB_PATH: join(directory, 'db'),
        ZTAB_MASTER_KEY: randomBytes(32).toString('base64'),
        ZTAB_GMAIL_ADAPTER: 'fake',
        ZTAB_DRIVE_ADAPTER: 'fake',
        ZTAB_HTTP_ADAPTER: 'fake',
        ZTAB_PORT: '9783',
      },
      encoding: 'utf8',
      timeout: 20_000,
    });
    const bootFailure = `${result.stdout}${result.stderr}`.split('\n').find((line) => line.includes('server.boot_failed'));

    expect(result.error).toBeUndefined();
    expect(result.status).toBe(1);
    expect(bootFailure).toContain('The web build serves its assets under');
    expect(`${result.stdout}${result.stderr}`).not.toContain('server.listening');
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
