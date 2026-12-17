import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { ChildProcess } from 'node:child_process';

import { expect, test } from '@playwright/test';

import { bootServer, ephemeralPort, killServer, run, runZtab } from '../scripts/server-harness.js';

const rootDir = resolve(import.meta.dirname, '..');
const screenshotsDir = resolve(process.env.ZTAB_SCREENSHOT_DIR ?? resolve(rootDir, 'artifacts/screenshots'), 'US-039');
const masterKey = Buffer.alloc(32, 39).toString('base64');

let dataDir = '';
let server: ChildProcess | null = null;
let baseUrl = '';
let ownerToken = '';
let ownerTokenFile = '';

const runOk = async (args: readonly string[], env: NodeJS.ProcessEnv, label: string): Promise<string> => {
  const result = await run([...args], env);
  if (result.code !== 0) {
    throw new Error(`${label} failed with ${String(result.code)}\nstdout: ${result.stdout}\nstderr: ${result.stderr}`);
  }
  return result.stdout;
};

test.beforeAll(async () => {
  await mkdir(screenshotsDir, { recursive: true });
  dataDir = await mkdtemp(`${tmpdir()}/ztab-web-login-e2e-`);
  const env = {
    ZTAB_DB_DRIVER: 'pglite',
    ZTAB_DB_PATH: dataDir,
    ZTAB_MASTER_KEY: masterKey,
    ZTAB_GMAIL_ADAPTER: 'fake',
    WEB_DIST_DIR: resolve(rootDir, 'dist/web'),
  };
  await runOk(['adapters/db/migrate.ts'], env, 'migrate');
  const port = await ephemeralPort();
  server = await bootServer({
    port,
    dataDir,
    masterKey,
    webDistDir: resolve(rootDir, 'dist/web'),
  });
  baseUrl = `http://127.0.0.1:${String(port)}`;
  const tokenFile = join(dataDir, 'owner-token');
  ownerTokenFile = tokenFile;
  const result = await runZtab(
    ['--server', baseUrl, 'owner', 'init', '--setup-code-file', join(dataDir, 'owner-setup-code'), '--owner-token-file', tokenFile],
    {},
  );
  if (result.code !== 0) {
    throw new Error(`owner init failed with ${String(result.code)}\nstdout: ${result.stdout}\nstderr: ${result.stderr}`);
  }
  ownerToken = (await readFile(tokenFile, 'utf8')).trim();
});

test.afterAll(async () => {
  if (server !== null) await killServer(server);
  if (dataDir.length > 0) await rm(dataDir, { recursive: true, force: true });
});

const shot = (name: string): string => join(screenshotsDir, `${name}.png`);

test('US-039 web login session states', async ({ page }) => {
  await page.goto(`${baseUrl}/projects`);
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await page.screenshot({ path: shot('sign-in-screen'), fullPage: true });

  await page.getByLabel('Owner token').fill(ownerToken);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('button', { name: 'Sign out', exact: true })).toBeVisible();
  await expect(page.getByRole('link', { name: /^Signed in · ends in/u })).toBeVisible();
  await page.screenshot({ path: shot('signed-in-header'), fullPage: true });

  const revoked = await runZtab(['--server', baseUrl, 'owner', 'sessions', 'revoke-all'], { ZTAB_OWNER_TOKEN_FILE: ownerTokenFile });
  if (revoked.code !== 0) {
    throw new Error(`owner sessions revoke-all failed with ${String(revoked.code)}\nstdout: ${revoked.stdout}\nstderr: ${revoked.stderr}`);
  }
  await page.goto(`${baseUrl}/projects`);
  await expect(page.getByText('Session expired. Sign in again.')).toBeVisible();
  await page.screenshot({ path: shot('expired-session-screen'), fullPage: true });
});
