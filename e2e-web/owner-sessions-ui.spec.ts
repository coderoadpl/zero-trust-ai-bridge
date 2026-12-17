import { writeFileSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { ChildProcess } from 'node:child_process';

import { expect, test } from '@playwright/test';

import { bootServer, ephemeralPort, killServer, run, runZtab, sansFontConfig } from '../scripts/server-harness.js';

const rootDir = resolve(import.meta.dirname, '..');
const screenshotsDir = resolve(process.env.ZTAB_SCREENSHOT_DIR ?? resolve(rootDir, 'artifacts/screenshots'), 'US-041');
const mobileScreenshotsDir = resolve(process.env.ZTAB_SCREENSHOT_DIR ?? resolve(rootDir, 'artifacts/screenshots'), 'system-audit-2');
const masterKey = Buffer.alloc(32, 41).toString('base64');
const fontConfigFile = join(tmpdir(), 'ztab-e2e-sans-fonts.conf');
writeFileSync(fontConfigFile, sansFontConfig);

// why: the phone checks below measure text against the card width, which only holds in the sans-serif face the owner sees
test.use({ launchOptions: { env: { ...process.env, FONTCONFIG_FILE: fontConfigFile } } });

let dataDir = '';
let server: ChildProcess | null = null;
let baseUrl = '';
let ownerToken = '';

const runOk = async (args: readonly string[], env: NodeJS.ProcessEnv, label: string): Promise<string> => {
  const result = await run([...args], env);
  if (result.code !== 0) {
    throw new Error(`${label} failed with ${String(result.code)}\nstdout: ${result.stdout}\nstderr: ${result.stderr}`);
  }
  return result.stdout;
};

test.beforeAll(async () => {
  await mkdir(screenshotsDir, { recursive: true });
  await mkdir(mobileScreenshotsDir, { recursive: true });
  dataDir = await mkdtemp(`${tmpdir()}/ztab-web-owner-sessions-e2e-`);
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

test('US-041 owner session table and sign out everywhere', async ({ page }) => {
  await page.goto(`${baseUrl}/admin`);
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await page.getByLabel('Owner token').fill(ownerToken);
  await page.getByRole('button', { name: 'Sign in' }).click();

  await expect(page.getByRole('heading', { name: 'Credentials', level: 1 })).toBeVisible();
  await expect(page.getByRole('table', { name: 'Owner sessions' })).toBeVisible();
  await expect(page.getByText('This browser')).toBeVisible();
  await page.getByRole('link', { name: /^Signed in · ends /u }).click();
  await expect(page.getByRole('heading', { name: 'Your sessions' })).toBeFocused();
  await page.screenshot({ path: shot('owner-sessions-table'), fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.getByRole('table', { name: 'Owner sessions' }).getByText('127.0.0.1').first()).toBeVisible();
  const currentRow = page.getByRole('table', { name: 'Owner sessions' }).getByRole('row').filter({ hasText: 'This browser' });
  const lineHeights = await currentRow.locator('.session-ends, .session-seen').evaluateAll((cells) =>
    cells.map((cell) => ({ height: cell.getBoundingClientRect().height, line: Number.parseFloat(getComputedStyle(cell).lineHeight) })),
  );
  expect(lineHeights).toHaveLength(2);
  for (const cell of lineHeights) expect(cell.height).toBeLessThan(cell.line * 1.5);
  await page.screenshot({ path: join(mobileScreenshotsDir, 'owner-sessions-mobile.png'), fullPage: true });
  const longEnd = await currentRow.locator('.session-ends').evaluate((cell) => {
    const value = cell.querySelector('time') ?? cell;
    value.textContent = 'in less than a minute';
    const table = cell.closest('[role="table"]')?.getBoundingClientRect();
    const box = cell.getBoundingClientRect();
    return { height: box.height, line: Number.parseFloat(getComputedStyle(cell).lineHeight), right: box.right, tableRight: table?.right ?? 0, overflow: cell.scrollWidth - cell.clientWidth };
  });
  await currentRow.screenshot({ path: join(mobileScreenshotsDir, 'owner-sessions-mobile-long-end.png') });
  expect(longEnd.height).toBeLessThan(longEnd.line * 2.5);
  expect(longEnd.right).toBeLessThanOrEqual(longEnd.tableRight);
  expect(longEnd.overflow).toBeLessThanOrEqual(0);
  const olderSeen = await currentRow.evaluate((row) => {
    const signedIn = row.querySelector('.session-id time');
    if (signedIn !== null) signedIn.textContent = 'Nov 20, 10:28 AM';
    const cell = row.querySelector('.session-seen');
    if (cell === null) return { height: 0, line: 0 };
    const value = cell.querySelector('time') ?? cell;
    value.textContent = '28 min ago';
    return { height: cell.getBoundingClientRect().height, line: Number.parseFloat(getComputedStyle(cell).lineHeight) };
  });
  expect(olderSeen.line).toBeGreaterThan(0);
  expect(olderSeen.height).toBeLessThan(olderSeen.line * 1.5);
  const longEndWide = await currentRow.evaluate((row) => {
    const cell = row.querySelector('.session-ends');
    const table = row.closest('[role="table"]')?.getBoundingClientRect();
    if (cell === null || table === undefined) return { height: 0, line: 0, right: 1, tableRight: 0, overflow: 1 };
    const value = cell.querySelector('time') ?? cell;
    value.textContent = 'in less than a minute';
    const box = cell.getBoundingClientRect();
    return { height: box.height, line: Number.parseFloat(getComputedStyle(cell).lineHeight), right: box.right, tableRight: table.right, overflow: cell.scrollWidth - cell.clientWidth };
  });
  expect(longEndWide.line).toBeGreaterThan(0);
  expect(longEndWide.height).toBeLessThan(longEndWide.line * 2.5);
  expect(longEndWide.right).toBeLessThanOrEqual(longEndWide.tableRight);
  expect(longEndWide.overflow).toBeLessThanOrEqual(0);
  await page.setViewportSize({ width: 1366, height: 900 });

  await page.getByRole('button', { name: 'Sign out everywhere' }).click();
  await page.getByRole('button', { name: 'Confirm sign out everywhere' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await expect(page.getByText('Signed out everywhere.')).toBeVisible();
  await page.screenshot({ path: shot('signed-out-everywhere'), fullPage: true });
});
