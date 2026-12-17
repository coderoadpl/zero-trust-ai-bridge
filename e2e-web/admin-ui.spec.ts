import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { ChildProcess } from 'node:child_process';

import { expect, test, type Page } from '@playwright/test';
import { z } from 'zod';

import { bootServer, ephemeralPort, killServer, run, runZtab } from '../scripts/server-harness.js';

const rootDir = resolve(import.meta.dirname, '..');
const screenshotsRoot = resolve(process.env.ZTAB_SCREENSHOT_DIR ?? resolve(rootDir, 'artifacts/screenshots'));
const screenshotsDir = resolve(screenshotsRoot, 'US-035');
const twoAccountScreenshotsDir = resolve(screenshotsRoot, 'US-062');
const masterKey = Buffer.alloc(32, 35).toString('base64');
const connectionSeedSchema = z.object({ connectionId: z.uuid() });
const twoAccountSeedSchema = z.object({ personalId: z.uuid(), secondId: z.uuid() });
const envelopeSchema = z.discriminatedUnion('ok', [
  z.object({ ok: z.literal(true), data: z.unknown() }),
  z.object({ ok: z.literal(false), error: z.looseObject({ code: z.string(), message: z.string() }) }),
]);

interface SeededState {
  baseUrl: string;
  connectionId: string;
  ownerToken: string;
}

let dataDir = '';
let server: ChildProcess | null = null;
let state: SeededState;

const request = async (baseUrl: string, method: 'GET' | 'POST', path: string, body?: unknown, token?: string): Promise<unknown> => {
  const headers: Record<string, string> = {};
  if (token !== undefined) headers.authorization = `Bearer ${token}`;
  const init: RequestInit = { method, headers };
  if (body !== undefined) {
    headers['content-type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const response = await fetch(`${baseUrl}${path}`, init);
  const parsed = envelopeSchema.parse(await response.json());
  if (!parsed.ok) throw new Error(`${path}: ${parsed.error.code}: ${parsed.error.message}`);
  return parsed.data;
};

const runOk = async (args: readonly string[], env: NodeJS.ProcessEnv, label: string): Promise<string> => {
  const result = await run([...args], env);
  if (result.code !== 0) {
    throw new Error(`${label} failed with ${String(result.code)}\nstdout: ${result.stdout}\nstderr: ${result.stderr}`);
  }
  return result.stdout;
};

const seedConnection = async (env: NodeJS.ProcessEnv): Promise<string> => {
  const stdout = await runOk(['adapters/db/seed.ts', 'smoke-connection'], env, 'seed connection');
  return connectionSeedSchema.parse(JSON.parse(stdout)).connectionId;
};

const seedSecondAccount = async (env: NodeJS.ProcessEnv, personalId: string): Promise<void> => {
  const stdout = await runOk(['adapters/db/seed.ts', 'two-accounts'], env, 'seed two accounts');
  expect(twoAccountSeedSchema.parse(JSON.parse(stdout)).personalId).toBe(personalId);
};

const initialiseOwner = async (baseUrl: string, tokenFile: string): Promise<string> => {
  const result = await runZtab(
    ['--server', baseUrl, 'owner', 'init', '--setup-code-file', join(dataDir, 'owner-setup-code'), '--owner-token-file', tokenFile],
    {},
  );
  if (result.code !== 0) {
    throw new Error(`owner init failed with ${String(result.code)}\nstdout: ${result.stdout}\nstderr: ${result.stderr}`);
  }
  return (await readFile(tokenFile, 'utf8')).trim();
};

const signIn = async (page: Page, baseUrl: string, ownerToken: string): Promise<void> => {
  await page.goto(`${baseUrl}/admin`);
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await page.getByLabel('Owner token').fill(ownerToken);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('button', { name: 'Sign out', exact: true })).toBeVisible();
};

test.beforeAll(async () => {
  await mkdir(screenshotsDir, { recursive: true });
  await mkdir(twoAccountScreenshotsDir, { recursive: true });
  dataDir = await mkdtemp(`${tmpdir()}/ztab-web-admin-e2e-`);
  const env = {
    ZTAB_DB_DRIVER: 'pglite',
    ZTAB_DB_PATH: dataDir,
    ZTAB_MASTER_KEY: masterKey,
    ZTAB_GMAIL_ADAPTER: 'fake',
    WEB_DIST_DIR: resolve(rootDir, 'dist/web'),
  };
  await runOk(['adapters/db/migrate.ts'], env, 'migrate');
  const connectionId = await seedConnection(env);
  await seedSecondAccount(env, connectionId);
  await runOk(['adapters/db/seed.ts', 'smoke-mark-needs-reconnect', connectionId], env, 'mark reconnect');
  const port = await ephemeralPort();
  server = await bootServer({
    port,
    dataDir,
    masterKey,
    webDistDir: resolve(rootDir, 'dist/web'),
  });
  const baseUrl = `http://127.0.0.1:${String(port)}`;
  const ownerToken = await initialiseOwner(baseUrl, join(dataDir, 'owner-token'));
  await request(baseUrl, 'POST', '/api/credentials', {
    name: 'browser admin existing',
    connectionId,
    executionMode: 'approval',
    grants: [
      {
        operationId: 'gmail.messages.list',
        constraints: {
          labelIds: { kind: 'one_of', values: ['INBOX'], required: true },
          includeSpamTrash: { kind: 'exact', value: false, required: true },
        },
      },
    ],
  }, ownerToken);
  state = { baseUrl, connectionId, ownerToken };
});

test.afterAll(async () => {
  if (server !== null) await killServer(server);
  if (dataDir.length > 0) await rm(dataDir, { recursive: true, force: true });
});

const shot = (name: string): string => join(screenshotsDir, `${name}.png`);

test('US-035 credentials and connections UI', async ({ page }) => {
  await signIn(page, state.baseUrl, state.ownerToken);
  await expect(page.getByRole('heading', { name: 'Credentials', level: 1 })).toBeVisible();
  await expect(page.getByText('browser admin existing')).toBeVisible();
  await expect(page.locator('article.admin-card').filter({ hasText: 'browser admin existing' })).toContainText('personal · owner@example.com');
  await expect(page.getByText('Needs reconnect', { exact: true })).toBeVisible();
  await expect(page.getByText(/ztab google reconnect/u)).toBeVisible();
  await page.screenshot({ path: shot('connection-list-needs-reconnect-banner'), fullPage: true });

  await page.getByRole('button', { name: 'Issue credential' }).click();
  await page.getByLabel('Name', { exact: true }).fill('browser issued');
  await page.getByLabel('Mode').selectOption('auto');
  await page.getByLabel(/List messages/u).check();
  await page.getByLabel(/^Limit /u).first().check();
  await page.getByLabel('Allowed values').first().fill('from:example.com');
  await expect(page.getByText('an input omitting q lists the whole mailbox')).toBeVisible();
  await expect(page.getByText(/Advisory only/u)).toBeVisible();
  await page.getByLabel(/Trash message/u).check();
  await expect(page.getByText('High-risk auto grants require the acknowledgement checkbox.')).toBeVisible();
  await page.getByLabel(/Send message/u).check();
  await expect(page.getByText(/Send message cannot run without asking you first/u)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Issue credential' })).toBeEnabled();
  await expect(page.getByRole('button', { name: 'Switch to Ask me first' })).toHaveCount(1);
  await page.screenshot({ path: shot('credential-form-with-warnings'), fullPage: true });

  await page.getByLabel(/Send message/u).uncheck();
  await page.getByLabel(/I understand this auto credential/u).check();
  await page.getByRole('button', { name: 'Issue credential' }).click();
  await expect(page.getByLabel('One-time secret')).toContainText('This token will not be shown again.');
  await expect(page.getByRole('button', { name: 'Copy' })).toBeVisible();
  await page.screenshot({ path: shot('one-time-secret'), fullPage: true });

  await page.getByRole('button', { name: 'Revoke' }).first().click();
  await expect(page.getByText('The agent using it is refused from now on. This cannot be undone.')).toBeVisible();
  await page.getByRole('button', { name: 'Confirm revoke' }).click();
  await expect(page.getByText('Credential revoked. Issue a new credential to change grants or constraints.')).toBeVisible();
});

test('US-062 lists both accounts with their providers and statuses', async ({ page }) => {
  await signIn(page, state.baseUrl, state.ownerToken);
  const connectionCard = (label: string) =>
    page.locator('article.admin-card').filter({ has: page.getByRole('heading', { name: label, exact: true }) });
  const personal = connectionCard('personal');
  const second = connectionCard('second');

  await expect(personal).toHaveCount(1);
  await expect(personal).toContainText('owner@example.com');
  await expect(personal.locator('.status-pill')).toHaveText('Needs reconnect');
  await expect(personal.locator('.scope-line')).toContainText('Access:');
  await expect(personal.getByText('Needs reconnect for gmail, drive.')).toBeVisible();

  await expect(second).toHaveCount(1);
  await expect(second).toContainText('second@example.com');
  await expect(second.locator('.status-pill')).toHaveText('Active');
  await expect(second.locator('.scope-line')).toContainText('Access:');
  await expect(second.locator('.needs-reconnect')).toHaveCount(0);

  await page.screenshot({ path: join(twoAccountScreenshotsDir, 'connection-list-two-accounts.png'), fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(second.locator('.status-pill')).toBeVisible();
  await page.screenshot({ path: join(twoAccountScreenshotsDir, 'connection-list-two-accounts-mobile.png'), fullPage: true });
});
