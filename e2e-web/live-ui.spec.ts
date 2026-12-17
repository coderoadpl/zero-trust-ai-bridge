import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer, type Server, type ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { ChildProcess } from 'node:child_process';

import { expect, test, type Page } from '@playwright/test';
import { z } from 'zod';

import { bootServer, ephemeralPort, killServer, run, runZtab } from '../scripts/server-harness.js';

const rootDir = resolve(import.meta.dirname, '..');
const screenshotsDir = resolve(process.env.ZTAB_SCREENSHOT_DIR ?? resolve(rootDir, 'artifacts/screenshots'), 'US-084');
const masterKey = Buffer.alloc(32, 84).toString('base64');

let dataDir = '';
let server: ChildProcess | null = null;
let streamServer: Server | null = null;
const openStreams = new Set<ServerResponse>();
let baseUrl = '';
let streamUrl = '';
let ownerToken = '';

const runOk = async (args: readonly string[], env: NodeJS.ProcessEnv, label: string): Promise<string> => {
  const result = await run([...args], env);
  if (result.code !== 0) {
    throw new Error(`${label} failed with ${String(result.code)}\nstdout: ${result.stdout}\nstderr: ${result.stderr}`);
  }
  return result.stdout;
};

const startStreamServer = async (): Promise<void> => {
  const port = await ephemeralPort();
  streamServer = createServer((_request, response) => {
    response.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-store' });
    response.write(`event: ready\ndata: ${JSON.stringify({ scope: 'owner', heartbeatSeconds: 15, idleSeconds: 300 })}\n\n`);
    openStreams.add(response);
    response.on('close', () => {
      openStreams.delete(response);
    });
  });
  const listening = streamServer;
  await new Promise<void>((done) => {
    listening.listen(port, '127.0.0.1', done);
  });
  streamUrl = `http://127.0.0.1:${String(port)}/owner-events`;
};

test.beforeAll(async () => {
  await mkdir(screenshotsDir, { recursive: true });
  dataDir = await mkdtemp(`${tmpdir()}/ztab-web-live-e2e-`);
  const env = {
    ZTAB_DB_DRIVER: 'pglite',
    ZTAB_DB_PATH: dataDir,
    ZTAB_MASTER_KEY: masterKey,
    ZTAB_GMAIL_ADAPTER: 'fake',
    WEB_DIST_DIR: resolve(rootDir, 'dist/web'),
  };
  await runOk(['adapters/db/migrate.ts'], env, 'migrate');
  const port = await ephemeralPort();
  server = await bootServer({ port, dataDir, masterKey, webDistDir: resolve(rootDir, 'dist/web') });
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
  await startStreamServer();
});

test.afterAll(async () => {
  for (const response of openStreams) response.end();
  const closing = streamServer;
  if (closing !== null) {
    await new Promise<void>((done) => {
      closing.close(() => {
        done();
      });
    });
  }
  if (server !== null) await killServer(server);
  if (dataDir.length > 0) await rm(dataDir, { recursive: true, force: true });
});

const shot = (name: string): string => join(screenshotsDir, `${name}.png`);

const envelopeSchema = z.discriminatedUnion('ok', [
  z.object({ ok: z.literal(true), data: z.unknown() }),
  z.object({ ok: z.literal(false), error: z.looseObject({ code: z.string(), message: z.string() }) }),
]);
const idSchema = z.looseObject({ id: z.uuid() });
const tokenSchema = z.looseObject({ token: z.string().min(1) });
const projectSchema = z.looseObject({ project: z.looseObject({ id: z.uuid() }) });
const previewSchema = z.looseObject({ project: z.looseObject({ projectHash: z.string() }) });

const request = async (method: 'GET' | 'POST', path: string, body: unknown, token: string): Promise<unknown> => {
  const headers: Record<string, string> = { authorization: `Bearer ${token}` };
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

const issueSecretCaller = async (): Promise<string> => {
  const pool = idSchema.parse(await request('POST', '/api/secret-pools', { name: 'live' }, ownerToken));
  await request(
    'POST',
    '/api/secrets',
    {
      poolId: pool.id,
      name: 'echo',
      value: 'web-live-value-4f1c8a2e9b7d3056',
      placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
      hosts: [{ host: 'echo.smoke.test', scheme: 'https' }],
    },
    ownerToken,
  );
  const grant = {
    operationId: 'http.request',
    constraints: {
      pool: { kind: 'exact', value: 'live', required: true },
      secret: { kind: 'exact', value: 'echo', required: true },
      method: { kind: 'one_of', values: ['GET'] },
      host: { kind: 'exact', value: 'echo.smoke.test' },
      path: { kind: 'pattern', regex: '/.*' },
    },
  };
  return tokenSchema.parse(await request('POST', '/api/credentials', { name: 'live-web-agent', executionMode: 'approval', grants: [grant] }, ownerToken)).token;
};

const signIn = async (page: Page): Promise<void> => {
  await page.goto(`${baseUrl}/projects`);
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await page.getByLabel('Owner token').fill(ownerToken);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('button', { name: 'Sign out', exact: true })).toBeVisible();
};

test('US-084 the live indicator polls while the stream is off and the notification toggle opts this browser in', async ({ page, context }) => {
  await context.grantPermissions(['notifications'], { origin: baseUrl });
  await page.route('**/api/owner/events', (route) =>
    route.fulfill({
      status: 404,
      contentType: 'application/json',
      body: JSON.stringify({ ok: false, error: { code: 'not_found', message: 'off', details: { reason: 'events_disabled' } } }),
    }),
  );
  await signIn(page);

  const indicator = page.getByRole('status', { name: 'Live updates' });
  await expect(indicator).toHaveText('Updates every 15 s');
  await expect(page.getByLabel('0 projects and 0 releases wait for approval')).toHaveText('0 waiting for approval');
  const toggle = page.getByRole('checkbox', { name: 'Notify me in this browser' });
  await expect(toggle).not.toBeChecked();
  await toggle.click();
  await expect(toggle).toBeChecked();
  expect(await page.evaluate(() => window.localStorage.getItem('ztab.notify'))).toBe('on');
  await page.screenshot({ path: shot('live-indicator-polling-notify-on'), fullPage: true });

  await toggle.click();
  await expect(toggle).not.toBeChecked();
  expect(await page.evaluate(() => window.localStorage.getItem('ztab.notify'))).toBeNull();
});

test('US-084 the live indicator turns live once the owner stream sends ready', async ({ page }) => {
  await page.route('**/api/owner/events', (route) => route.continue({ url: streamUrl }));
  await signIn(page);

  await expect(page.getByRole('status', { name: 'Live updates' })).toHaveText('Live');
  await page.screenshot({ path: shot('live-indicator-live'), fullPage: true });
});

const liveReadWithinMs = 15_000;

test('US-084 the panel shows a new agent request, its note and the decision over the real owner stream without a reload', async ({ page }) => {
  const agentToken = await issueSecretCaller();
  await signIn(page);
  await expect(page.getByRole('status', { name: 'Live updates' })).toHaveText('Live');
  await page.evaluate(() => {
    Reflect.set(window, 'ztabSameDocument', true);
  });
  const waitingCount = page.getByLabel('1 project and 0 releases wait for approval');
  await expect(waitingCount).toHaveCount(0);

  const note = 'live-web-reason: <b>the user</b> asked for the echo';
  const created = projectSchema.parse(await request('POST', '/api/projects', { name: 'Live <i>echo</i> call', note }, agentToken));
  const projectId = created.project.id;
  await request(
    'POST',
    `/api/projects/${projectId}/operations`,
    { operationId: 'http.request', input: { pool: 'live', secret: 'echo', method: 'GET', host: 'echo.smoke.test', path: '/echo', query: [], headers: {} } },
    agentToken,
  );
  await request('POST', `/api/projects/${projectId}/submit`, undefined, agentToken);

  const row = page.locator('a.project-row').filter({ hasText: 'Live <i>echo</i> call' });
  await expect(row).toContainText('GET echo.smoke.test/echo', { timeout: liveReadWithinMs });
  await expect(row).toHaveAttribute('href', `/projects/${projectId}`);
  await expect(waitingCount).toHaveText('1 waiting for approval', { timeout: liveReadWithinMs });
  await expect(page.locator('i', { hasText: 'echo' })).toHaveCount(0);
  await page.screenshot({ path: shot('live-new-request'), fullPage: true });

  await row.click();
  const noteSection = page.getByLabel('Untrusted project note');
  await expect(noteSection).toContainText(note);
  await expect(page.locator('b', { hasText: 'the user' })).toHaveCount(0);

  const preview = previewSchema.parse(await request('GET', `/api/projects/${projectId}/preview`, undefined, ownerToken));
  await request('POST', `/api/projects/${projectId}/approve`, { expectedProjectHash: preview.project.projectHash }, ownerToken);
  await expect(page.locator('.heading-status .status-pill')).toHaveText('Done', { timeout: liveReadWithinMs });
  expect(await page.evaluate(() => Reflect.get(window, 'ztabSameDocument') === true)).toBe(true);
  await page.screenshot({ path: shot('live-decision'), fullPage: true });
});
