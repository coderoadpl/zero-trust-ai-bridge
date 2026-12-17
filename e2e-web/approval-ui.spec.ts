import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { ChildProcess } from 'node:child_process';

import { expect, test, type Page } from '@playwright/test';
import { z } from 'zod';

import { bootServer, ephemeralPort, killServer, run, runZtab } from '../scripts/server-harness.js';

const rootDir = resolve(import.meta.dirname, '..');
const screenshotsDir = resolve(process.env.ZTAB_SCREENSHOT_DIR ?? resolve(rootDir, 'artifacts/screenshots'), 'US-034');
const mobileScreenshotsDir = resolve(process.env.ZTAB_SCREENSHOT_DIR ?? resolve(rootDir, 'artifacts/screenshots'), 'system-audit-2');
const masterKey = Buffer.alloc(32, 34).toString('base64');
const connectionSeedSchema = z.object({ connectionId: z.uuid() });
const operationSchema = z.looseObject({
  id: z.uuid(),
  preStateHash: z.string().nullable(),
});
const projectDetailSchema = z.looseObject({
  project: z.looseObject({
    id: z.uuid(),
    status: z.string(),
    projectHash: z.string().nullable(),
  }),
  operations: operationSchema.array(),
});
const credentialIssueSchema = z.looseObject({
  token: z.string().min(1),
});
const envelopeSchema = z.discriminatedUnion('ok', [
  z.object({ ok: z.literal(true), data: z.unknown() }),
  z.object({ ok: z.literal(false), error: z.looseObject({ code: z.string(), message: z.string() }) }),
]);

interface SeededState {
  baseUrl: string;
  batchProjectId: string;
  sendProjectId: string;
  staleProjectId: string;
  largeProjectId: string;
  ownerToken: string;
}

let dataDir = '';
let server: ChildProcess | null = null;
let state: SeededState;

const projectHash = (detail: ProjectDetail): string => {
  if (detail.project.projectHash === null) throw new Error(`Project ${detail.project.id} has no hash`);
  return detail.project.projectHash;
};

type ProjectDetail = z.output<typeof projectDetailSchema>;

const request = async (
  baseUrl: string,
  method: 'GET' | 'POST',
  path: string,
  body?: unknown,
  token?: string,
): Promise<unknown> => {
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

const projectGet = async (baseUrl: string, projectId: string, token: string): Promise<ProjectDetail> =>
  projectDetailSchema.parse(await request(baseUrl, 'GET', `/api/projects/${projectId}`, undefined, token));

const waitForProject = async (baseUrl: string, projectId: string, statuses: readonly string[], token: string): Promise<ProjectDetail> => {
  for (let attempt = 0; attempt < 120; attempt += 1) {
    const detail = await projectGet(baseUrl, projectId, token);
    if (statuses.includes(detail.project.status)) return detail;
    await new Promise<void>((resolve) => {
      setTimeout(resolve, 250);
    });
  }
  throw new Error(`Project ${projectId} did not reach ${statuses.join('|')}`);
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
  await page.goto(`${baseUrl}/projects`);
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await page.getByLabel('Owner token').fill(ownerToken);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('button', { name: 'Sign out', exact: true })).toBeVisible();
};

const submitModifyProject = async (
  baseUrl: string,
  token: string,
  name: string,
  items: readonly { id: string; addLabelIds: readonly string[]; removeLabelIds?: readonly string[] }[],
) => {
  const created = projectDetailSchema.parse(
    await request(baseUrl, 'POST', '/api/projects', { name, note: '<script>alert("agent")</script>' }, token),
  );
  await request(
    baseUrl,
    'POST',
    `/api/projects/${created.project.id}/operations`,
    {
      items: items.map((item) => ({
        operationId: 'gmail.messages.modify',
        input: {
          id: item.id,
          addLabelIds: [...item.addLabelIds],
          ...(item.removeLabelIds === undefined ? {} : { removeLabelIds: [...item.removeLabelIds] }),
        },
      })),
    },
    token,
  );
  return projectDetailSchema.parse(await request(baseUrl, 'POST', `/api/projects/${created.project.id}/submit`, undefined, token));
};

type SeededProjects = Omit<SeededState, 'ownerToken'>;

const seedProjects = async (baseUrl: string, connectionId: string, ownerToken: string): Promise<SeededProjects> => {
  const issued = credentialIssueSchema.parse(
    await request(baseUrl, 'POST', '/api/credentials', {
      name: 'web approval',
      connectionId,
      executionMode: 'approval',
      grants: [
        {
          operationId: 'gmail.messages.modify',
          constraints: {
            id: { kind: 'pattern', regex: 'msg-[0-9]+' },
            addLabelIds: { kind: 'one_of', values: ['X', 'Y'] },
            removeLabelIds: { kind: 'one_of', values: ['INBOX', 'UNREAD'] },
          },
        },
        { operationId: 'gmail.messages.send', constraints: {} },
      ],
    }, ownerToken),
  );
  const batch = await submitModifyProject(baseUrl, issued.token, 'Batch Review', [
    { id: 'msg-1', addLabelIds: ['X'], removeLabelIds: ['UNREAD'] },
    { id: 'msg-2', addLabelIds: ['Y'], removeLabelIds: ['INBOX'] },
  ]);
  projectDetailSchema.parse(await request(baseUrl, 'GET', `/api/projects/${batch.project.id}/preview`, undefined, ownerToken));

  const send = projectDetailSchema.parse(
    await request(baseUrl, 'POST', '/api/projects', { name: 'Untrusted Compose', note: '<em>agent rationale</em>' }, issued.token),
  );
  await request(
    baseUrl,
    'POST',
    `/api/projects/${send.project.id}/operations`,
    {
      operationId: 'gmail.messages.send',
      input: {
        to: ['alice@example.com'],
        subject: '[agent] <strong>markup subject</strong>',
        body: '<img src=x onerror=alert(1)>Body should stay text',
      },
    },
    issued.token,
  );
  projectDetailSchema.parse(await request(baseUrl, 'POST', `/api/projects/${send.project.id}/submit`, undefined, issued.token));
  projectDetailSchema.parse(await request(baseUrl, 'GET', `/api/projects/${send.project.id}/preview`, undefined, ownerToken));

  const stale = await submitModifyProject(baseUrl, issued.token, 'Stale Preview', [{ id: 'msg-3', addLabelIds: ['X'] }]);

  const large = await submitModifyProject(
    baseUrl,
    issued.token,
    'Large Batch Review',
    Array.from({ length: 60 }, (_value, index) => ({
      id: `msg-${String((index % 4) + 1)}`,
      addLabelIds: [index % 2 === 0 ? 'X' : 'Y'],
      ...(index % 3 === 0 ? { removeLabelIds: ['UNREAD'] } : {}),
    })),
  );
  projectDetailSchema.parse(await request(baseUrl, 'GET', `/api/projects/${large.project.id}/preview`, undefined, ownerToken));

  const executed = await submitModifyProject(baseUrl, issued.token, 'Executed Undo Candidate', [{ id: 'msg-4', addLabelIds: ['X'] }]);
  const previewed = projectDetailSchema.parse(await request(baseUrl, 'GET', `/api/projects/${executed.project.id}/preview`, undefined, ownerToken));
  projectDetailSchema.parse(
    await request(baseUrl, 'POST', `/api/projects/${executed.project.id}/approve`, { expectedProjectHash: projectHash(previewed) }, ownerToken),
  );
  await waitForProject(baseUrl, executed.project.id, ['executed'], ownerToken);

  return {
    baseUrl,
    batchProjectId: batch.project.id,
    sendProjectId: send.project.id,
    staleProjectId: stale.project.id,
    largeProjectId: large.project.id,
  };
};

test.beforeAll(async () => {
  await mkdir(screenshotsDir, { recursive: true });
  await mkdir(mobileScreenshotsDir, { recursive: true });
  dataDir = await mkdtemp(`${tmpdir()}/ztab-web-e2e-`);
  const env = {
    ZTAB_DB_DRIVER: 'pglite',
    ZTAB_DB_PATH: dataDir,
    ZTAB_MASTER_KEY: masterKey,
    ZTAB_GMAIL_ADAPTER: 'fake',
    WEB_DIST_DIR: resolve(rootDir, 'dist/web'),
  };
  await runOk(['adapters/db/migrate.ts'], env, 'migrate');
  const connectionId = await seedConnection(env);
  const port = await ephemeralPort();
  server = await bootServer({
    port,
    dataDir,
    masterKey,
    webDistDir: resolve(rootDir, 'dist/web'),
  });
  const baseUrl = `http://127.0.0.1:${String(port)}`;
  const ownerToken = await initialiseOwner(baseUrl, join(dataDir, 'owner-token'));
  state = { ...(await seedProjects(baseUrl, connectionId, ownerToken)), ownerToken };
});

test.afterAll(async () => {
  if (server !== null) await killServer(server);
  if (dataDir.length > 0) await rm(dataDir, { recursive: true, force: true });
});

const shot = (name: string): string => join(screenshotsDir, `${name}.png`);

const mobileShot = (name: string): string => join(mobileScreenshotsDir, `${name}.png`);

test('system audit 2 approval path at 390x844', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const page = await context.newPage();
  await page.goto(`${state.baseUrl}/projects`);
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await page.screenshot({ path: mobileShot('login'), fullPage: true });
  await page.getByLabel('Owner token').fill(state.ownerToken);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Waiting for your decision' })).toBeVisible();
  await page.screenshot({ path: mobileShot('list'), fullPage: true });

  await page.goto(`${state.baseUrl}/projects/${state.sendProjectId}`);
  await expect(page.getByText('Untrusted Compose')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Send an email to alice@example.com', level: 1 })).toBeVisible();
  await page.screenshot({ path: mobileShot('gmail-approval-detail'), fullPage: true });

  await page.goto(`${state.baseUrl}/projects/${state.largeProjectId}`);
  await expect(page.getByRole('region', { name: 'What approving does' })).toBeVisible();
  await page.screenshot({ path: mobileShot('large-batch'), fullPage: true });
  await context.close();
});

test('US-034 approval UI states', async ({ page, context }) => {
  await signIn(page, state.baseUrl, state.ownerToken);
  await expect(page.getByRole('heading', { name: 'Waiting for your decision' })).toBeVisible();
  await expect(page.getByRole('link', { name: /^Batch Review/u })).toBeVisible();
  await expect(page.locator('[data-untrusted="true"]', { hasText: 'Batch Review' }).first()).toBeVisible();
  await page.screenshot({ path: shot('list'), fullPage: true });

  await page.goto(`${state.baseUrl}/projects/${state.batchProjectId}`);
  await expect(page.getByRole('heading', { name: 'Batch Review' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Batch Review' })).toHaveAttribute('data-untrusted', 'true');
  await expect(page.locator('.project-origin')).toContainText('web approval');
  await expect(page.locator('.project-origin')).toContainText('personal · owner@example.com');
  await expect(page.getByRole('button', { name: 'Undo this change' })).toHaveCount(0);
  await page.getByRole('button', { name: 'Reject request' }).click();
  await expect(page.getByRole('button', { name: 'Confirm reject request' })).toBeVisible();
  await page.getByRole('button', { name: 'Cancel' }).click();
  await expect(page.getByRole('button', { name: 'Confirm reject request' })).toHaveCount(0);
  await expect(page.getByText('Alpha').first()).toBeVisible();
  await expect(page.getByRole('heading', { name: /^Add label X/u, level: 3 }).first()).toBeVisible();
  await page.screenshot({ path: shot('detail-grouped-previews'), fullPage: true });

  await page.getByRole('checkbox', { name: 'Reject item' }).first().check();
  await page.screenshot({ path: shot('per-item-reject'), fullPage: true });

  await page.goto(`${state.baseUrl}/projects/${state.sendProjectId}`);
  await expect(page.getByLabel('Untrusted agent text')).toContainText('<img src=x onerror=alert(1)>');
  await expect(page.locator('img')).toHaveCount(0);
  await page.screenshot({ path: shot('untrusted-text-block'), fullPage: true });

  await page.goto(`${state.baseUrl}/projects/${state.staleProjectId}`);
  await expect(page.getByRole('heading', { name: 'Not checked yet' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Approve', exact: true })).toBeDisabled();
  await page.screenshot({ path: shot('stale'), fullPage: true });

  await page.goto(`${state.baseUrl}/projects/${state.largeProjectId}`);
  await expect(page.getByRole('heading', { name: 'Large Batch Review' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Approve all 60' })).toBeVisible();
  await expect(page.getByRole('region', { name: 'What approving does' })).toContainText(/\d+× Add label/u);
  await expect(page.getByRole('region', { name: 'What approving does' })).toContainText('Modify message labels · 60 items');
  await expect(page.locator('.operation-card').first().locator('h3')).toBeVisible();
  for (const unchanged of await page.locator('details.change-kind--none').all()) {
    await unchanged.locator('summary').click();
    for (const box of await unchanged.getByRole('checkbox', { name: 'Reject item' }).all()) await box.check();
  }
  for (const kind of await page.getByRole('checkbox', { name: /^Reject these \d+$/u }).all()) await kind.check();
  await expect(page.getByRole('button', { name: 'Reject all 60' })).toBeVisible();
  await expect(page.getByRole('region', { name: 'What approving does' })).toContainText('Nothing will run.');
  await page.getByRole('button', { name: 'Clear marks' }).click();
  await page.getByRole('checkbox', { name: 'Reject item' }).first().check();
  await page.getByRole('button', { name: 'Approve 59 · reject 1' }).click();
  await expect(page.getByRole('button', { name: 'Confirm: approve 59 · reject 1' })).toBeVisible();
  await expect(page.getByRole('region', { name: /^Confirm these changes/u })).toContainText(/\d+× Add label/u);
  await page.screenshot({ path: shot('large-batch-action-bar'), fullPage: true });

  const loadingPage = await context.newPage();
  await loadingPage.route('**/api/projects', () => new Promise(() => undefined));
  await loadingPage.goto(`${state.baseUrl}/projects`, { waitUntil: 'domcontentloaded' });
  await expect(loadingPage.getByText('Loading requests…')).toBeVisible();
  await loadingPage.screenshot({ path: shot('loading'), fullPage: true });
  await loadingPage.close();

  const emptyPage = await context.newPage();
  await emptyPage.route('**/api/projects', async (route) => {
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, data: [] }) });
  });
  await emptyPage.goto(`${state.baseUrl}/projects`);
  await expect(emptyPage.getByText(/Requests from your agents and devices appear here/u)).toBeVisible();
  await emptyPage.screenshot({ path: shot('empty'), fullPage: true });
  await emptyPage.close();

  const errorPage = await context.newPage();
  await errorPage.route('**/api/projects', async (route) => {
    await route.fulfill({
      status: 500,
      contentType: 'application/json',
      body: JSON.stringify({ ok: false, error: { code: 'internal', message: 'database down' } }),
    });
  });
  await errorPage.goto(`${state.baseUrl}/projects`);
  await expect(errorPage.getByText('database down')).toBeVisible();
  await errorPage.screenshot({ path: shot('error'), fullPage: true });
  await errorPage.close();

  const unreachablePage = await context.newPage();
  await unreachablePage.route('**/api/projects', async (route) => {
    await route.fulfill({
      status: 403,
      contentType: 'application/json',
      body: JSON.stringify({
        ok: false,
        error: { code: 'forbidden', message: 'Owner routes require a loopback peer', details: { reason: 'owner_peer_denied' } },
      }),
    });
  });
  await unreachablePage.goto(`${state.baseUrl}/projects`);
  await expect(unreachablePage.getByRole('heading', { name: 'Owner surface unreachable from this host' })).toBeVisible();
  await unreachablePage.screenshot({ path: shot('owner-surface-unreachable'), fullPage: true });
  await unreachablePage.close();
});
