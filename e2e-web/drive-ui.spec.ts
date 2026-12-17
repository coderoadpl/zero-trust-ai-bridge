import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { ChildProcess } from 'node:child_process';

import { expect, test, type Page } from '@playwright/test';
import { z } from 'zod';

import { fakeDriveStateFileFor, seedTree } from '../scripts/fake-drive-state.js';
import { bootServer, ephemeralPort, killServer, run, runZtab } from '../scripts/server-harness.js';

const rootDir = resolve(import.meta.dirname, '..');
const screenshotsDir = resolve(process.env.ZTAB_SCREENSHOT_DIR ?? resolve(rootDir, 'artifacts/screenshots'), 'US-052');
const mobileScreenshotsDir = resolve(process.env.ZTAB_SCREENSHOT_DIR ?? resolve(rootDir, 'artifacts/screenshots'), 'system-audit-2');
const masterKey = Buffer.alloc(32, 52).toString('base64');
const connectionSeedSchema = z.object({ connectionId: z.uuid() });
const credentialIssueSchema = z.looseObject({ token: z.string().min(1) });
const projectDetailSchema = z.looseObject({
  project: z.looseObject({ id: z.uuid(), status: z.string(), projectHash: z.string().nullable() }),
  operations: z.looseObject({ id: z.uuid(), operationId: z.string(), preview: z.unknown().nullable().optional() }).array(),
});
const envelopeSchema = z.discriminatedUnion('ok', [
  z.object({ ok: z.literal(true), data: z.unknown() }),
  z.object({ ok: z.literal(false), error: z.looseObject({ code: z.string(), message: z.string() }) }),
]);

interface SeededState {
  baseUrl: string;
  projectId: string;
  ownerToken: string;
}

let dataDir = '';
let server: ChildProcess | null = null;
let state: SeededState;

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

const seedDriveProject = async (baseUrl: string, connectionId: string, ownerToken: string): Promise<string> => {
  const issued = credentialIssueSchema.parse(
    await request(baseUrl, 'POST', '/api/credentials', {
      name: 'drive web reviewer',
      connectionId,
      executionMode: 'approval',
      grants: [
        {
          operationId: 'drive.files.create',
          constraints: {
            parentId: { kind: 'within', roots: ['agents'], allowShared: false, required: true },
            name: { kind: 'pattern', regex: '.+' },
            mimeType: { kind: 'exact', value: 'text/markdown' },
            convertTo: { kind: 'exact', value: 'document' },
          },
        },
        { operationId: 'drive.files.updateContent', constraints: { fileId: { kind: 'within', roots: ['agents'], allowShared: false } } },
        {
          operationId: 'drive.files.copy',
          constraints: {
            fileId: { kind: 'within', roots: ['agents'], allowShared: false },
            parentId: { kind: 'within', roots: ['agents'], allowShared: false, required: true },
            name: { kind: 'pattern', regex: '.+' },
          },
        },
        {
          operationId: 'drive.files.move',
          constraints: {
            fileId: { kind: 'within', roots: ['agents'], allowShared: false },
            newParentId: { kind: 'within', roots: ['agents'], allowShared: false },
          },
        },
        {
          operationId: 'drive.files.replaceDocContent',
          constraints: {
            fileId: { kind: 'within', roots: ['agents'], allowShared: false },
            sourceMimeType: { kind: 'exact', value: 'text/markdown' },
          },
        },
      ],
    }, ownerToken),
  );
  const created = projectDetailSchema.parse(await request(baseUrl, 'POST', '/api/projects', { name: 'Drive UI Review' }, issued.token));
  const longContent = `# Browser Drive Preview\n\n${'safe text '.repeat(2600)}`;
  await request(
    baseUrl,
    'POST',
    `/api/projects/${created.project.id}/operations`,
    {
      items: [
        {
          operationId: 'drive.files.create',
          input: { parentId: 'shared', name: 'shared-preview.md', mimeType: 'text/markdown', content: longContent, convertTo: 'document' },
        },
        { operationId: 'drive.files.updateContent', input: { fileId: 'report-md', content: '# Report\n\nUpdated from the browser test.\n' } },
        { operationId: 'drive.files.move', input: { fileId: 'draft-x', newParentId: 'reports' } },
        { operationId: 'drive.files.copy', input: { fileId: 'report-md', parentId: 'shared', name: 'harmless.md' } },
        {
          operationId: 'drive.files.replaceDocContent',
          input: { fileId: 'native-doc', sourceMimeType: 'text/markdown', content: '# Replacement\n\nCannot be undone.\n' },
        },
      ],
    },
    issued.token,
  );
  projectDetailSchema.parse(await request(baseUrl, 'POST', `/api/projects/${created.project.id}/submit`, undefined, issued.token));
  projectDetailSchema.parse(await request(baseUrl, 'GET', `/api/projects/${created.project.id}/preview`, undefined, ownerToken));
  return created.project.id;
};

test.beforeAll(async () => {
  await mkdir(screenshotsDir, { recursive: true });
  await mkdir(mobileScreenshotsDir, { recursive: true });
  dataDir = await mkdtemp(`${tmpdir()}/ztab-web-drive-e2e-`);
  const driveStateFile = join(dataDir, 'drive-state.json');
  const env = {
    ZTAB_DB_DRIVER: 'pglite',
    ZTAB_DB_PATH: dataDir,
    ZTAB_MASTER_KEY: masterKey,
    ZTAB_GMAIL_ADAPTER: 'fake',
    ZTAB_DRIVE_ADAPTER: 'fake',
    ZTAB_FAKE_DRIVE_STATE_FILE: driveStateFile,
    WEB_DIST_DIR: resolve(rootDir, 'dist/web'),
  };
  await runOk(['adapters/db/migrate.ts'], env, 'migrate');
  const connectionId = await seedConnection(env);
  await seedTree(fakeDriveStateFileFor(driveStateFile, connectionId));
  const port = await ephemeralPort();
  server = await bootServer({
    port,
    dataDir,
    masterKey,
    webDistDir: resolve(rootDir, 'dist/web'),
    fakeDriveStateFile: driveStateFile,
  });
  const baseUrl = `http://127.0.0.1:${String(port)}`;
  const ownerToken = await initialiseOwner(baseUrl, join(dataDir, 'owner-token'));
  state = { baseUrl, projectId: await seedDriveProject(baseUrl, connectionId, ownerToken), ownerToken };
});

test.afterAll(async () => {
  if (server !== null) await killServer(server);
  if (dataDir.length > 0) await rm(dataDir, { recursive: true, force: true });
});

const shot = (name: string): string => join(screenshotsDir, `${name}.png`);

test('US-052 Drive approval and credential UI', async ({ page }) => {
  await signIn(page, state.baseUrl, state.ownerToken);
  await page.goto(`${state.baseUrl}/projects/${state.projectId}`);
  await expect(page.getByRole('heading', { name: 'Drive UI Review' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Create Drive file', level: 2 })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Update Drive file content', level: 2 })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Move Drive file', level: 2 })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Replace Google Doc content', level: 2 })).toBeVisible();
  const copyCard = page.locator('section.operation-group', { has: page.getByRole('heading', { name: 'Copy Drive file', level: 2 }) });
  await expect(copyCard.getByText('Copy from:')).toBeVisible();
  await expect(copyCard.getByRole('heading', { name: 'report.md' })).toBeVisible();
  await expect(copyCard.getByText('Copy into:')).toBeVisible();
  await expect(copyCard.getByText(/The copy becomes visible to everyone the destination folder is shared with/u)).toBeVisible();
  const moveCard = page.locator('section.operation-group', { has: page.getByRole('heading', { name: 'Move Drive file', level: 2 }) });
  await expect(moveCard.getByText('To:', { exact: true })).toBeVisible();
  await expect(moveCard.getByText('My Drive/Agents/Reports', { exact: true })).toBeVisible();
  await expect(page.getByText('From Drive').first()).toBeVisible();
  await expect(page.getByText('agents').first()).toBeVisible();
  await expect(page.locator('.warning-badge').first()).toBeVisible();
  await expect(page.getByText('Cannot be undone: once this runs, the bridge cannot take it back.').first()).toBeVisible();
  await expect(page.locator('img')).toHaveCount(0);
  await page.screenshot({ path: shot('drive-detail-page'), fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(copyCard.getByText('Copy from:')).toBeVisible();
  await page.screenshot({ path: join(mobileScreenshotsDir, 'drive-approval-detail.png'), fullPage: true });
  await page.setViewportSize({ width: 1366, height: 900 });

  await expect(page.getByLabel('Untrusted agent text').filter({ hasText: '[truncated: showing' })).toBeVisible();
  await page.screenshot({ path: shot('truncated-content-block'), fullPage: true });

  await page.goto(`${state.baseUrl}/admin`);
  await expect(page.getByRole('heading', { name: 'Credentials', level: 1 })).toBeVisible();
  await expect(page.getByText(/^Access: /u).first()).toBeVisible();
  await page.getByRole('button', { name: 'Issue credential' }).click();
  await page.getByLabel('Name', { exact: true }).fill('drive form credential');
  await page.getByLabel(/Create Drive file/u).check();
  await page.getByLabel(/^Limit /u).first().check();
  await page.getByLabel('Root ids').fill('agents');
  await page.getByLabel('Agent must include it').first().check();
  await page.getByLabel(/Allow shared folders/u).check();
  await expect(page.getByText(/cannot un-disclose/u)).toBeVisible();
  await expect(page.getByText(/Whole Drive/u)).toBeVisible();
  await page.screenshot({ path: shot('credential-form-with-within-constraint'), fullPage: true });
});
