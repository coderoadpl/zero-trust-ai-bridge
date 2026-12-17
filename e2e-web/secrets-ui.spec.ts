import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { ChildProcess } from 'node:child_process';

import { expect, test, type Page } from '@playwright/test';
import { z } from 'zod';

import { bootServer, ephemeralPort, killServer, run, runZtab } from '../scripts/server-harness.js';

const rootDir = resolve(import.meta.dirname, '..');
const screenshotsDir = resolve(process.env.ZTAB_SCREENSHOT_DIR ?? resolve(rootDir, 'artifacts/screenshots'), 'US-071');
const masterKey = Buffer.alloc(32, 71).toString('base64');
const plantedValue = 'web-planted-value-7f3a9c2e5b1d4086';
const rotatedValue = 'web-rotated-value-0d8e6b4a2c9f1735';
const retiredValue = 'web-retired-value-5c1e9a7b3d2f8460';
const envelopeSchema = z.discriminatedUnion('ok', [
  z.object({ ok: z.literal(true), data: z.unknown() }),
  z.object({ ok: z.literal(false), error: z.looseObject({ code: z.string(), message: z.string() }) }),
]);
const idSchema = z.looseObject({ id: z.uuid() });
const tokenSchema = z.looseObject({ token: z.string().min(1) });
const projectSchema = z.looseObject({
  project: z.looseObject({ id: z.uuid(), status: z.string() }),
  operations: z.looseObject({ id: z.uuid(), status: z.string(), result: z.unknown() }).array(),
});

interface SeededState {
  baseUrl: string;
  ownerToken: string;
  agentToken: string;
}

let dataDir = '';
let server: ChildProcess | null = null;
let state: SeededState;

const request = async (baseUrl: string, method: 'GET' | 'POST', path: string, body: unknown, token: string): Promise<unknown> => {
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

const runOk = async (args: readonly string[], env: NodeJS.ProcessEnv, label: string): Promise<void> => {
  const result = await run([...args], env);
  if (result.code !== 0) throw new Error(`${label} failed with ${String(result.code)}\nstdout: ${result.stdout}\nstderr: ${result.stderr}`);
};

const initialiseOwner = async (baseUrl: string, tokenFile: string): Promise<string> => {
  const result = await runZtab(
    ['--server', baseUrl, 'owner', 'init', '--setup-code-file', join(dataDir, 'owner-setup-code'), '--owner-token-file', tokenFile],
    {},
  );
  if (result.code !== 0) throw new Error(`owner init failed with ${String(result.code)}\nstdout: ${result.stdout}\nstderr: ${result.stderr}`);
  return (await readFile(tokenFile, 'utf8')).trim();
};

const signIn = async (page: Page, path: string): Promise<void> => {
  await page.goto(`${state.baseUrl}${path}`);
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await page.getByLabel('Owner token').fill(state.ownerToken);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('button', { name: 'Sign out', exact: true })).toBeVisible();
};

const browserTraces = async (page: Page): Promise<string> =>
  [
    await page.content(),
    await page.evaluate(() => {
      const values = [...document.querySelectorAll('input, textarea')].map((element) => (element instanceof HTMLInputElement || element instanceof HTMLTextAreaElement ? element.value : ''));
      const stored = [localStorage, sessionStorage].flatMap((storage) => Object.keys(storage).flatMap((key) => [key, storage.getItem(key) ?? '']));
      return [...values, ...stored, document.cookie].join('\n');
    }),
  ].join('\n');

const expectNoValueInBrowser = async (page: Page, values: readonly string[]): Promise<void> => {
  const traces = await browserTraces(page);
  for (const value of values) expect(traces).not.toContain(value);
};

const shot = (name: string): string => join(screenshotsDir, `${name}.png`);

const httpGrant = {
  operationId: 'http.request',
  constraints: {
    pool: { kind: 'exact', value: 'smoke', required: true },
    secret: { kind: 'pattern', regex: '.+', required: true },
    method: { kind: 'one_of', values: ['GET', 'POST'] },
    host: { kind: 'pattern', regex: '.+' },
    path: { kind: 'pattern', regex: '/.*' },
  },
};

test.beforeAll(async () => {
  await mkdir(screenshotsDir, { recursive: true });
  dataDir = await mkdtemp(`${tmpdir()}/ztab-web-secrets-e2e-`);
  await runOk(['adapters/db/migrate.ts'], { ZTAB_DB_DRIVER: 'pglite', ZTAB_DB_PATH: dataDir, ZTAB_MASTER_KEY: masterKey }, 'migrate');
  const port = await ephemeralPort();
  server = await bootServer({ port, dataDir, masterKey, webDistDir: resolve(rootDir, 'dist/web') });
  const baseUrl = `http://127.0.0.1:${String(port)}`;
  const ownerToken = await initialiseOwner(baseUrl, join(dataDir, 'owner-token'));
  const agentToken = tokenSchema.parse(
    await request(baseUrl, 'POST', '/api/credentials', { name: 'echo-approval', executionMode: 'approval', grants: [httpGrant] }, ownerToken),
  ).token;
  state = { baseUrl, ownerToken, agentToken };
});

test.afterAll(async () => {
  if (server !== null) await killServer(server);
  if (dataDir.length > 0) await rm(dataDir, { recursive: true, force: true });
});

test('US-071 secrets list, create form, binding warnings, rotate with grace, rollback, revoke and usage', async ({ page }) => {
  await signIn(page, '/secrets');
  await expect(page.getByRole('heading', { name: 'Secrets', level: 1 })).toBeVisible();

  const poolForm = page.getByRole('form', { name: 'Create pool' });
  await poolForm.getByLabel('Pool name').fill('smoke');
  await poolForm.getByRole('button', { name: 'Create pool' }).click();
  await expect(page.getByRole('button', { name: 'smoke · 0' })).toBeVisible();

  const createForm = page.getByRole('region', { name: 'Create secret' });
  await createForm.getByLabel('Secret name').fill('echo');
  await createForm.getByLabel('Header name').fill('Authorization');
  await createForm.getByLabel('Secret value').fill(plantedValue);
  await expect(createForm.getByLabel('Secret value')).toHaveAttribute('type', 'password');
  await createForm.getByLabel('Hosts').fill('echo.smoke.test');
  await createForm.getByLabel('Description').fill('<b>owner note</b>');
  await page.screenshot({ path: shot('create-form'), fullPage: true });
  await createForm.getByRole('button', { name: 'Store secret' }).click();
  await expect(createForm.getByText('Secret smoke/echo stored.')).toBeVisible();
  await expect(createForm.getByLabel('Secret value')).toHaveValue('');
  await expect(createForm.getByRole('region', { name: 'Stored with warnings' })).toContainText('These agent credentials can use this secret now: echo-approval.');
  await expectNoValueInBrowser(page, [plantedValue]);

  await request(
    state.baseUrl,
    'POST',
    '/api/secrets',
    {
      poolId: idSchema.array().min(1).parse(await request(state.baseUrl, 'GET', '/api/secret-pools', undefined, state.ownerToken))[0]?.id,
      name: 'retired',
      value: retiredValue,
      placement: { kind: 'query', name: 'api_key' },
      hosts: [{ host: 'api.example.com', scheme: 'https' }],
    },
    state.ownerToken,
  );
  await page.reload();
  const echo = page.getByRole('article', { name: 'smoke/echo' });
  await expect(echo).toContainText('<b>owner note</b>');
  await echo.getByRole('button', { name: 'Show details' }).click();
  await expect(echo).toContainText('Authorization: Bearer …');
  await expect(echo).toContainText('https://echo.smoke.test');
  await expect(echo).toContainText('Value v1 · settings v1');
  await expect(page.locator('b', { hasText: 'owner note' })).toHaveCount(0);
  const listedRetired = page.getByRole('article', { name: 'smoke/retired' });
  await listedRetired.getByRole('button', { name: 'Show details' }).click();
  await expect(listedRetired).toContainText('URL query api_key=…');
  await page.screenshot({ path: shot('secrets-list'), fullPage: true });

  await echo.getByRole('tab', { name: 'Settings' }).click();
  const editor = echo.getByRole('form', { name: 'Settings of smoke/echo' });
  await editor.getByLabel('Hosts').fill('echo.smoke.test\napi.example.com');
  await editor.getByLabel('Extra request headers').fill('X-Trace-Id');
  await editor.getByRole('button', { name: 'Review changes' }).click();
  const review = editor.getByRole('region', { name: 'Review before saving' });
  await expect(review).toContainText('Hosts: + https://api.example.com');
  await expect(review).toContainText('echo-approval can now call https://api.example.com with this secret.');
  await page.screenshot({ path: shot('binding-warnings-before-confirm'), fullPage: true });
  await editor.getByRole('button', { name: 'Confirm changes' }).click();
  await expect(editor.getByText('Saved. Settings are now version 2.')).toBeVisible();

  await echo.getByRole('tab', { name: 'Rotate' }).click();
  const rotate = echo.getByRole('form', { name: 'Rotate smoke/echo' });
  await rotate.getByLabel('New value').fill(rotatedValue);
  await rotate.getByLabel('Overlap for this rotation').selectOption('3600');
  await rotate.getByRole('button', { name: 'Rotate' }).click();
  await expect(rotate.getByText('The new value is used from now on; the current value keeps working for 1 h and you can switch back to it until then.')).toBeVisible();
  await rotate.getByRole('button', { name: 'Confirm rotate' }).click();
  await expect(rotate.getByText(/^The new value is current\. The old value still works until/u)).toBeVisible();
  await expect(rotate.getByLabel('New value')).toHaveValue('');
  await expect(rotate.getByText(/The old value still works until .*; you can switch back to it until then\./u)).toBeVisible();
  await expectNoValueInBrowser(page, [plantedValue, rotatedValue]);
  await page.screenshot({ path: shot('rotate-with-grace'), fullPage: true });

  await echo.getByRole('button', { name: 'Roll back' }).click();
  await echo.getByRole('button', { name: 'Confirm roll back' }).click();
  await expect(echo.getByText('Rolled back: the old value is current again.')).toBeVisible();

  const retired = page.getByRole('article', { name: 'smoke/retired' });
  await retired.getByRole('button', { name: 'Revoke secret' }).focus();
  await page.keyboard.down('Enter');
  await expect(retired.getByRole('button', { name: 'Revoke retired' })).toBeFocused();
  await page.keyboard.down('Enter');
  await page.keyboard.down('Enter');
  await page.keyboard.up('Enter');
  await expect(retired.getByRole('region', { name: 'Revoke retired?' })).toBeVisible();
  await expect(page.getByText(/Secret smoke\/retired revoked/u)).toHaveCount(0);
  await retired.getByRole('button', { name: 'Cancel' }).click();
  await retired.getByRole('button', { name: 'Revoke secret' }).click();
  await expect(retired.getByText(/The token stays valid at the provider until you revoke it there\./u)).toBeVisible();
  await expect(retired.getByText(/No device can fetch it again\./u)).toHaveCount(0);
  await page.screenshot({ path: shot('revoke-confirmation'), fullPage: true });
  await expect(retired.getByRole('region', { name: 'Revoke retired?' })).toBeVisible();
  await retired.getByRole('button', { name: 'Revoke retired' }).click();
  await expect(page.getByText(/Secret smoke\/retired revoked; every stored version is destroyed/u)).toBeVisible();
  await expect(page.locator('article[aria-label="smoke/retired"] .status-pill')).toHaveText('Revoked');

  await echo.getByRole('tab', { name: 'Usage' }).click();
  const usage = echo.getByRole('region', { name: 'Usage of smoke/echo' });
  await expect(usage).toContainText('echo-approval · asks you first');
  await expect(usage).toContainText('No call has used this secret yet.');
  await expectNoValueInBrowser(page, [plantedValue, rotatedValue, retiredValue]);
});

test('US-071 credential issuance with an http.request grant and the auto acknowledgement', async ({ page }) => {
  await signIn(page, '/admin');
  await page.getByRole('button', { name: 'Issue credential' }).click();
  await page.getByLabel('Name', { exact: true }).fill('web echo auto');
  await page.getByLabel(/Call a third-party API through a stored secret/u).check();
  await expect(page.getByLabel('Connection', { exact: true })).toBeDisabled();
  await expect(page.getByText('http.request: pool must be constrained, with Required checked.')).toBeVisible();
  await page.getByRole('group', { name: 'Pick pool names' }).getByLabel('smoke').check();
  await page.getByRole('group', { name: 'Pick secret names' }).getByLabel('echo').check();
  for (const [path, kind, value] of [
    ['Method', 'one_of', 'GET'],
    ['Hosts', 'exact', 'echo.smoke.test'],
    ['Path', 'pattern', '/echo.*'],
  ] as const) {
    const row = page.getByRole('group', { name: path, exact: true });
    await row.getByLabel(/^Limit /u).check();
    await row.getByLabel('Rule').selectOption(kind);
    await row.getByLabel('Allowed values').fill(value);
  }
  await page.getByLabel('Mode').selectOption('auto');
  await expect(page.getByText('High-risk auto grants require the acknowledgement checkbox.')).toBeVisible();
  await page.getByLabel(/makes outbound calls without my approval/u).check();
  await page.screenshot({ path: shot('credential-http-request-grant'), fullPage: true });
  await page.getByRole('button', { name: 'Issue credential' }).click();
  await expect(page.getByLabel('One-time secret')).toContainText('This token will not be shown again.');
  const card = page.locator('article.admin-card').filter({ hasText: 'web echo auto' });
  await expect(card).toContainText('Not needed');
  await expect(card).toContainText('Pool: smoke; the agent has to say which one');
  await expect(card).toContainText('Secret: echo; the agent has to say which one');
});

test('US-071 approval of an http.request item with untrusted agent-authored parts', async ({ page }) => {
  const created = projectSchema.parse(await request(state.baseUrl, 'POST', '/api/projects', { name: 'Echo <i>call</i>' }, state.agentToken));
  const projectId = created.project.id;
  await request(
    state.baseUrl,
    'POST',
    `/api/projects/${projectId}/operations`,
    {
      operationId: 'http.request',
      input: {
        pool: 'smoke',
        secret: 'echo',
        method: 'POST',
        host: 'echo.smoke.test',
        path: '/echo',
        query: [['q', '<img src=x onerror=alert(1)>']],
        headers: { accept: 'application/json' },
        body: { kind: 'json', value: { note: '<script>window.injected = true</script>' } },
      },
    },
    state.agentToken,
  );
  await request(state.baseUrl, 'POST', `/api/projects/${projectId}/submit`, undefined, state.agentToken);
  await request(state.baseUrl, 'GET', `/api/projects/${projectId}/preview`, undefined, state.ownerToken);

  await signIn(page, `/projects/${projectId}`);
  await expect(page.getByRole('heading', { name: 'POST echo.smoke.test/echo', level: 1 })).toBeVisible();
  await expect(page.getByText('Echo <i>call</i>')).toBeVisible();
  const card = page.locator('article.operation-card').filter({ hasText: 'smoke/echo' });
  await expect(card.getByText(/^Uses the secret smoke\/echo/u)).toBeVisible();
  await expect(card.getByText(/^Request: POST to echo\.smoke\.test:443 over https$/u)).toBeVisible();
  await expect(card.getByText('Cannot be undone: once this runs, the bridge cannot take it back.')).toBeVisible();
  const untrusted = card.getByLabel('Untrusted agent text');
  await expect(untrusted).toContainText('/echo');
  await expect(untrusted).toContainText('q=<img src=x onerror=alert(1)>');
  await expect(untrusted).toContainText('accept: application/json');
  await expect(untrusted).toContainText('<script>window.injected = true</script>');
  await expect(card.locator('.untrusted').getByText('POST', { exact: true })).toHaveCount(0);
  await expect(card.locator('img')).toHaveCount(0);
  expect(await page.evaluate(() => typeof Reflect.get(window, 'injected'))).toBe('undefined');
  await page.screenshot({ path: shot('approval-http-request'), fullPage: true });

  await page.getByRole('button', { name: 'Approve' }).click();
  await expect(page.getByText('Approval submitted')).toBeVisible();
  let detail = projectSchema.parse(await request(state.baseUrl, 'GET', `/api/projects/${projectId}`, undefined, state.ownerToken));
  for (let attempt = 0; attempt < 120 && detail.project.status !== 'executed'; attempt += 1) {
    await page.waitForTimeout(250);
    detail = projectSchema.parse(await request(state.baseUrl, 'GET', `/api/projects/${projectId}`, undefined, state.ownerToken));
  }
  expect(detail.project.status).toBe('executed');
  expect(JSON.stringify(detail)).toContain('[ztab-secret:smoke/echo]');
  for (const value of [plantedValue, rotatedValue]) expect(JSON.stringify(detail)).not.toContain(value);
  await page.reload();
  await expect(page.locator('.project-heading .status-pill')).toHaveText('Done');
  await expectNoValueInBrowser(page, [plantedValue, rotatedValue, retiredValue]);
});

test('US-071 call log rows stay one compact line at phone width', async ({ page }) => {
  const listedSchema = z.looseObject({ ok: z.literal(true), data: z.looseObject({ id: z.uuid(), secretCall: z.unknown() }).array() });
  await page.route('**/api/projects', async (route) => {
    const response = await route.fetch();
    const listed = listedSchema.parse(await response.json());
    const call = listed.data.find((project) => project.secretCall !== null);
    if (call === undefined) throw new Error('expected the executed http.request project');
    const copies = Array.from({ length: 12 }, (_value, index) => ({
      ...call,
      id: `${call.id.slice(0, 24)}${String(index).padStart(12, '0')}`,
      boundExecutionMode: 'auto',
    }));
    await route.fulfill({ response, json: { ok: true, data: [...listed.data, ...copies] } });
  });
  await signIn(page, '/calls');
  await page.setViewportSize({ width: 390, height: 844 });
  const group = page.getByRole('article', { name: /^smoke\/echo by /u });
  await group.getByRole('button', { name: 'Show calls' }).click();
  const rows = group.locator('.call-row');
  await expect(rows).toHaveCount(12);
  for (const height of await rows.evaluateAll((elements) => elements.map((element) => element.getBoundingClientRect().height))) {
    expect(height).toBeLessThan(64);
  }
  const targets = await rows.evaluateAll((elements) =>
    elements.map((element) => {
      const time = element.querySelector('.call-time')?.getBoundingClientRect();
      const target = element.querySelector('.call-target')?.getBoundingClientRect();
      return { lineHeight: target?.height ?? 0, sameLine: time !== undefined && target !== undefined && Math.abs(time.top + time.height / 2 - (target.top + target.height / 2)) < 4 };
    }),
  );
  for (const target of targets) {
    expect(target.lineHeight).toBeLessThan(30);
    expect(target.sameLine).toBe(true);
  }
  await page.screenshot({ path: shot('call-log-phone-rows'), fullPage: true });
});

test('US-071 call log paths share one column on desktop and a call never scrolls sideways on a phone', async ({ page }) => {
  const callSchema = z.looseObject({ method: z.string().nullable() });
  const listedSchema = z.looseObject({ ok: z.literal(true), data: z.looseObject({ id: z.uuid(), secretCall: callSchema.nullable() }).array() });
  let realCallId = '';
  await page.route('**/api/projects', async (route) => {
    const response = await route.fetch();
    const listed = listedSchema.parse(await response.json());
    const call = listed.data.find((project) => project.secretCall !== null);
    if (call?.secretCall === undefined || call.secretCall === null) throw new Error('expected the executed http.request project');
    realCallId = call.id;
    const secretCall = call.secretCall;
    const copies = ['GET', 'POST', 'DELETE', 'GET'].map((method, index) => ({
      ...call,
      id: `${call.id.slice(0, 24)}${String(index + 50).padStart(12, '0')}`,
      boundExecutionMode: 'auto',
      secretCall: { ...secretCall, method },
    }));
    await route.fulfill({ response, json: { ok: true, data: [...listed.data, ...copies] } });
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await signIn(page, '/calls');
  const group = page.getByRole('article', { name: /^smoke\/echo by /u });
  const showBox = await group.getByRole('button', { name: /^Show calls/u }).boundingBox();
  const showRight = (showBox?.x ?? 0) + (showBox?.width ?? 0);
  await group.getByRole('button', { name: /^Show calls/u }).click();
  const pathEdges = await group.locator('.call-row .call-path').evaluateAll((elements) => elements.map((element) => element.getBoundingClientRect().left));
  expect(pathEdges.length).toBeGreaterThanOrEqual(4);
  for (const edge of pathEdges) expect(Math.abs(edge - (pathEdges[0] ?? 0))).toBeLessThanOrEqual(1);
  const topHide = await group.getByRole('button', { name: 'Hide calls' }).first().boundingBox();
  expect(Math.abs((topHide?.x ?? 0) + (topHide?.width ?? 0) - showRight)).toBeLessThanOrEqual(1);

  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`${state.baseUrl}/calls/${realCallId}`);
  await expect(page.getByRole('group', { name: 'Sent by the bridge' })).toBeVisible();
  const fitted = await page
    .getByRole('group', { name: 'Sent by the bridge' })
    .locator('pre')
    .evaluateAll((elements) => elements.map((element) => element.scrollWidth <= element.clientWidth + 1));
  expect(fitted.length).toBeGreaterThan(0);
  for (const line of fitted) expect(line).toBe(true);
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
});
