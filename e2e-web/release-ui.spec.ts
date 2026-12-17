import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { ChildProcess } from 'node:child_process';

import { expect, test, type Page } from '@playwright/test';
import { z } from 'zod';

import { bootServer, ephemeralPort, killServer, run, runZtab } from '../scripts/server-harness.js';

const rootDir = resolve(import.meta.dirname, '..');
const screenshotsDir = resolve(process.env.ZTAB_SCREENSHOT_DIR ?? resolve(rootDir, 'artifacts/screenshots'), 'US-078');
const masterKey = Buffer.alloc(32, 78).toString('base64');
const kubeValue = 'web-release-kube-value-3e9b7c1a5d2f4086';
const githubValue = 'web-release-github-value-8a2d6f0c4e1b9357';
const envelopeSchema = z.discriminatedUnion('ok', [
  z.object({ ok: z.literal(true), data: z.unknown() }),
  z.object({ ok: z.literal(false), error: z.looseObject({ code: z.string(), message: z.string() }) }),
]);
const idSchema = z.looseObject({ id: z.uuid() });
const credentialSchema = z.looseObject({ credential: idSchema, token: z.string().min(1) });
const profileSchema = z.looseObject({ id: z.uuid(), name: z.string() });
const releaseSchema = z.looseObject({ id: z.uuid(), status: z.string(), bindingHash: z.string(), decidedBy: z.string().nullable() });
const collectSchema = z.looseObject({ value: z.looseObject({ kind: z.literal('token'), value: z.string() }) });

interface SeededState {
  baseUrl: string;
  ownerToken: string;
  deviceToken: string;
  deviceId: string;
}

let dataDir = '';
let server: ChildProcess | null = null;
let state: SeededState;

const request = async (method: 'GET' | 'POST' | 'PUT' | 'PATCH', path: string, body: unknown, token: string): Promise<unknown> => {
  const headers: Record<string, string> = { authorization: `Bearer ${token}` };
  const init: RequestInit = { method, headers };
  if (body !== undefined) {
    headers['content-type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const response = await fetch(`${state.baseUrl}${path}`, init);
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
      const values = [...document.querySelectorAll('input, textarea, select')].map((element) =>
        element instanceof HTMLInputElement || element instanceof HTMLTextAreaElement || element instanceof HTMLSelectElement ? element.value : '',
      );
      const stored = [localStorage, sessionStorage].flatMap((storage) => Object.keys(storage).flatMap((key) => [key, storage.getItem(key) ?? '']));
      return [...values, ...stored, document.cookie].join('\n');
    }),
  ].join('\n');

const shot = (name: string): string => join(screenshotsDir, `${name}.png`);

const deviceClaim = (subcommand: 'run' | 'exec-credential', freeArgs: string[] = []) => ({
  freeArgs,
  hostname: '<script>window.injected = true</script>',
  cwd: '/home/<i>agent</i>',
  cliVersion: '0.1.0',
  subcommand,
});

const deviceRequest = async (profile: string, claim: ReturnType<typeof deviceClaim>) =>
  releaseSchema.parse(await request('POST', '/api/releases', { profile, claim }, state.deviceToken));

const deviceCollect = async (releaseId: string): Promise<string> =>
  collectSchema.parse(await request('POST', `/api/releases/${releaseId}/collect`, undefined, state.deviceToken)).value.value;

test.beforeAll(async () => {
  await mkdir(screenshotsDir, { recursive: true });
  dataDir = await mkdtemp(`${tmpdir()}/ztab-web-release-e2e-`);
  await runOk(['adapters/db/migrate.ts'], { ZTAB_DB_DRIVER: 'pglite', ZTAB_DB_PATH: dataDir, ZTAB_MASTER_KEY: masterKey }, 'migrate');
  const port = await ephemeralPort();
  server = await bootServer({ port, dataDir, masterKey, webDistDir: resolve(rootDir, 'dist/web'), releaseEnabled: true });
  const baseUrl = `http://127.0.0.1:${String(port)}`;
  const ownerToken = await initialiseOwner(baseUrl, join(dataDir, 'owner-token'));
  state = { baseUrl, ownerToken, deviceToken: '', deviceId: '' };
  const pool = idSchema.parse(await request('POST', '/api/secret-pools', { name: 'fleet-test' }, ownerToken));
  for (const [name, value, host] of [
    ['kube-agent', kubeValue, 'kube.example.com'],
    ['github-agent', githubValue, 'api.github.com'],
  ] as const) {
    await request(
      'POST',
      '/api/secrets',
      { poolId: pool.id, name, value, placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' }, hosts: [{ host, scheme: 'https' }] },
      ownerToken,
    );
  }
  const device = credentialSchema.parse(await request('POST', '/api/credentials', { name: 'node-exec', executionMode: 'approval', grants: [] }, ownerToken));
  state = { ...state, deviceToken: device.token, deviceId: device.credential.id };
});

test.afterAll(async () => {
  if (server !== null) await killServer(server);
  if (dataDir.length > 0) await rm(dataDir, { recursive: true, force: true });
});

test('US-078 release mode, profile forms, waiting releases with trusted and untrusted lanes, approve with a lease, reject and end lease', async ({ page }) => {
  const received: string[] = [];
  page.on('response', (response) => {
    void response
      .text()
      .then((body) => {
        received.push(body);
      })
      .catch(() => undefined);
  });
  await signIn(page, '/secrets');

  const kube = page.getByRole('article', { name: 'fleet-test/kube-agent' });
  await expect(kube.locator('.secret-tags')).toContainText('Devices: off');
  await kube.getByRole('button', { name: 'Show details' }).click();
  await kube.getByRole('tab', { name: 'Devices' }).click();
  const modeForm = kube.getByRole('form', { name: 'Release mode of fleet-test/kube-agent' });
  await expect(modeForm.getByRole('button', { name: 'Review release mode' })).toHaveCount(0);
  await modeForm.getByRole('radio', { name: /^Lease/u }).check();
  await modeForm.getByRole('button', { name: 'Review release mode' }).click();
  await expect(modeForm.getByRole('region', { name: 'Before you confirm the release mode' })).toContainText('No device holds a grant for this secret yet.');
  await page.screenshot({ path: shot('secret-release-mode'), fullPage: true });
  await modeForm.getByRole('button', { name: 'Confirm release mode' }).click();
  await expect(modeForm.getByRole('region', { name: 'Lease is on.' })).toBeFocused();
  await expect(kube.locator('.secret-tags')).toContainText('Devices: ask or lease');
  const github = page.getByRole('article', { name: 'fleet-test/github-agent' });
  await github.getByRole('button', { name: 'Show details' }).click();
  await github.getByRole('tab', { name: 'Devices' }).click();
  await github.getByRole('form', { name: 'Release mode of fleet-test/github-agent' }).getByRole('radio', { name: /^Ask every time/u }).check();
  await github.getByRole('button', { name: 'Review release mode' }).click();
  await github.getByRole('button', { name: 'Confirm release mode' }).click();
  await expect(github.locator('.secret-tags')).toContainText('Devices: ask');

  await page.getByRole('link', { name: 'Releases', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Releases', level: 1 })).toBeVisible();
  const create = page.getByRole('form', { name: 'Create release profile' });
  await create.getByLabel('Profile name').fill('gh-fleet');
  await create.getByLabel('Secret', { exact: true }).selectOption({ label: 'fleet-test/github-agent' });
  await create.getByLabel('Variable name').fill('GH_TOKEN');
  await create.getByLabel('Executable').fill('/usr/bin/gh');
  await create.getByLabel('Extra arguments').selectOption('any');
  await create.getByLabel('Description').fill('<b>gh</b> on the fleet');
  await create.getByRole('button', { name: 'Review profile' }).click();
  await expect(create.getByRole('region', { name: 'Warnings before you confirm' })).toContainText('it can run the command with any extra arguments');
  await page.screenshot({ path: shot('profile-form'), fullPage: true });
  await create.getByRole('button', { name: 'Confirm profile' }).click();
  await expect(create.getByText(/^Profile gh-fleet saved\./u)).toBeVisible();
  await expect(create.getByRole('link', { name: 'allow a device on Secrets' })).toBeVisible();
  await create.getByLabel('Profile name').fill('kube-test-1');
  await create.getByLabel('Secret', { exact: true }).selectOption({ label: 'fleet-test/kube-agent' });
  await create.getByLabel('Target', { exact: true }).selectOption('kubectl_exec_credential');
  await create.getByLabel('Credential expiry').fill('10m');
  await create.getByRole('button', { name: 'Review profile' }).click();
  await expect(create.getByText('Nothing to warn about in this profile.')).toBeVisible();
  await create.getByRole('button', { name: 'Confirm profile' }).click();
  await expect(create.getByText(/^Profile kube-test-1 saved\./u)).toBeVisible();
  await expect(page.getByRole('article', { name: 'Profile gh-fleet' })).toContainText('<b>gh</b> on the fleet');
  await expect(page.locator('b', { hasText: 'gh' })).toHaveCount(0);

  const profiles = profileSchema.array().parse(await request('GET', '/api/release-profiles', undefined, state.ownerToken));
  const profileId = (name: string): string => profiles.find((profile) => profile.name === name)?.id ?? '';
  await request('PUT', `/api/release-profiles/${profileId('gh-fleet')}/grants/${state.deviceId}`, { mode: 'approval' }, state.ownerToken);
  await request('PUT', `/api/release-profiles/${profileId('kube-test-1')}/grants/${state.deviceId}`, { mode: 'lease', leaseSeconds: 3600 }, state.ownerToken);
  const ghRelease = await deviceRequest('gh-fleet', deviceClaim('run', ['issue', 'list', '<img src=x onerror=alert(1)>']));
  const kubeRelease = await deviceRequest('kube-test-1', deviceClaim('exec-credential'));
  expect([ghRelease.status, kubeRelease.status]).toEqual(['pending', 'pending']);

  await page.getByRole('link', { name: 'Zero Trust AI Bridge' }).click();
  await expect(page.getByRole('link', { name: 'Releases 2 waiting' })).toBeVisible();
  const besideProjects = page.getByRole('region', { name: 'Releases waiting for approval' });
  await expect(besideProjects.getByRole('listitem', { name: 'Release kube-test-1 for node-exec' })).toBeVisible();
  const ghRow = besideProjects.getByRole('listitem', { name: 'Release gh-fleet for node-exec' });
  await expect(ghRow.getByRole('button', { name: 'Details' })).toBeVisible();
  await expect(ghRow.getByRole('button', { name: /^Approve/u })).toHaveCount(0);
  await page.getByRole('link', { name: 'Releases 2 waiting' }).click();
  const queue = page.getByRole('region', { name: 'Releases waiting for approval' });
  await expect(queue.getByRole('note', { name: 'Release banner' }).locator('.desktop-only')).toHaveText('Approving gives the device the secret value. It cannot be taken back.');
  const ghCard = queue.getByRole('article', { name: 'Release gh-fleet for node-exec' });
  const trusted = ghCard.getByRole('region', { name: 'Trusted labels' });
  for (const [label, value] of [
    ['Device', 'node-exec'],
    ['Profile', 'gh-fleet'],
    ['Secret', 'github-agent'],
    ['Value goes into', 'the environment variable GH_TOKEN'],
  ] as const) {
    await expect(trusted.locator('dt', { hasText: label }).locator('+ dd')).toHaveText(value);
  }
  await expect(trusted.locator('dt', { hasText: 'Command' }).locator('+ dd')).toHaveText('/usr/bin/gh');
  await expect(trusted.locator('dt', { hasText: 'Release mode' }).locator('+ dd')).toHaveText('asks you every time');
  await expect(trusted.locator('dt')).toHaveText(['Device', 'Profile', 'Secret', 'Value goes into', 'Command', 'Release mode']);
  await expect(trusted.locator('[data-untrusted="true"]')).toHaveCount(0);
  await expect(trusted).not.toContainText('issue list');
  const deviceArgs = ghCard.getByRole('region', { name: 'Arguments added by the device' });
  await expect(deviceArgs).toHaveText('Added by the device: issue list <img src=x onerror=alert(1)>');
  const trustedBox = await trusted.boundingBox();
  const deviceArgsLabelBox = await deviceArgs.locator('.device-args-label').boundingBox();
  const firstDeviceArgBox = await deviceArgs.locator('.untrusted-args .arg-chip').first().boundingBox();
  const rejectBox = await ghCard.getByRole('button', { name: 'Reject', exact: true }).boundingBox();
  expect(trustedBox !== null && deviceArgsLabelBox !== null && deviceArgsLabelBox.y >= trustedBox.y + trustedBox.height).toBe(true);
  expect(deviceArgsLabelBox !== null && rejectBox !== null && rejectBox.y > deviceArgsLabelBox.y).toBe(true);
  expect(deviceArgsLabelBox !== null && firstDeviceArgBox !== null && (firstDeviceArgBox.x > deviceArgsLabelBox.x || firstDeviceArgBox.y > deviceArgsLabelBox.y)).toBe(true);
  const untrusted = ghCard.getByLabel('Untrusted device claims');
  await expect(untrusted).toContainText('<script>window.injected = true</script>');
  await expect(untrusted).toContainText('/home/<i>agent</i>');
  await expect(untrusted).toContainText('0.1.0 · run');
  await expect(page.locator('img')).toHaveCount(0);
  await expect(page.locator('i', { hasText: 'agent' })).toHaveCount(0);
  expect(await page.evaluate(() => typeof Reflect.get(window, 'injected'))).toBe('undefined');
  const kubeCard = queue.getByRole('article', { name: 'Release kube-test-1 for node-exec' });
  await expect(kubeCard.getByRole('button', { name: 'Approve for 1h' })).toBeVisible();
  const information = ghCard.locator('section[aria-label="Not part of the approval"]');
  await expect(information.locator('dt', { hasText: 'Pool' }).locator('+ dd')).toHaveText('fleet-test');
  await expect(information.locator('dt', { hasText: 'Secret version' }).locator('+ dd')).toHaveText('version 1 now; the device gets the version current when it picks the value up');
  await expect(kubeCard.getByRole('checkbox', { name: 'Let this device get this secret again without asking for 1h' })).toBeChecked();
  await expect(queue.locator('.count')).toHaveText('2 to decide');
  await page.screenshot({ path: shot('pending-release'), fullPage: true });

  await ghCard.getByRole('button', { name: 'Reject', exact: true }).click();
  await expect(queue.getByText('Request from node-exec for gh-fleet rejected.')).toBeVisible();
  await expect(page.getByRole('link', { name: 'Releases 1 waiting' })).toBeVisible();
  const renderedHash = (await kubeCard.locator('dt', { hasText: 'Binding hash' }).locator('+ dd').textContent()) ?? '';
  expect(renderedHash).toBe(kubeRelease.bindingHash);
  const approval = page.waitForRequest((sent) => sent.method() === 'POST' && sent.url().endsWith(`/api/releases/${kubeRelease.id}/approve`));
  await kubeCard.getByRole('button', { name: 'Approve for 1h' }).click();
  expect((await approval).postDataJSON()).toEqual({ expectedReleaseHash: renderedHash, openLease: true });
  await expect(queue.getByText(/It can get it again without asking until/u)).toBeVisible();
  await expect(page.getByRole('link', { name: 'Releases', exact: true })).toBeVisible();
  await expect(queue.getByText('No device is waiting for a secret.')).toBeVisible();

  expect(await deviceCollect(kubeRelease.id)).toBe(kubeValue);
  const leased = await deviceRequest('kube-test-1', deviceClaim('exec-credential'));
  expect([leased.status, leased.decidedBy]).toEqual(['approved', 'lease']);
  expect(await deviceCollect(leased.id)).toBe(kubeValue);

  await page.getByRole('article', { name: 'Profile kube-test-1' }).getByRole('link', { name: /devices? on Secrets$/u }).click();
  await expect(kube.getByRole('tab', { name: 'Devices' })).toHaveAttribute('aria-selected', 'true');
  const kubeGrants = kube.getByRole('table', { name: 'Grants of kube-test-1' });
  await expect(kubeGrants).toContainText('node-exec');
  await expect(kubeGrants).toContainText('until');
  await expect(kube.getByText(/^On a device until/u)).toBeVisible();
  await expect(page.getByRole('region', { name: 'Secret list' }).locator('.heading-line')).toContainText('1 on a device now');
  const history = kube.getByRole('table', { name: 'Recent requests' });
  await expect(history.getByRole('row')).toHaveCount(3);
  await expect(history).toContainText('You allowed it and started a lease');
  await expect(history).toContainText('Allowed by your lease');
  await page.screenshot({ path: shot('active-lease'), fullPage: true });
  await kubeGrants.getByRole('button', { name: 'End lease' }).click();
  await expect(kube.getByText('Lease of node-exec on kube-test-1 ended.')).toBeVisible();
  await expect(kubeGrants).toContainText('no live lease');
  await expect(kube.getByText(/^On a device until/u)).toHaveCount(0);
  const afterLease = await deviceRequest('kube-test-1', deviceClaim('exec-credential'));
  expect(afterLease.status).toBe('pending');

  await page.reload();
  await expect(page.getByRole('link', { name: 'Releases 1 waiting' })).toBeVisible();
  const traces = [await browserTraces(page), ...received].join('\n');
  expect(received.length).toBeGreaterThan(10);
  for (const value of [kubeValue, githubValue]) expect(traces).not.toContain(value);

  const longArgument = 'a1b2c3d4'.repeat(9);
  expect((await deviceRequest('gh-fleet', deviceClaim('run', [longArgument]))).status).toBe('pending');
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`${state.baseUrl}/releases`);
  const wideCard = page.getByRole('region', { name: 'Releases waiting for approval' }).getByRole('article', { name: 'Release gh-fleet for node-exec' });
  await expect(wideCard.getByText(longArgument, { exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
});
