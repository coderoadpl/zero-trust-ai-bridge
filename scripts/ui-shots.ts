import { execFileSync, type ChildProcess } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { chromium, type APIResponse, type Browser, type BrowserContext, type Page, type Route } from '@playwright/test';
import { z } from 'zod';

import { createApiClient } from '#core/client/index.js';
import type { CredentialIssueInput, ProjectOperationItemInput, ReleaseProfileCreateInput, ReleaseRequestInput } from '#core/contract/index.js';
import type { AppError, Result } from '#core/domain/index.js';

import { bootServer, ephemeralPort, killServer, run, runPnpm, runZtab, sansFontConfig } from './server-harness.js';

const rootDir = join(dirname(fileURLToPath(import.meta.url)), '..');
const webDistDir = resolve(rootDir, 'dist/web');
const masterKey = Buffer.alloc(32, 91).toString('base64');
const fixedNow = Date.parse('2026-11-20T10:30:00.000Z');
const isoTimestamp = /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z/gu;

type Client = ReturnType<typeof createApiClient>;

interface Viewport {
  name: 'desktop' | 'phone';
  width: number;
  height: number;
}

const viewports: readonly Viewport[] = [
  { name: 'desktop', width: 1440, height: 900 },
  { name: 'phone', width: 390, height: 844 },
];

interface ScreenMeta {
  key: string;
  title: string;
  purpose: string;
}

const screens: readonly ScreenMeta[] = [
  { key: 'sign-in', title: 'Sign in', purpose: 'The owner proves who he is with the owner token before anything else shows.' },
  { key: 'approval-queue', title: 'Waiting for your decision', purpose: 'The owner sees what agents and devices wait for and picks the next thing to decide.' },
  { key: 'project-review', title: 'Project awaiting approval', purpose: 'The owner reads what a project would change and approves it, rejects it or rejects single items.' },
  { key: 'project-outcomes', title: 'Decided projects', purpose: 'The owner checks what an approved, failed, rejected or undone project did and undoes it where the bridge can.' },
  { key: 'call-log', title: 'Call log', purpose: 'The owner sees which calls agents made through his secrets without waiting for him, and opens one when something looks off.' },
  { key: 'secrets', title: 'Secrets and pools', purpose: 'The owner stores a secret, organises pools and sees which secrets exist and how they are bound.' },
  { key: 'secret-settings', title: 'Secret binding, rotation and usage', purpose: 'The owner changes where a secret may be sent, rotates it and checks which calls used it.' },
  { key: 'secret-release', title: 'Secret release and revocation', purpose: 'The owner decides whether devices may receive a secret, sees live leases and recent releases, and revokes a secret.' },
  { key: 'releases', title: 'Releases', purpose: 'The owner approves or rejects a device asking for a secret value and sees which devices may ask for which profile.' },
  { key: 'release-profiles', title: 'Release profiles', purpose: 'The owner creates and edits the command profiles that let a device ask for a secret value.' },
  { key: 'admin-credentials', title: 'Agent credentials', purpose: 'The owner issues and revokes the credentials agents and devices use, and sees what each may do.' },
  { key: 'admin-sessions', title: 'Owner sessions', purpose: 'The owner sees where he is signed in, signs out everywhere and notices when his own session is about to end.' },
];

type LiveIndicator = 'live' | 'polling';

interface ShotRecord {
  state: string;
  description: string;
  files: string[];
}

const envelopeSchema = z.looseObject({ ok: z.literal(true), data: z.looseObject({}) });
const connectionSeedSchema = z.object({ connectionId: z.uuid() });
const sessionsEnvelopeSchema = z.looseObject({
  ok: z.literal(true),
  data: z.looseObject({ sessions: z.array(z.looseObject({ current: z.boolean(), idleExpiresAt: z.string(), absoluteExpiresAt: z.string() })) }),
});
const savedSecretSchema = z.looseObject({ ok: z.literal(true), data: z.looseObject({ secret: z.looseObject({}) }) });
const secretListSchema = z.looseObject({ ok: z.literal(true), data: z.array(z.looseObject({ name: z.string() })) });
const releaseDetailEnvelopeSchema = z.looseObject({
  ok: z.literal(true),
  data: z.looseObject({ release: z.looseObject({ id: z.string() }), grant: z.looseObject({}).nullable() }),
});
const releaseListEnvelopeSchema = z.looseObject({ ok: z.literal(true), data: z.array(z.looseObject({ id: z.string() })) });
const profileListEnvelopeSchema = z.looseObject({
  ok: z.literal(true),
  data: z.array(z.looseObject({ name: z.string(), grants: z.array(z.looseObject({})) })),
});

const argValue = (name: string): string | undefined => {
  const index = process.argv.indexOf(name);
  return index === -1 ? undefined : process.argv[index + 1];
};

const unwrap = <T>(label: string, result: Result<T, AppError>): T => {
  if (!result.ok) throw new Error(`${label}: ${result.error.code}: ${result.error.message} ${JSON.stringify(result.error.details ?? null)}`);
  return result.value;
};

const runOk = async (label: string, started: Promise<{ code: number; stdout: string; stderr: string }>): Promise<string> => {
  const result = await started;
  if (result.code !== 0) throw new Error(`${label} failed with ${String(result.code)}\nstdout: ${result.stdout}\nstderr: ${result.stderr}`);
  return result.stdout;
};

const delay = (ms: number): Promise<void> =>
  new Promise((resolveDelay) => {
    setTimeout(resolveDelay, ms);
  });

const clientFor = (baseUrl: string, token: string): Client => createApiClient({ baseUrl, headers: () => ({ authorization: `Bearer ${token}` }) });

const shiftWindowMs = 40 * 86_400_000;

const shiftedTime = (iso: string): string => {
  const offset = Date.parse(iso) - Date.now();
  // why: fixture dates of the fake providers are absolute and already deterministic; only the times this run creates move with the wall clock
  if (Math.abs(offset) > shiftWindowMs) return iso;
  return new Date(fixedNow + Math.round(offset / 60_000) * 60_000).toISOString();
};

const fetchGet = async (route: Route): Promise<APIResponse> => {
  try {
    return await route.fetch();
  } catch (error) {
    // why: Playwright may reuse a keep-alive socket the server is closing at that moment; a GET is safe to send again
    if (!(error instanceof Error) || !error.message.includes('ECONNRESET')) throw error;
    return route.fetch();
  }
};

const shiftTimes = async (route: Route): Promise<void> => {
  // why: the owner event stream never ends, so fetching it whole here would hold it back from the page for good
  if (route.request().method() !== 'GET' || new URL(route.request().url()).pathname.endsWith('/api/owner/events')) {
    await route.fallback();
    return;
  }
  const response = await fetchGet(route);
  const body = (await response.text()).replace(isoTimestamp, shiftedTime);
  await route.fulfill({ response, body });
};

const topBarCounts = (page: Page): Promise<string> =>
  page.evaluate(() => [...document.querySelectorAll('.live-waiting, .nav-count')].map((element) => element.textContent).join('|'));

const settleTopBar = async (page: Page): Promise<void> => {
  await page.locator('.live-waiting').waitFor({ state: 'attached' });
  let previous = await topBarCounts(page);
  for (let stable = 0; stable < 3; ) {
    await delay(300);
    const current = await topBarCounts(page);
    stable = current === previous ? stable + 1 : 0;
    previous = current;
  }
};

class ShotBook {
  private readonly records = new Map<string, ShotRecord[]>();

  constructor(private readonly outDir: string) {}

  async shoot(
    contexts: ReadonlyMap<Viewport['name'], BrowserContext>,
    key: string,
    state: string,
    description: string,
    open: (page: Page) => Promise<void>,
    indicator: LiveIndicator = 'live',
  ): Promise<void> {
    const files: string[] = [];
    for (const viewport of viewports) {
      const context = contexts.get(viewport.name);
      if (context === undefined) throw new Error(`No ${viewport.name} context`);
      const page = await context.newPage();
      page.setDefaultTimeout(20_000);
      try {
        await open(page);
        if ((await page.locator('.topbar').count()) > 0) {
          await page.locator(`.live-indicator--${indicator}`).waitFor();
          await settleTopBar(page);
        }
        await page.waitForFunction(() => document.querySelectorAll('.notice.loading').length === 0);
        await page.evaluate(() => document.fonts.ready.then(() => true));
        // why: a full-page capture paints sticky bars at the current scroll offset, so a scrolled page shows the top bar twice
        await page.evaluate(() => {
          window.scrollTo(0, 0);
        });
        const file = join(this.outDir, `${key}--${state}--${viewport.name}.png`);
        await page.screenshot({ path: file, fullPage: true, animations: 'disabled', caret: 'hide' });
        files.push(file);
      } catch (cause) {
        throw new Error(`${key}/${state} at ${viewport.name}: ${cause instanceof Error ? cause.message : String(cause)}`);
      } finally {
        await page.close();
      }
    }
    this.records.set(key, [...(this.records.get(key) ?? []), { state, description, files }]);
    process.stdout.write(`shot ${key}/${state}\n`);
  }

  manifest(commit: string) {
    return {
      commit,
      screens: screens.map((screen) => {
        const records = this.records.get(screen.key) ?? [];
        const files = records.flatMap((record) => record.files);
        if (records.length === 0) throw new Error(`Screen ${screen.key} has no shot`);
        if (files.length > 10) throw new Error(`Screen ${screen.key} has ${String(files.length)} files; split it`);
        return { ...screen, states: records.map((record) => `${record.state}: ${record.description}`).join(' | '), files };
      }),
    };
  }
}

const newContexts = async (browser: Browser): Promise<Map<Viewport['name'], BrowserContext>> => {
  const contexts = new Map<Viewport['name'], BrowserContext>();
  for (const viewport of viewports) {
    const context = await browser.newContext({
      viewport: { width: viewport.width, height: viewport.height },
      deviceScaleFactor: 1,
      isMobile: viewport.name === 'phone',
      hasTouch: viewport.name === 'phone',
      locale: 'en-US',
      timezoneId: 'UTC',
      reducedMotion: 'reduce',
    });
    // why: headless Chromium answers denied for notifications whatever is granted, while an owner's browser starts at default, not yet asked; the script is a string because tsx wraps named functions in a helper the page lacks
    await context.addInitScript({ content: "Object.defineProperty(Notification, 'permission', { get: function () { return 'default'; } });" });
    await context.clock.setFixedTime(new Date(fixedNow));
    await context.route('**/api/**', shiftTimes);
    contexts.set(viewport.name, context);
  }
  return contexts;
};

const signIn = async (contexts: ReadonlyMap<Viewport['name'], BrowserContext>, baseUrl: string, ownerToken: string): Promise<void> => {
  for (const context of contexts.values()) {
    const page = await context.newPage();
    await page.goto(`${baseUrl}/projects`);
    await page.getByLabel('Owner token').fill(ownerToken);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await page.locator('.topbar').waitFor();
    await page.close();
  }
};

const closeContexts = async (contexts: ReadonlyMap<Viewport['name'], BrowserContext>): Promise<void> => {
  for (const context of contexts.values()) await context.close();
};

const heading = async (page: Page, name: string | RegExp, level = 1): Promise<void> => {
  await page.getByRole('heading', { name, level }).first().waitFor();
};

const visit = async (page: Page, url: string, name: string | RegExp, level = 1): Promise<void> => {
  await page.goto(url);
  await heading(page, name, level);
};

const fakeHttpState = {
  hosts: {
    'ha.fleet.test': { addresses: ['192.0.43.30'], behaviour: { kind: 'respond', status: 200, headers: [['content-type', 'application/json']], body: '{"state":"on"}' } },
    'api.github.test': { addresses: ['192.0.43.31'], behaviour: { kind: 'respond', status: 401, headers: [['content-type', 'application/json']], body: '{"message":"Bad credentials"}' } },
    'nas.fleet.test': { addresses: ['192.0.43.32'], behaviour: { kind: 'connect_failure' } },
    'api.todoist.test': { addresses: ['192.0.43.33'], behaviour: { kind: 'respond', status: 200, headers: [['content-type', 'application/json']], body: '[{"id":"1","content":"Buy milk"}]' } },
    'down.weather.test': { addresses: ['192.0.43.34'], behaviour: { kind: 'connect_failure' } },
  },
};

const serverEnv = {
  ZTAB_GLOBAL_REQUESTS_PER_MINUTE: '100000',
  ZTAB_GLOBAL_OWNER_REQUESTS_PER_MINUTE: '100000',
  ZTAB_FAILED_AUTH_PER_MINUTE: '1000',
  ZTAB_MAX_ATTEMPTS: '1',
  ZTAB_EVENTS_MAX_PER_CREDENTIAL: '32',
};

const header = { kind: 'header', name: 'Authorization', scheme: 'bearer' } as const;
const roomyLimit = { callsPerMinute: 1000, callsPerDay: 100_000 };

const waitingProjectNames = [
  'Label March invoices',
  'Archive newsletters from last week',
  'Mark receipts as read',
  'Sort messages from the accountant',
  'Label conference follow-ups',
  'Archive shipping notifications',
  'Mark build alerts as read',
  'Label school messages',
  'Archive old calendar invites',
  'Label tax documents',
  'Tidy the travel bookings',
  'Mark bank statements as read',
  'Label messages from Carol',
  'Archive marketing from vendors',
  'Label the Q4 planning thread',
  'Mark GitHub notifications as read',
  'Label insurance letters',
  'Archive social network digests',
  'Label messages about the flat',
  'Mark delivery updates as read',
];

const homeAssistantPaths = [
  ['GET', '/api/states'],
  ['GET', '/api/states/light.kitchen'],
  ['POST', '/api/services/light/turn_on'],
  ['GET', '/api/history/period'],
  ['GET', '/api/states/sensor.living_room_temperature'],
] as const;

interface Seeded {
  batchProjectId: string;
  largeProjectId: string;
  staleProjectId: string;
  executedProjectId: string;
  undoneProjectId: string;
  rejectedProjectId: string;
  failedProjectId: string;
}

const modifyItem = (index: number): ProjectOperationItemInput => ({
  operationId: 'gmail.messages.modify',
  input: { id: `msg-${String((index % 4) + 1)}`, addLabelIds: [index % 2 === 0 ? 'X' : 'Y'], ...(index % 3 === 0 ? { removeLabelIds: ['UNREAD'] } : {}) },
});

const seedInstance = async (baseUrl: string, ownerToken: string, connectionId: string): Promise<Seeded> => {
  const owner = clientFor(baseUrl, ownerToken);
  const pool = async (name: string): Promise<string> => unwrap(`pool ${name}`, await owner.secretPoolCreate({ name })).id;
  const fleet = await pool('fleet');
  const personal = await pool('personal-apis');
  const fleetTest = await pool('fleet-test');
  await pool('archive');
  const secret = async (poolId: string, name: string, host: string, extra: { approvalPolicy?: 'batch' | 'auto'; description?: string; placement?: { kind: 'query'; name: string } } = {}): Promise<string> =>
    unwrap(
      `secret ${name}`,
      await owner.secretCreate({
        poolId,
        name,
        value: `ui-shots-${name}-not-a-real-value`,
        placement: extra.placement ?? header,
        hosts: [{ host, scheme: 'https' }],
        rateLimit: roomyLimit,
        ...(extra.approvalPolicy === undefined ? {} : { approvalPolicy: extra.approvalPolicy }),
        ...(extra.description === undefined ? {} : { description: extra.description }),
      }),
    ).secret.id;
  await secret(fleet, 'home-assistant', 'ha.fleet.test', { approvalPolicy: 'auto', description: 'Long-lived token of the house Home Assistant' });
  await secret(fleet, 'github', 'api.github.test', { approvalPolicy: 'auto', description: 'Fine-grained token for the fleet repositories' });
  await secret(fleet, 'nas', 'nas.fleet.test', { approvalPolicy: 'auto' });
  const todoist = await secret(personal, 'todoist', 'api.todoist.test', { description: 'Personal Todoist API token' });
  await secret(personal, 'weather', 'down.weather.test', { placement: { kind: 'query', name: 'api_key' } });
  const retired = await secret(personal, 'retired', 'api.example.com');
  unwrap('rotate todoist', await owner.secretRotate(todoist, { value: 'ui-shots-todoist-rotated-not-a-real-value', graceSeconds: 3600 }));
  unwrap('revoke retired', await owner.secretRevoke(retired));
  const releasable = async (name: string, host: string, releaseMode: 'approval' | 'lease'): Promise<string> => {
    const id = await secret(fleetTest, name, host);
    unwrap(`release mode ${name}`, await owner.secretUpdate(id, { releaseMode }));
    return id;
  };
  const kubeSecret = await releasable('kube-agent', 'kube.example.com', 'lease');
  const githubSecret = await releasable('github-agent', 'api.github.com', 'approval');
  const registrySecret = await releasable('registry-password', 'registry.example.com', 'lease');
  const deploySecret = await releasable('deploy-key', 'deploy.example.com', 'lease');

  const gmailGrants: CredentialIssueInput['grants'] = [
    {
      operationId: 'gmail.messages.modify',
      constraints: {
        id: { kind: 'pattern', regex: 'msg-[0-9]+' },
        addLabelIds: { kind: 'one_of', values: ['X', 'Y'] },
        removeLabelIds: { kind: 'one_of', values: ['INBOX', 'UNREAD'] },
      },
    },
    { operationId: 'gmail.messages.send', constraints: {} },
  ];
  const issue = async (input: Parameters<Client['credentialIssue']>[0]) => unwrap(`credential ${input.name}`, await owner.credentialIssue(input));
  const mail = await issue({ name: 'mail triage', connectionId, executionMode: 'approval', grants: gmailGrants });
  const home = await issue({
    name: 'home agent',
    executionMode: 'auto',
    allowHighRiskAuto: true,
    rateLimit: { requestsPerMinute: 5000 },
    grants: [
      {
        operationId: 'http.request',
        constraints: {
          pool: { kind: 'exact', value: 'fleet', required: true },
          secret: { kind: 'one_of', values: ['home-assistant', 'github', 'nas'], required: true },
          method: { kind: 'one_of', values: ['GET', 'POST'] },
          host: { kind: 'one_of', values: ['ha.fleet.test', 'ha-backup.fleet.test', 'api.github.test', 'nas.fleet.test'] },
          path: { kind: 'pattern', regex: '/.*' },
        },
      },
    ],
  });
  const todo = await issue({
    name: 'todo agent',
    executionMode: 'approval',
    grants: [
      {
        operationId: 'http.request',
        constraints: {
          pool: { kind: 'exact', value: 'personal-apis', required: true },
          secret: { kind: 'one_of', values: ['todoist', 'weather'], required: true },
          method: { kind: 'exact', value: 'GET' },
          host: { kind: 'one_of', values: ['api.todoist.test', 'down.weather.test'] },
          path: { kind: 'pattern', regex: '/.*' },
        },
      },
    ],
  });
  await issue({ name: 'inbox summariser', connectionId, executionMode: 'approval', grants: [{ operationId: 'gmail.messages.list', constraints: {} }] });
  await issue({
    name: 'newsletter sorter',
    connectionId,
    executionMode: 'approval',
    expiresAt: new Date(Date.now() + 30 * 86_400_000).toISOString(),
    grants: [{ operationId: 'gmail.labels.list', constraints: {} }],
  });
  const retiredAgent = await issue({ name: 'old laptop agent', connectionId, executionMode: 'approval', grants: [{ operationId: 'gmail.labels.list', constraints: {} }] });
  unwrap('revoke old laptop agent', await owner.credentialRevoke(retiredAgent.credential.id));
  const device = await issue({ name: 'node-exec', executionMode: 'approval', grants: [] });

  const mailAgent = clientFor(baseUrl, mail.token);
  const homeAgent = clientFor(baseUrl, home.token);
  const todoAgent = clientFor(baseUrl, todo.token);
  const deviceAgent = clientFor(baseUrl, device.token);

  const draft = async (agent: Client, name: string, items: readonly ProjectOperationItemInput[], note?: string): Promise<string> => {
    const created = unwrap(`create ${name}`, await agent.projectCreate({ name, ...(note === undefined ? {} : { note }) }));
    unwrap(`propose ${name}`, await agent.projectOperationPropose(created.project.id, { items: [...items] }));
    return created.project.id;
  };
  const submitted = async (agent: Client, name: string, items: readonly ProjectOperationItemInput[], note?: string): Promise<string> => {
    const id = await draft(agent, name, items, note);
    unwrap(`submit ${name}`, await agent.projectSubmit(id));
    return id;
  };
  const previewed = async (id: string): Promise<string> => {
    const shown = unwrap('preview', await owner.projectPreview(id));
    if (shown.project.projectHash === null) throw new Error(`Project ${id} has no hash`);
    return shown.project.projectHash;
  };
  const settled = async (id: string, statuses: readonly string[]): Promise<void> => {
    for (let attempt = 0; attempt < 240; attempt += 1) {
      const shown = unwrap('project get', await owner.projectGet(id));
      if (statuses.includes(shown.project.status)) return;
      await delay(250);
    }
    throw new Error(`Project ${id} did not reach ${statuses.join('|')}`);
  };
  const approved = async (id: string, statuses: readonly string[]): Promise<void> => {
    unwrap('approve', await owner.projectApprove(id, { expectedProjectHash: await previewed(id) }));
    await settled(id, statuses);
  };
  const call = (pool: string, secretName: string, method: string, host: string, path: string): ProjectOperationItemInput => ({
    operationId: 'http.request',
    input: { pool, secret: secretName, method, host, path },
  });

  const executedProjectId = await submitted(mailAgent, 'Label the Alpha thread', [modifyItem(0)]);
  await approved(executedProjectId, ['executed']);
  const undoneProjectId = await submitted(mailAgent, 'Label the Beta message', [modifyItem(1)]);
  await approved(undoneProjectId, ['executed']);
  unwrap('undo', await owner.projectUndo(undoneProjectId));
  await settled(undoneProjectId, ['undone', 'partially_undone']);
  const rejectedProjectId = await submitted(mailAgent, 'Send the weekly summary to everyone', [
    { operationId: 'gmail.messages.send', input: { to: ['team@example.com'], subject: 'Weekly summary', body: 'Here is what happened this week.' } },
  ]);
  await previewed(rejectedProjectId);
  unwrap('reject', await owner.projectReject(rejectedProjectId));
  const secondRejected = await submitted(mailAgent, 'Archive everything older than a year', [modifyItem(2), modifyItem(3)]);
  await previewed(secondRejected);
  unwrap('reject', await owner.projectReject(secondRejected));
  const cancelled = await draft(mailAgent, 'Draft that the agent dropped', [modifyItem(4)]);
  unwrap('cancel', await mailAgent.projectCancel(cancelled));
  const failedProjectId = await submitted(todoAgent, 'ztab call personal-apis/weather', [call('personal-apis', 'weather', 'GET', 'down.weather.test', '/v1/forecast')]);
  await approved(failedProjectId, ['failed', 'partially_failed']);

  for (const [index, name] of waitingProjectNames.entries()) {
    const id = await submitted(mailAgent, name, Array.from({ length: (index % 3) + 1 }, (_value, item) => modifyItem(index + item)), index % 4 === 0 ? 'Rules from the inbox triage playbook.' : undefined);
    await previewed(id);
  }
  const batchProjectId = await submitted(
    mailAgent,
    'Weekly inbox clean-up',
    [modifyItem(0), modifyItem(1), modifyItem(2), modifyItem(3), { operationId: 'gmail.messages.send', input: { to: ['alice@example.com'], subject: '[agent] <b>Re: offsite</b>', body: 'Hi Alice,\n\nThe offsite works for me on Thursday.\n\n<img src=x onerror=alert(1)>' } }],
    'I grouped the labels by sender and drafted a reply to Alice.',
  );
  await previewed(batchProjectId);
  const largeProjectId = await submitted(mailAgent, 'Relabel the whole inbox', Array.from({ length: 60 }, (_value, index) => modifyItem(index)));
  await previewed(largeProjectId);
  const staleProjectId = await submitted(mailAgent, 'Label the Gamma message', [modifyItem(2)]);
  for (const path of ['/rest/v2/tasks', '/rest/v2/projects', '/rest/v2/labels']) {
    const id = await submitted(todoAgent, 'ztab call personal-apis/todoist', [call('personal-apis', 'todoist', 'GET', 'api.todoist.test', path)]);
    await previewed(id);
  }

  const autoCalls = [
    ...Array.from({ length: 100 }, (_value, index) => {
      const [method, path] = homeAssistantPaths[index % homeAssistantPaths.length] ?? ['GET', '/api/states'];
      return ['home-assistant', method, 'ha.fleet.test', path] as const;
    }),
    ...Array.from({ length: 6 }, () => ['github', 'GET', 'api.github.test', '/user'] as const),
    ...Array.from({ length: 2 }, () => ['nas', 'GET', 'nas.fleet.test', '/api/v2/health'] as const),
  ];
  for (const [secretName, method, host, path] of autoCalls) {
    await submitted(homeAgent, `ztab call fleet/${secretName}`, [call('fleet', secretName, method, host, path)], secretName === 'github' ? 'Checking which account the fleet token belongs to before the nightly sync.' : undefined);
  }
  for (let attempt = 0; attempt < 480; attempt += 1) {
    const projects = unwrap('projects', await owner.projectsList());
    if (!projects.some((project) => project.status === 'executing' || project.status === 'approved')) break;
    await delay(250);
  }

  const command = (executable: string, fixedArgs: readonly string[]): NonNullable<ReleaseProfileCreateInput['command']> => ({
    executable,
    sha256: null,
    fixedArgs: [...fixedArgs],
    freeArgs: 'any',
    maxRunSeconds: null,
  });
  const profile = async (name: string, secretId: string, description: string, executable: string, fixedArgs: readonly string[]) =>
    unwrap(`profile ${name}`, await owner.releaseProfileCreate({ name, secretId, description, target: { kind: 'env', name: 'TOKEN' }, command: command(executable, fixedArgs) })).profile.id;
  const kube = await profile('kube-test-1', kubeSecret, 'kubectl against the test cluster', '/usr/local/bin/kubectl', ['--context', 'test-1']);
  const gh = await profile('gh-fleet', githubSecret, 'gh on the fleet repositories', '/usr/bin/gh', []);
  const registry = await profile('registry-login', registrySecret, 'docker login to the private registry', '/usr/bin/docker', ['login', 'registry.example.com']);
  const deploy = await profile('deploy-key', deploySecret, 'deploy script of the home server', '/opt/deploy/run.sh', []);
  const deviceId = device.credential.id;
  unwrap('grant kube', await owner.releaseGrantPut(kube, deviceId, { mode: 'lease', leaseSeconds: 3600 }));
  unwrap('grant gh', await owner.releaseGrantPut(gh, deviceId, { mode: 'approval' }));
  unwrap('grant registry', await owner.releaseGrantPut(registry, deviceId, { mode: 'lease', leaseSeconds: 3600 }));
  unwrap('grant deploy', await owner.releaseGrantPut(deploy, deviceId, { mode: 'lease', leaseSeconds: 7200 }));
  const claim = (freeArgs: readonly string[]): ReleaseRequestInput['claim'] => ({
    freeArgs: [...freeArgs],
    hostname: 'node-exec',
    cwd: '/home/user/fleet',
    cliVersion: '0.1.0',
    subcommand: 'run',
  });
  const requested = async (name: string, freeArgs: readonly string[] = []) => unwrap(`release ${name}`, await deviceAgent.releaseRequest({ profile: name, claim: claim(freeArgs) }));
  const approveRelease = async (id: string, openLease: boolean) => {
    const shown = unwrap('release get', await owner.releaseGet(id));
    unwrap('release approve', await owner.releaseApprove(id, { expectedReleaseHash: shown.release.bindingHash, openLease }));
  };
  const kubeFirst = await requested('kube-test-1', ['get', 'pods']);
  await approveRelease(kubeFirst.id, true);
  unwrap('collect', await deviceAgent.releaseCollect(kubeFirst.id));
  const kubeLeased = await requested('kube-test-1', ['get', 'nodes']);
  unwrap('collect leased', await deviceAgent.releaseCollect(kubeLeased.id));
  const ghRejected = await requested('gh-fleet', ['repo', 'delete', 'fleet']);
  unwrap('release reject', await owner.releaseReject(ghRejected.id));
  await requested('gh-fleet', ['issue', 'list']);
  await requested('deploy-key', ['--target', 'home-server', '--digest', `sha256:${'5f2c9a7e'.repeat(8)}`, '--note', '']);
  await requested('registry-login');
  unwrap('move registry binding', await owner.releaseGrantPut(registry, deviceId, { mode: 'lease', leaseSeconds: 1800 }));

  for (let session = 0; session < 3; session += 1) unwrap('owner session', await owner.ownerSessionCreate({ ownerToken }));

  return { batchProjectId, largeProjectId, staleProjectId, executedProjectId, undoneProjectId, rejectedProjectId, failedProjectId };
};

const shootEmptyInstance = async (book: ShotBook, browser: Browser, baseUrl: string, dataDir: string): Promise<string> => {
  const anonymous = await newContexts(browser);
  await book.shoot(anonymous, 'sign-in', 'owner-setup', 'a fresh instance whose owner authentication is not initialised yet', (page) => visit(page, `${baseUrl}/projects`, 'Set up the owner first'));
  const tokenFile = join(dataDir, 'owner-token');
  await runOk('owner init', runZtab(['--server', baseUrl, 'owner', 'init', '--setup-code-file', join(dataDir, 'owner-setup-code'), '--owner-token-file', tokenFile], {}));
  const ownerToken = (await readFile(tokenFile, 'utf8')).trim();
  await book.shoot(anonymous, 'sign-in', 'signed-out', 'the sign-in form a signed-out owner meets', (page) => visit(page, `${baseUrl}/projects`, 'Sign in'));
  await book.shoot(anonymous, 'sign-in', 'wrong-token', 'the sign-in form after a wrong owner token', async (page) => {
    await visit(page, `${baseUrl}/projects`, 'Sign in');
    await page.getByLabel('Owner token').fill('ztabo_this-is-not-the-owner-token');
    await page.getByRole('button', { name: 'Sign in' }).click();
    await page.locator('.field-error').waitFor();
  });
  await book.shoot(anonymous, 'sign-in', 'session-expired', 'the sign-in form shown when the browser session has expired', async (page) => {
    await page.route('**/api/owner/whoami', (route) =>
      route.fulfill({ status: 401, contentType: 'application/json', body: JSON.stringify({ ok: false, error: { code: 'unauthorized', message: 'Owner session expired' } }) }),
    );
    await visit(page, `${baseUrl}/projects`, 'Sign in');
    await page.getByText('Session expired. Sign in again.').waitFor();
  });
  await closeContexts(anonymous);

  const owner = await newContexts(browser);
  await signIn(owner, baseUrl, ownerToken);
  await book.shoot(owner, 'approval-queue', 'empty-instance', 'a new instance with nothing waiting and no project yet', async (page) => {
    await visit(page, `${baseUrl}/projects`, 'Waiting for your decision');
    await page.getByText(/Requests from your agents and devices appear here/u).waitFor();
  });
  await book.shoot(owner, 'call-log', 'empty-instance', 'the call log before any auto call ran', async (page) => {
    await visit(page, `${baseUrl}/calls`, 'Call log');
    await page.getByText(/No agent has used a secret on its own yet/u).waitFor();
  });
  await book.shoot(owner, 'secrets', 'empty-instance', 'no pool and no secret yet', (page) => visit(page, `${baseUrl}/secrets`, 'Secrets'));
  await book.shoot(owner, 'releases', 'empty-instance', 'no release profile and nothing waiting', async (page) => {
    await visit(page, `${baseUrl}/releases`, 'Releases');
    await page.getByText(/Add a secret first/u).waitFor();
  });
  await book.shoot(owner, 'admin-credentials', 'empty-instance', 'no credential issued and no Google connection yet', async (page) => {
    await visit(page, `${baseUrl}/admin`, 'Credentials');
    await page.getByText('No credentials yet. Issue the first one.').waitFor();
  });
  await closeContexts(owner);
  return ownerToken;
};

const shootFilledInstance = async (book: ShotBook, browser: Browser, baseUrl: string, ownerToken: string, seeded: Seeded): Promise<void> => {
  const contexts = await newContexts(browser);
  await signIn(contexts, baseUrl, ownerToken);
  const shoot = (key: string, state: string, description: string, open: (page: Page) => Promise<void>, indicator: LiveIndicator = 'live') =>
    book.shoot(contexts, key, state, description, open, indicator);
  const project = async (page: Page, id: string) => {
    await page.goto(`${baseUrl}/projects/${id}`);
    await page.locator('.project-heading h1').waitFor();
  };

  await shoot('approval-queue', 'waiting', 'about thirty projects waiting, three releases waiting above them and the pointer to the call log', async (page) => {
    await visit(page, `${baseUrl}/projects`, 'Waiting for your decision');
    await page.getByRole('region', { name: 'Releases waiting for approval' }).waitFor();
    await page.getByText(/calls ran on their own/u).waitFor();
  });
  await shoot('approval-queue', 'all-projects', 'every project in every status, auto calls left out', async (page) => {
    await visit(page, `${baseUrl}/projects?status=all`, 'All requests');
  });
  await shoot('approval-queue', 'executed-filter', 'only executed projects', (page) => visit(page, `${baseUrl}/projects?status=executed`, 'Done requests'));
  await shoot(
    'approval-queue',
    'live-paused',
    'the bridge has its live updates off, so the top bar says Polling, with the switch for browser notifications under the heading',
    async (page) => {
      await page.route('**/api/owner/events', (route) =>
        route.fulfill({ status: 404, json: { ok: false, error: { code: 'not_found', message: 'Live updates are off', details: { reason: 'events_disabled' } } } }),
      );
      await visit(page, `${baseUrl}/projects`, 'Waiting for your decision');
      await page.getByRole('checkbox', { name: 'Notify me in this browser' }).waitFor();
    },
    'polling',
  );

  await shoot('project-review', 'several-operations', 'a waiting project with four label changes, a reply with untrusted markup and an agent note', (page) => project(page, seeded.batchProjectId));
  await shoot('project-review', 'item-marked-rejected', 'the same project with its first item marked rejected', async (page) => {
    await project(page, seeded.batchProjectId);
    await page.getByRole('checkbox', { name: 'Reject item' }).first().check();
  });
  await shoot('project-review', 'large-batch-confirm', 'sixty items after the first Approve click, asking to confirm with the change summary', async (page) => {
    await project(page, seeded.largeProjectId);
    await page.getByRole('button', { name: 'Approve' }).click();
    await page.getByRole('button', { name: 'Confirm: approve all 60' }).waitFor();
  });
  await shoot('project-review', 'stale-preview', 'a waiting project whose preview is missing', async (page) => {
    await project(page, seeded.staleProjectId);
    await page.getByRole('heading', { name: 'Not checked yet' }).waitFor();
  });

  await shoot('project-outcomes', 'executed-undo-armed', 'an executed project with its undo button asking for confirmation', async (page) => {
    await project(page, seeded.executedProjectId);
    await page.getByRole('button', { name: 'Undo this change' }).click();
    await page.getByRole('button', { name: 'Undo now' }).waitFor();
  });
  await shoot('project-outcomes', 'failed', 'an approved call whose upstream could not be reached', (page) => project(page, seeded.failedProjectId));
  await shoot('project-outcomes', 'rejected', 'a project the owner rejected', (page) => project(page, seeded.rejectedProjectId));
  await shoot('project-outcomes', 'undone', 'an executed project after its undo', (page) => project(page, seeded.undoneProjectId));

  await shoot('call-log', 'grouped', 'a hundred Home Assistant calls, six refused GitHub calls and two failed NAS calls, one line per secret and credential', async (page) => {
    await visit(page, `${baseUrl}/calls`, 'Call log');
    await page.getByRole('article', { name: 'fleet/home-assistant by home agent' }).waitFor();
  });
  await shoot('call-log', 'group-open', 'the Home Assistant line opened to its hundred calls', async (page) => {
    await visit(page, `${baseUrl}/calls`, 'Call log');
    await page.getByRole('article', { name: 'fleet/home-assistant by home agent' }).getByRole('button', { name: 'Show calls' }).click();
  });
  await shoot('call-log', 'problem-group-open', 'the GitHub line opened: every call refused by the host, with the line that says how to recover', async (page) => {
    await visit(page, `${baseUrl}/calls`, 'Call log');
    const github = page.getByRole('article', { name: 'fleet/github by home agent' });
    await github.getByRole('button', { name: 'Show calls' }).click();
    await github.locator('.call-row').first().waitFor();
  });
  await shoot('call-log', 'call-detail', 'one auto call opened from the log, with the note its agent sent and the way back to the log', async (page) => {
    await visit(page, `${baseUrl}/calls`, 'Call log');
    await page.getByRole('article', { name: 'fleet/github by home agent' }).getByRole('button', { name: 'Show calls' }).click();
    await page.getByRole('article', { name: 'fleet/github by home agent' }).locator('.call-row').first().click();
    await page.getByRole('button', { name: 'Back to call log' }).waitFor();
  });

  const secretCard = (page: Page, title: string) => page.getByRole('article', { name: title, exact: true });
  const expand = async (page: Page, title: string) => {
    await secretCard(page, title).getByRole('button', { name: 'Show details' }).click();
  };
  await shoot('secrets', 'filled', 'four pools, ten secrets with auto and batch policies, a rotation in its grace period and a revoked secret', async (page) => {
    await visit(page, `${baseUrl}/secrets`, 'Secrets');
    await secretCard(page, 'fleet/home-assistant').waitFor();
  });
  await shoot('secrets', 'create-error', 'the create form refused for a host that is not a host name', async (page) => {
    await visit(page, `${baseUrl}/secrets`, 'Secrets');
    await page.getByRole('button', { name: 'Store a secret' }).click();
    const form = page.getByRole('region', { name: 'Create secret' });
    await form.getByLabel('Pool', { exact: true }).selectOption({ label: 'personal-apis' });
    await form.getByLabel('Secret name').fill('broken');
    await form.getByLabel('Header name').fill('Authorization');
    await form.getByLabel('Secret value').fill('ui-shots-broken-not-a-real-value');
    await form.getByLabel('Hosts').fill('not a host!');
    await form.getByRole('button', { name: 'Store secret' }).click();
    await form.locator('.field-error').waitFor();
  });

  const tab = async (page: Page, title: string, name: string) => {
    await visit(page, `${baseUrl}/secrets`, 'Secrets');
    await expand(page, title);
    await secretCard(page, title).getByRole('tab', { name }).click();
    await page.waitForFunction(() => document.querySelectorAll('.notice.loading').length === 0);
  };
  await shoot('secret-settings', 'binding-review', 'the settings of Home Assistant reviewing an added host that the home agent credential gains', async (page) => {
    await tab(page, 'fleet/home-assistant', 'Settings');
    const editor = page.getByRole('form', { name: 'Settings of fleet/home-assistant' });
    await editor.getByLabel('Hosts').fill('ha.fleet.test\nha-backup.fleet.test');
    await editor.getByRole('button', { name: 'Review changes' }).click();
    await editor.getByRole('region', { name: 'Review before saving' }).waitFor();
  });
  await shoot('secret-settings', 'binding-review-no-gain', 'the settings of Home Assistant reviewing an added host that no agent credential covers', async (page) => {
    await tab(page, 'fleet/home-assistant', 'Settings');
    const editor = page.getByRole('form', { name: 'Settings of fleet/home-assistant' });
    await editor.getByLabel('Hosts').fill('ha.fleet.test\nha-spare.fleet.test');
    await editor.getByRole('button', { name: 'Review changes' }).click();
    await editor.getByRole('region', { name: 'Review before saving' }).waitFor();
  });
  await shoot('secret-settings', 'binding-error', 'the binding editor refusing a rate limit that is not a number', async (page) => {
    await tab(page, 'fleet/github', 'Settings');
    const editor = page.getByRole('form', { name: 'Settings of fleet/github' });
    await editor.getByLabel('Calls per minute').fill('many');
    await editor.getByRole('button', { name: 'Review changes' }).click();
    await editor.locator('.field-error').waitFor();
  });
  await shoot('secret-settings', 'rotate-confirm', 'the rotate form of Todoist, in its grace period, asking to confirm a new rotation', async (page) => {
    await tab(page, 'personal-apis/todoist', 'Rotate');
    const rotate = page.getByRole('form', { name: 'Rotate personal-apis/todoist' });
    await rotate.getByLabel('New value').fill('ui-shots-todoist-next-not-a-real-value');
    await rotate.getByLabel('Overlap for this rotation').selectOption('3600');
    await rotate.getByRole('button', { name: 'Rotate' }).click();
    await rotate.getByRole('button', { name: 'Confirm rotate' }).waitFor();
  });
  await shoot('secret-settings', 'usage', 'the usage of Home Assistant with its recent calls', async (page) => {
    await tab(page, 'fleet/home-assistant', 'Usage');
    await page.getByRole('region', { name: 'Usage of fleet/home-assistant' }).getByRole('table', { name: 'Recent calls' }).waitFor();
  });

  await shoot('secret-release', 'lease-and-history', 'the release tab of kube-agent with a live lease and approved, leased and collected releases', async (page) => {
    await tab(page, 'fleet-test/kube-agent', 'Devices');
    await page.getByRole('table', { name: 'Recent requests' }).waitFor();
  });
  await shoot('secret-release', 'mode-review', 'the release mode of github-agent changed to lease, before the owner confirms', async (page) => {
    await tab(page, 'fleet-test/github-agent', 'Devices');
    const form = page.getByRole('form', { name: 'Release mode of fleet-test/github-agent' });
    await form.getByRole('radio', { name: /^Lease/u }).check();
    await form.getByRole('button', { name: 'Review release mode' }).click();
    await form.getByRole('region', { name: 'Before you confirm the release mode' }).waitFor();
  });
  await shoot('secret-release', 'mode-saved', 'github-agent just saved as lease, offering the lease to its one asking device', async (page) => {
    // why: the save goes out as a dry run and only this page sees Lease, so the pending gh-fleet release keeps its binding for the later shots
    await page.route('**/api/secrets/*', async (route) => {
      if (route.request().method() !== 'PATCH') {
        await route.fallback();
        return;
      }
      const body = z.looseObject({}).parse(route.request().postDataJSON());
      const response = await route.fetch({ postData: JSON.stringify({ ...body, dryRun: true }) });
      const parsed = savedSecretSchema.parse(await response.json());
      await route.fulfill({ response, json: { ...parsed, data: { ...parsed.data, secret: { ...parsed.data.secret, releaseMode: 'lease' } } } });
    });
    await tab(page, 'fleet-test/github-agent', 'Devices');
    const form = page.getByRole('form', { name: 'Release mode of fleet-test/github-agent' });
    await form.getByRole('radio', { name: /^Lease/u }).check();
    await form.getByRole('button', { name: 'Review release mode' }).click();
    await page.route(
      (url) => url.pathname === '/api/secrets',
      async (route) => {
        const response = await route.fetch();
        const parsed = secretListSchema.parse(JSON.parse((await response.text()).replace(isoTimestamp, shiftedTime)));
        const data = parsed.data.map((secret) => (secret.name === 'github-agent' ? { ...secret, releaseMode: 'lease' } : secret));
        await route.fulfill({ response, json: { ...parsed, data } });
      },
    );
    await form.getByRole('button', { name: 'Confirm release mode' }).click();
    await form.getByRole('region', { name: 'Let it use the lease' }).waitFor();
    await secretCard(page, 'fleet-test/github-agent').getByText(/ask or lease/u).waitFor();
  });
  await shoot('secret-release', 'revoke-confirm', 'the weather secret asking to confirm its revocation', async (page) => {
    await visit(page, `${baseUrl}/secrets`, 'Secrets');
    await expand(page, 'personal-apis/weather');
    const weather = secretCard(page, 'personal-apis/weather');
    await weather.getByRole('button', { name: 'Revoke secret' }).click();
    await weather.getByRole('button', { name: 'Revoke weather' }).waitFor();
    await weather.scrollIntoViewIfNeeded();
  });

  await shoot('releases', 'waiting', 'three waiting releases: an approval card, a lease card whose device added a 71-character digest and an empty argument, and a card whose binding moved after the request, above four profiles', async (page) => {
    await visit(page, `${baseUrl}/releases`, 'Releases');
    await page.getByRole('region', { name: 'Releases waiting for approval' }).getByRole('article').nth(2).waitFor();
  });
  await shoot('releases', 'approved', 'the deploy-key request just approved for two hours without asking, its confirmation above the two cards still waiting, and the deploy-key profile showing the window the approval opened', async (page) => {
    // why: the approval is answered in the browser and never reaches the server, so the later shots still see three waiting releases
    let approvedId: string | null = null;
    await page.route('**/api/releases/*/approve', async (route) => {
      const detailUrl = route.request().url().replace(/\/approve$/u, '');
      const response = await page.request.get(detailUrl);
      const parsed = releaseDetailEnvelopeSchema.parse(JSON.parse((await response.text()).replace(isoTimestamp, shiftedTime)));
      const { release, grant } = parsed.data;
      approvedId = release.id;
      const approved = {
        ...parsed.data,
        release: { ...release, status: 'approved', openedLease: true, collectableUntil: new Date(fixedNow + 10 * 60_000).toISOString() },
        grant: grant === null ? null : { ...grant, leaseUntil: new Date(fixedNow + 2 * 3_600_000).toISOString(), leaseLive: true },
      };
      await route.fulfill({ json: { ...parsed, data: approved } });
    });
    await page.route(
      (url) => url.pathname === '/api/releases',
      async (route) => {
        const response = await route.fetch();
        const parsed = releaseListEnvelopeSchema.parse(JSON.parse((await response.text()).replace(isoTimestamp, shiftedTime)));
        await route.fulfill({ response, json: { ...parsed, data: parsed.data.filter((item) => item.id !== approvedId) } });
      },
    );
    await page.route(
      (url) => url.pathname === '/api/release-profiles',
      async (route) => {
        const response = await route.fetch();
        const parsed = profileListEnvelopeSchema.parse(JSON.parse((await response.text()).replace(isoTimestamp, shiftedTime)));
        if (approvedId === null) {
          await route.fulfill({ response, json: parsed });
          return;
        }
        const leaseUntil = new Date(fixedNow + 2 * 3_600_000).toISOString();
        const data = parsed.data.map((profile) =>
          profile.name === 'deploy-key' ? { ...profile, grants: profile.grants.map((grant) => ({ ...grant, leaseUntil, leaseLive: true })) } : profile,
        );
        await route.fulfill({ response, json: { ...parsed, data } });
      },
    );
    await visit(page, `${baseUrl}/releases`, 'Releases');
    const queue = page.getByRole('region', { name: 'Releases waiting for approval' });
    await queue.getByRole('article', { name: 'Release deploy-key for node-exec' }).getByRole('button', { name: /^Approve for/u }).click();
    await queue.getByText(/It can get it again without asking until/u).waitFor();
    await queue.getByRole('article').nth(1).waitFor();
    await page.getByRole('article', { name: 'Profile deploy-key' }).getByText(/can get it without asking until/u).waitFor();
  });
  await shoot('releases', 'past-budget', 'the same three waiting releases after the panel has used its eight detail reads of the minute: two cards in full, one as its summary with Show details', async (page) => {
    await visit(page, `${baseUrl}/releases`, 'Releases');
    const queue = page.getByRole('region', { name: 'Releases waiting for approval' });
    await queue.getByRole('article').nth(2).waitFor();
    for (let refresh = 0; refresh < 2; refresh += 1) {
      await page.getByRole('button', { name: /^Refresh/u }).click();
      await page.waitForFunction(() => document.querySelectorAll('.notice.loading').length === 0);
      await queue.getByRole('article').nth(2).waitFor();
    }
    await queue.getByRole('button', { name: 'Show details' }).waitFor();
  });
  await shoot('release-profiles', 'profile-review', 'the new profile form reviewing a profile that accepts any arguments', async (page) => {
    await visit(page, `${baseUrl}/releases`, 'Releases');
    await page.getByRole('button', { name: 'New release profile' }).click();
    const create = page.getByRole('form', { name: 'Create release profile' });
    await create.getByLabel('Profile name').fill('gh-any');
    await create.getByLabel('Secret', { exact: true }).selectOption({ label: 'fleet-test/github-agent' });
    await create.getByLabel('Variable name').fill('GH_TOKEN');
    await create.getByLabel('Executable').fill('/usr/bin/gh');
    await create.getByLabel('Extra arguments').selectOption('any');
    await create.getByRole('button', { name: 'Review profile' }).click();
    await create.getByRole('region', { name: 'Warnings before you confirm' }).waitFor();
  });
  await shoot('release-profiles', 'profile-error', 'the new profile form reviewed with its required fields empty, each one marked', async (page) => {
    await visit(page, `${baseUrl}/releases`, 'Releases');
    await page.getByRole('button', { name: 'New release profile' }).click();
    const create = page.getByRole('form', { name: 'Create release profile' });
    await create.getByRole('button', { name: 'Review profile' }).click();
    await create.locator('.inline-error').waitFor();
  });

  await shoot('admin-credentials', 'filled', 'eight credentials (auto, approval, device, expiring and revoked), the Google connection and the sessions', async (page) => {
    await visit(page, `${baseUrl}/admin`, 'Credentials');
    await page.getByRole('heading', { name: 'home agent' }).waitFor();
  });
  await shoot('admin-credentials', 'form-error', 'the issue form refusing an auto credential for a non-reversible operation', async (page) => {
    await visit(page, `${baseUrl}/admin`, 'Credentials');
    await page.getByRole('button', { name: 'Issue credential' }).click();
    await page.getByLabel('Name', { exact: true }).fill('mail sender');
    await page.getByRole('checkbox', { name: /^Send message/u }).check();
    await page.getByLabel('Mode').selectOption('auto');
    await page.locator('.field-error').first().waitFor();
  });

  await shoot('admin-sessions', 'sign-out-armed', 'the session list with Sign out everywhere asking for confirmation', async (page) => {
    await visit(page, `${baseUrl}/admin`, 'Credentials');
    await page.getByRole('button', { name: 'Sign out everywhere' }).click();
    await page.getByRole('button', { name: 'Confirm sign out everywhere' }).waitFor();
    await page.getByRole('table', { name: 'Owner sessions' }).scrollIntoViewIfNeeded();
  });
  await shoot('admin-sessions', 'session-expiring', 'the owner session two minutes before it ends', async (page) => {
    await page.route('**/api/owner/whoami', async (route) => {
      const response = await route.fetch();
      const parsed = envelopeSchema.parse(JSON.parse((await response.text()).replace(isoTimestamp, shiftedTime)));
      await route.fulfill({ response, json: { ...parsed, data: { ...parsed.data, sessionExpiresAt: new Date(fixedNow + 2 * 60_000).toISOString() } } });
    });
    await page.route('**/api/owner/sessions', async (route) => {
      if (route.request().method() !== 'GET') {
        await route.fallback();
        return;
      }
      const response = await route.fetch();
      const parsed = sessionsEnvelopeSchema.parse(JSON.parse((await response.text()).replace(isoTimestamp, shiftedTime)));
      const ending = new Date(fixedNow + 2 * 60_000).toISOString();
      const at = (minutes: number): string => new Date(fixedNow + minutes * 60_000).toISOString();
      const sessions = parsed.data.sessions.map((session) =>
        session.current
          ? { ...session, lastSeenAt: at(-28), idleExpiresAt: ending, absoluteExpiresAt: ending }
          : { ...session, lastSeenAt: at(-1), idleExpiresAt: at(28), absoluteExpiresAt: at(10 * 60) },
      );
      await route.fulfill({ response, json: { ...parsed, data: { ...parsed.data, sessions } } });
    });
    await visit(page, `${baseUrl}/admin`, 'Credentials');
    await page.getByText(/You'll be signed out in/u).waitFor();
  });
  await shoot('admin-sessions', 'session-check-failed', 'the countdown reached zero and the session check could not reach the bridge', async (page) => {
    let answered = 0;
    await page.route('**/api/owner/whoami', async (route) => {
      answered += 1;
      if (answered > 1) {
        await route.fulfill({ status: 503, json: { ok: false, error: { code: 'internal', message: 'The bridge did not answer' } } });
        return;
      }
      const response = await route.fetch();
      const parsed = envelopeSchema.parse(JSON.parse((await response.text()).replace(isoTimestamp, shiftedTime)));
      await route.fulfill({ response, json: { ...parsed, data: { ...parsed.data, sessionExpiresAt: new Date(fixedNow - 1000).toISOString() } } });
    });
    await visit(page, `${baseUrl}/projects`, 'Waiting for your decision');
    await page.getByRole('button', { name: 'Retry' }).waitFor();
  });

  await shoot('admin-credentials', 'token-issued', 'the one-time token after issuing a credential', async (page) => {
    await visit(page, `${baseUrl}/admin`, 'Credentials');
    await page.getByRole('button', { name: 'Issue credential' }).click();
    await page.getByLabel('Name', { exact: true }).fill('label reader');
    await page.getByRole('checkbox', { name: /^List labels/u }).check();
    await page.getByRole('button', { name: 'Issue credential' }).click();
    await page.getByLabel('One-time secret').waitFor();
  });
  await closeContexts(contexts);
};

const main = async (): Promise<void> => {
  const out = argValue('--out');
  if (out === undefined) throw new Error('Usage: pnpm run ui:shots -- --out <dir>');
  const outDir = resolve(out);
  await mkdir(outDir, { recursive: true });
  await runOk('build web', runPnpm(['run', 'build:web'], {}));
  const dataDir = await mkdtemp(join(tmpdir(), 'ztab-ui-shots-'));
  const dbEnv = { ZTAB_DB_DRIVER: 'pglite', ZTAB_DB_PATH: dataDir, ZTAB_MASTER_KEY: masterKey, ZTAB_GMAIL_ADAPTER: 'fake', ZTAB_DRIVE_ADAPTER: 'fake' };
  const book = new ShotBook(outDir);
  const running: { server: ChildProcess | null } = { server: null };
  const fontConfigFile = join(dataDir, 'fonts.conf');
  await writeFile(fontConfigFile, sansFontConfig);
  const browser = await chromium.launch({ headless: true, env: { ...process.env, FONTCONFIG_FILE: fontConfigFile } });
  try {
    await runOk('migrate', run(['adapters/db/migrate.ts'], dbEnv));
    const fakeHttpStateFile = join(dataDir, 'fake-http-state.json');
    await writeFile(fakeHttpStateFile, `${JSON.stringify(fakeHttpState, null, 2)}\n`, { mode: 0o600 });
    const boot = async (): Promise<string> => {
      const port = await ephemeralPort();
      running.server = await bootServer({ port, dataDir, masterKey, webDistDir, releaseEnabled: true, extraEnv: { ...serverEnv, ZTAB_FAKE_HTTP_STATE_FILE: fakeHttpStateFile } });
      return `http://127.0.0.1:${String(port)}`;
    };
    const firstUrl = await boot();
    const ownerToken = await shootEmptyInstance(book, browser, firstUrl, dataDir);
    if (running.server !== null) await killServer(running.server);
    running.server = null;
    const seededConnection = connectionSeedSchema.parse(JSON.parse(await runOk('seed connection', run(['adapters/db/seed.ts', 'smoke-connection'], dbEnv))));
    const secondUrl = await boot();
    const seeded = await seedInstance(secondUrl, ownerToken, seededConnection.connectionId);
    await shootFilledInstance(book, browser, secondUrl, ownerToken, seeded);
    const commit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: rootDir, encoding: 'utf8' }).trim();
    await writeFile(join(outDir, 'manifest.json'), `${JSON.stringify(book.manifest(commit), null, 2)}\n`);
    process.stdout.write(`manifest ${join(outDir, 'manifest.json')}\n`);
  } finally {
    await browser.close();
    if (running.server !== null) await killServer(running.server);
    await rm(dataDir, { recursive: true, force: true });
  }
};

await main();
