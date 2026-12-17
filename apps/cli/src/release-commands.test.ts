import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';

import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { releaseDetailOutputSchema, secretsAvailableOutputSchema, type ReleaseDetailOutput } from '#core/contract/index.js';
import { releaseBindingOf, releaseBindingText, releaseLeaseLength } from '#core/domain/index.js';

import { cliSurface, runCli } from './cli.js';
import { terminalApprovalIo } from './release-approve.js';
import { RELEASE_INFORMATION_PREFIX, releaseDetailRows } from './release-input.js';
import { availableSecretSummary, withEffectiveApproval } from './secret-input.js';

const ownerToken = 'ztabo_00000000-0000-4000-8000-000000000002_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
const now = '2026-11-20T08:00:00.000Z';
const secretId = '00000000-0000-4000-8000-000000000041';
const profileId = '00000000-0000-4000-8000-000000000061';
const deviceId = '00000000-0000-4000-8000-000000000071';
const twinId = '00000000-0000-4000-8000-000000000072';
const retiredId = '00000000-0000-4000-8000-000000000073';

const secret = {
  id: secretId,
  pool: 'fleet-test',
  name: 'github-agent',
  description: '',
  placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
  hosts: [{ host: 'api.github.com', scheme: 'https' }],
  extraRequestHeaders: [],
  approvalPolicy: 'batch',
  rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
  graceSeconds: 0,
  configVersion: 1,
  currentVersion: 1,
  releaseMode: 'lease',
  versions: [],
  createdAt: now,
  updatedAt: now,
  lastUsedAt: null,
  revokedAt: null,
};

const grant = {
  credentialId: deviceId,
  credential: 'node-exec',
  mode: 'lease',
  leaseSeconds: 3600,
  releasesPerDay: 500,
  leaseUntil: '2026-11-20T09:00:00.000Z',
  leaseConfigVersion: 1,
  leaseLive: true,
  createdAt: now,
  removedAt: null,
};

const profile = {
  id: profileId,
  name: 'gh-fleet',
  description: 'gh on the fleet devices',
  secret: { id: secretId, pool: 'fleet-test', name: 'github-agent' },
  target: { kind: 'env', name: 'GH_TOKEN' },
  command: { executable: '/usr/bin/gh', sha256: null, fixedArgs: ['api'], freeArgs: 'any', maxRunSeconds: 600 },
  argvAcknowledged: false,
  configVersion: 1,
  createdAt: now,
  updatedAt: now,
  deletedAt: null,
  grants: [grant],
};

const helperProfile = { ...profile, id: '00000000-0000-4000-8000-000000000062', name: 'kube', target: { kind: 'kubectl_exec_credential', expirySeconds: 600 }, command: null, grants: [] };

const credential = (id: string, name: string, overrides: Record<string, unknown> = {}) => ({
  id,
  name,
  connectionId: null,
  executionMode: 'approval',
  grants: [],
  expiresAt: null,
  rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1200, googleCallsPerDay: 20000 },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: now,
  lastUsedAt: now,
  ...overrides,
});

const releaseId = '00000000-0000-4000-8000-000000000081';

const release = {
  id: releaseId,
  credential: { id: deviceId, name: 'node-exec' },
  profile: { id: profileId, name: 'gh-fleet' },
  secret: { id: secretId, pool: 'fleet-test', name: 'github-agent' },
  profileConfigVersion: 1,
  status: 'pending',
  clientRef: null,
  claim: { freeArgs: ['issue', 'list'], hostname: 'node-exec', cwd: '/home/user', cliVersion: '0.1.0', subcommand: 'run' },
  peer: '127.0.0.1',
  bindingHash: 'b'.repeat(64),
  decidedBy: null,
  openedLease: false,
  createdAt: now,
  decidedAt: null,
  collectableUntil: null,
  collectedAt: null,
  expiresAt: '2026-11-20T08:10:00.000Z',
  secretVersion: null,
  refusal: null,
  report: null,
};

const detail = {
  release,
  profile: { description: '', target: profile.target, command: profile.command, configVersion: 1, deletedAt: null },
  secret: { releaseMode: 'lease', currentVersion: 3, revoked: false },
  grant: { mode: 'lease', leaseSeconds: 3600, leaseUntil: null, leaseLive: false },
  effectiveMode: 'lease',
  leaseWouldOpen: { seconds: 3600 },
  bindingCurrent: true,
};

const approvedDetail = {
  ...detail,
  release: { ...release, status: 'approved', decidedBy: 'owner', openedLease: true, decidedAt: now, collectableUntil: '2026-11-20T08:02:00.000Z' },
  grant: { ...detail.grant, leaseUntil: '2026-11-20T09:00:00.000Z', leaseLive: true },
  leaseWouldOpen: null,
};

const routes: Readonly<Record<string, unknown>> = {
  'GET /api/releases': [release],
  [`GET /api/releases/${releaseId}`]: detail,
  [`POST /api/releases/${releaseId}/approve`]: approvedDetail,
  [`POST /api/releases/${releaseId}/reject`]: { ...release, status: 'rejected', decidedBy: 'owner', decidedAt: now },
  [`POST /api/release-profiles/${profileId}/grants/${deviceId}/end-lease`]: { profile, grant: { ...grant, leaseUntil: null, leaseLive: false } },
  'GET /api/secrets': [secret],
  'GET /api/release-profiles': [profile, helperProfile],
  'POST /api/release-profiles': { profile, warnings: [{ reason: 'free_args_any', message: 'the device may append any arguments' }] },
  [`GET /api/release-profiles/${profileId}`]: { profile, releases: [] },
  [`PATCH /api/release-profiles/${profileId}`]: {
    profile: { ...profile, configVersion: 2 },
    warnings: [{ reason: 'grants_affected', message: 'the change ends the leases of these credentials', credentials: ['node-exec'] }],
  },
  [`DELETE /api/release-profiles/${profileId}`]: { profile: { ...profile, grants: [], deletedAt: now }, warnings: [] },
  'GET /api/credentials': [
    credential(deviceId, 'node-exec', {
      releaseGrants: [
        { profileId, profile: 'gh-fleet', mode: 'lease', releasesPerDay: 500, leaseUntil: '2026-11-20T09:00:00.000Z' },
        { profileId: helperProfile.id, profile: 'kube', mode: 'approval', releasesPerDay: 500, leaseUntil: null },
      ],
    }),
    credential(retiredId, 'node-exec', { revokedAt: now }),
    credential(twinId, 'twin'),
    credential('00000000-0000-4000-8000-000000000074', 'twin'),
  ],
  'GET /api/connections': [],
  [`PUT /api/release-profiles/${profileId}/grants/${deviceId}`]: { profile, grant },
  [`DELETE /api/release-profiles/${profileId}/grants/${deviceId}`]: { profile: { ...profile, grants: [] }, grant: { ...grant, removedAt: now } },
};

interface Seen {
  method: string;
  path: string;
  body: unknown;
}

interface Failure {
  status: number;
  error: { code: string; message: string; details?: unknown };
}

const router = (seen: Seen[], overrides: Readonly<Record<string, unknown>>, shown: { now: () => string; at: string[] }, failures: Readonly<Record<string, Failure>> = {}): typeof fetch =>
  vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url);
    const method = init?.method ?? 'GET';
    seen.push({ method, path: `${url.pathname}${url.search}`, body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined });
    shown.at.push(shown.now());
    const key = `${method} ${url.pathname}${url.search}`;
    const failure = failures[key];
    if (failure !== undefined) return Promise.resolve(new Response(JSON.stringify({ ok: false, error: failure.error }), { status: failure.status }));
    const data = Object.hasOwn(overrides, key) ? overrides[key] : routes[key];
    return Promise.resolve(
      new Response(JSON.stringify(data === undefined ? { ok: false, error: { code: 'not_found', message: `no fixture for ${key}` } } : { ok: true, data }), {
        status: data === undefined ? 404 : 200,
      }),
    );
  });

const tempDirs: string[] = [];

afterEach(async () => {
  vi.restoreAllMocks();
  process.exitCode = 0;
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

const envelopeSchema = z.looseObject({ ok: z.boolean(), data: z.unknown().optional(), error: z.looseObject({ code: z.string(), details: z.unknown().optional() }).optional() });

interface ZtabOptions {
  json?: boolean;
  routes?: Readonly<Record<string, unknown>>;
  failures?: Readonly<Record<string, Failure>>;
  answer?: string | null;
}

const ztab = async (args: readonly string[], options: ZtabOptions = {}) => {
  const dir = await mkdtemp(join(tmpdir(), 'ztab-release-cli-'));
  tempDirs.push(dir);
  const tokenFile = join(dir, 'owner-token');
  await writeFile(tokenFile, `${ownerToken}\n`, { mode: 0o600 });
  const seen: Seen[] = [];
  const out: string[] = [];
  const stderr: string[] = [];
  const asked: string[] = [];
  const shownAt: string[] = [];
  vi.spyOn(console, 'log').mockImplementation((line: unknown) => {
    out.push(String(line));
  });
  vi.spyOn(console, 'error').mockImplementation((line: unknown) => {
    stderr.push(String(line));
  });
  const answer = options.answer ?? null;
  try {
    await runCli(['node', 'ztab', ...(options.json === false ? [] : ['--json']), ...args], {
      env: { ZTAB_OWNER_TOKEN_FILE: tokenFile },
      fetchImpl: router(seen, options.routes ?? {}, { now: () => out.join('\n'), at: shownAt }, options.failures),
      approval: {
        interactive: answer !== null,
        ask: (question) => {
          asked.push(`${question} after ${String(seen.length)} requests`);
          return Promise.resolve(answer ?? '');
        },
        show: (text) => {
          out.push(text);
        },
      },
    });
  } finally {
    vi.restoreAllMocks();
  }
  const stdout = out.join('\n');
  return { seen, shownAt, stdout, stderr, asked, envelope: options.json === false ? null : envelopeSchema.parse(JSON.parse(stdout)), exitCode: process.exitCode };
};

const calls = (seen: readonly Seen[]): string[] => seen.map((call) => `${call.method} ${call.path}`);

const rowsOf = (text: string): Record<string, string> =>
  Object.fromEntries(text.split('\n').flatMap((line) => {
    const row = /^(\S(?:.*?\S)?) {2,}(\S.*)$/u.exec(line);
    return row?.[1] === undefined || row[2] === undefined ? [] : [[row[1], row[2]]];
  }));

const reason = (envelope: z.output<typeof envelopeSchema> | null): unknown => z.looseObject({ reason: z.unknown() }).safeParse(envelope?.error?.details).data?.reason;

describe('ztab release profile', () => {
  it('creates a profile from the target grammar and the command flags, resolving the secret by name', async () => {
    const run = await ztab([
      'release',
      'profile',
      'create',
      'gh-fleet',
      '--secret',
      'fleet-test/github-agent',
      '--target',
      'env:GH_TOKEN',
      '--exec',
      '/usr/bin/gh',
      '--args-json',
      '["api"]',
      '--free-args',
      'any',
      '--max-run',
      '10m',
      '--description',
      'gh on the fleet devices',
    ]);
    expect(calls(run.seen)).toEqual(['GET /api/secrets', 'POST /api/release-profiles']);
    expect(run.seen[1]?.body).toEqual({
      name: 'gh-fleet',
      secretId,
      target: { kind: 'env', name: 'GH_TOKEN' },
      command: { executable: '/usr/bin/gh', sha256: null, fixedArgs: ['api'], freeArgs: 'any', maxRunSeconds: 600 },
      description: 'gh on the fleet devices',
    });
    expect(run.envelope).toMatchObject({ ok: true, data: { profile: { name: 'gh-fleet' }, warnings: [{ reason: 'free_args_any' }] } });

    const helper = await ztab(['release', 'profile', 'create', 'kube', '--secret', 'fleet-test/github-agent', '--target', 'kubectl-exec-credential:10m'], { json: false });
    expect(helper.seen[1]?.body).toEqual({ name: 'kube', secretId, target: { kind: 'kubectl_exec_credential', expirySeconds: 600 }, command: null });
    expect(helper.stdout).toContain('target            env:GH_TOKEN');
    expect(helper.stdout).toContain('warning  the device may append any arguments');

    const argv = await ztab(['release', 'profile', 'create', 'argv', '--secret', 'fleet-test/github-agent', '--target', 'arg', '--exec', '/usr/bin/x', '--args-json', '["{{ztab:value}}"]', '--acknowledge-argv']);
    expect(argv.seen[1]?.body).toMatchObject({ target: { kind: 'arg' }, argvAcknowledged: true });
  });

  it('refuses bad local input before any write and an unknown secret by name', async () => {
    const badTarget = await ztab(['release', 'profile', 'create', 'x', '--secret', 'fleet-test/github-agent', '--target', 'shell']);
    expect([calls(badTarget.seen), reason(badTarget.envelope), badTarget.exitCode]).toEqual([['GET /api/secrets'], 'target_invalid', 2]);
    const noExec = await ztab(['release', 'profile', 'create', 'x', '--secret', 'fleet-test/github-agent', '--target', 'env:X', '--free-args', 'any']);
    expect(reason(noExec.envelope)).toBe('exec_required');
    const unknown = await ztab(['release', 'profile', 'create', 'x', '--secret', 'fleet-test/nope', '--target', 'stdout']);
    expect([calls(unknown.seen), unknown.envelope?.error?.code, unknown.exitCode]).toEqual([['GET /api/secrets'], 'not_found', 5]);
    const badFlag = await ztab(['release', 'profile', 'create', 'x', '--secret', 'fleet-test/github-agent', '--target', 'stdout', '--free-args', 'some']);
    expect([calls(badFlag.seen), badFlag.envelope?.error?.code]).toEqual([[], 'validation']);
  });

  it('lists, shows, changes and deletes profiles by name', async () => {
    const listed = await ztab(['release', 'profile', 'list'], { json: false });
    expect(listed.stdout.split('\n')).toEqual([
      'gh-fleet  fleet-test/github-agent env:GH_TOKEN /usr/bin/gh  grants: node-exec(lease)',
      'kube  fleet-test/github-agent kubectl-exec-credential:10m  grants: —',
    ]);
    const empty = await ztab(['release', 'profile', 'list'], { json: false, routes: { 'GET /api/release-profiles': [] } });
    expect(empty.stdout).toBe('No release profiles.');

    const shown = await ztab(['release', 'profile', 'show', 'gh-fleet'], { json: false });
    expect(calls(shown.seen)).toEqual(['GET /api/release-profiles', `GET /api/release-profiles/${profileId}`]);
    expect(shown.stdout).toContain('grants            node-exec lease 1h 500/day lease until 2026-11-20T09:00:00.000Z');
    expect(shown.stdout).toContain('maxRun            10m');
    expect(shown.stdout).toContain('releases          0');
    const shownHelper = await ztab(['release', 'profile', 'show', 'kube'], {
      json: false,
      routes: { [`GET /api/release-profiles/${helperProfile.id}`]: { profile: { ...helperProfile, description: '', deletedAt: now }, releases: [] } },
    });
    expect(shownHelper.stdout).toContain('command           — (the CLI answers a helper protocol)');
    expect(shownHelper.stdout).toContain(`status            deleted ${now}`);
    const missing = await ztab(['release', 'profile', 'show', 'nope']);
    expect([missing.envelope?.error?.code, missing.exitCode]).toEqual(['not_found', 5]);

    const changed = await ztab(['release', 'profile', 'set', 'gh-fleet', '--free-args', 'none', '--sha256', 'c'.repeat(64)], { json: false });
    expect(changed.seen[1]).toEqual({
      method: 'PATCH',
      path: `/api/release-profiles/${profileId}`,
      body: { command: { executable: '/usr/bin/gh', sha256: 'c'.repeat(64), fixedArgs: ['api'], freeArgs: 'none', maxRunSeconds: 600 } },
    });
    expect(changed.stdout).toContain('warning  the change ends the leases of these credentials: node-exec');
    const retarget = await ztab(['release', 'profile', 'set', 'gh-fleet', '--target', 'stdout', '--description', 'print it', '--acknowledge-argv']);
    expect(retarget.seen[1]?.body).toEqual({ target: { kind: 'stdout' }, command: null, argvAcknowledged: true, description: 'print it' });
    const nothing = await ztab(['release', 'profile', 'set', 'gh-fleet']);
    expect([calls(nothing.seen), reason(nothing.envelope)]).toEqual([['GET /api/release-profiles'], 'no_change']);
    const setMissing = await ztab(['release', 'profile', 'set', 'nope', '--description', 'x']);
    expect(setMissing.envelope?.error?.code).toBe('not_found');
    const setBadFlag = await ztab(['release', 'profile', 'set', 'gh-fleet', '--free-args', 'some']);
    expect([calls(setBadFlag.seen), setBadFlag.envelope?.error?.code]).toEqual([[], 'validation']);

    const deleted = await ztab(['release', 'profile', 'delete', 'gh-fleet'], { json: false });
    expect(calls(deleted.seen)).toEqual(['GET /api/release-profiles', `DELETE /api/release-profiles/${profileId}`]);
    expect(deleted.stdout).toContain(`status            deleted ${now}`);
  });
});

describe('ztab release grant and ungrant', () => {
  it('grants a profile to an unrevoked credential by name with a lease length and a daily bucket', async () => {
    const run = await ztab(['release', 'grant', 'gh-fleet', '--cred', 'node-exec', '--mode', 'lease', '--lease', '1h', '--per-day', '50'], { json: false });
    expect(calls(run.seen)).toEqual(['GET /api/release-profiles', 'GET /api/credentials', `PUT /api/release-profiles/${profileId}/grants/${deviceId}`]);
    expect(run.seen[2]?.body).toEqual({ mode: 'lease', leaseSeconds: 3600, releasesPerDay: 50 });
    expect(run.stdout.split('\n')).toEqual([
      'profile     gh-fleet',
      'credential  node-exec',
      'mode        lease',
      'lease       1h',
      'perDay      500',
      'status      granted',
    ]);
    const byId = await ztab(['release', 'grant', 'gh-fleet', '--cred', deviceId, '--mode', 'approval']);
    expect(byId.seen[2]?.body).toEqual({ mode: 'approval' });
  });

  it('refuses an ambiguous or unknown credential, an unknown profile and malformed numbers before the PUT', async () => {
    const twin = await ztab(['release', 'grant', 'gh-fleet', '--cred', 'twin', '--mode', 'approval']);
    expect([calls(twin.seen).at(-1), reason(twin.envelope)]).toEqual(['GET /api/credentials', 'credential_ambiguous']);
    const unknown = await ztab(['release', 'grant', 'gh-fleet', '--cred', 'nobody', '--mode', 'approval']);
    expect([unknown.envelope?.error?.code, unknown.exitCode]).toEqual(['not_found', 5]);
    const noProfile = await ztab(['release', 'grant', 'nope', '--cred', 'node-exec', '--mode', 'approval']);
    expect([calls(noProfile.seen), noProfile.envelope?.error?.code]).toEqual([['GET /api/release-profiles'], 'not_found']);
    const badLease = await ztab(['release', 'grant', 'gh-fleet', '--cred', 'node-exec', '--mode', 'lease', '--lease', 'soon']);
    expect([calls(badLease.seen), reason(badLease.envelope)]).toEqual([[], 'duration_invalid']);
    const badCount = await ztab(['release', 'grant', 'gh-fleet', '--cred', 'node-exec', '--mode', 'approval', '--per-day', '0']);
    expect([calls(badCount.seen), reason(badCount.envelope)]).toEqual([[], 'count_invalid']);
    const badMode = await ztab(['release', 'grant', 'gh-fleet', '--cred', 'node-exec', '--mode', 'auto']);
    expect([calls(badMode.seen), badMode.envelope?.error?.code]).toEqual([[], 'validation']);
    const listFails = await ztab(['release', 'grant', 'gh-fleet', '--cred', 'node-exec', '--mode', 'approval'], { routes: { 'GET /api/credentials': undefined } });
    expect(listFails.envelope?.error?.code).toBe('not_found');
  });

  it('removes a grant named by credential name or id from the profile grants', async () => {
    const run = await ztab(['release', 'ungrant', 'gh-fleet', '--cred', 'node-exec'], { json: false });
    expect(calls(run.seen)).toEqual(['GET /api/release-profiles', `DELETE /api/release-profiles/${profileId}/grants/${deviceId}`]);
    expect(run.stdout).toContain(`status      removed ${now}`);
    const byId = await ztab(['release', 'ungrant', 'gh-fleet', '--cred', deviceId]);
    expect(byId.envelope).toMatchObject({ ok: true, data: { grant: { removedAt: now } } });
    const notGranted = await ztab(['release', 'ungrant', 'kube', '--cred', 'node-exec']);
    expect([calls(notGranted.seen), notGranted.envelope?.error?.code]).toEqual([['GET /api/release-profiles'], 'not_found']);
    const twice = { ...profile, grants: [grant, { ...grant, credentialId: twinId }] };
    const ambiguous = await ztab(['release', 'ungrant', 'gh-fleet', '--cred', 'node-exec'], { routes: { 'GET /api/release-profiles': [twice] } });
    expect(reason(ambiguous.envelope)).toBe('credential_ambiguous');
    const noProfile = await ztab(['release', 'ungrant', 'nope', '--cred', 'node-exec']);
    expect(noProfile.envelope?.error?.code).toBe('not_found');
  });
});

describe('ztab cred list with release grants', () => {
  it('prints the release grants of a credential after its other columns and carries them in the JSON envelope', async () => {
    const human = await ztab(['cred', 'list'], { json: false });
    expect(human.stdout.split('\n')[0]).toBe(
      `${deviceId}  approval node-exec  connection: —  status: active  expires: never  release: gh-fleet(lease lease until 2026-11-20T09:00:00.000Z) kube(approval)`,
    );
    expect(human.stdout.split('\n')[2]).toBe(`${twinId}  approval twin  connection: —  status: active  expires: never`);
    const json = await ztab(['cred', 'list']);
    expect(z.tuple([z.looseObject({ releaseGrants: z.looseObject({ profile: z.string() }).array() })], z.unknown()).parse(json.envelope?.data)[0].releaseGrants.map((entry) => entry.profile)).toEqual([
      'gh-fleet',
      'kube',
    ]);
  });
});

describe('ztab release pending, history, approve, reject and lease end', () => {
  it('lists no pending release and the history filtered by profile and credential names or ids', async () => {
    const none = await ztab(['release', 'pending'], { json: false, routes: { 'GET /api/releases?status=pending': [] } });
    expect(none.stdout).toBe('No releases.');
    const byName = await ztab(['release', 'history', '--profile', 'gh-fleet', '--cred', 'node-exec'], {
      json: false,
      routes: { [`GET /api/releases?profile=${profileId}&credential=${deviceId}`]: [{ ...release, status: 'collected', secretVersion: 3, decidedBy: 'lease', decidedAt: now }] },
    });
    expect(calls(byName.seen)).toEqual(['GET /api/release-profiles', 'GET /api/credentials', `GET /api/releases?profile=${profileId}&credential=${deviceId}`]);
    expect(byName.stdout).toContain(`collected  node-exec  gh-fleet  fleet-test/github-agent v3  ${now}  decided: lease ${now}`);
    const byId = await ztab(['release', 'history', '--profile', profileId, '--cred', retiredId], { routes: { [`GET /api/releases?profile=${profileId}&credential=${retiredId}`]: [] } });
    expect([calls(byId.seen), byId.envelope?.ok]).toEqual([[`GET /api/releases?profile=${profileId}&credential=${retiredId}`], true]);
    const all = await ztab(['release', 'history']);
    expect(calls(all.seen)).toEqual(['GET /api/releases']);
    const unknown = await ztab(['release', 'history', '--profile', 'nope']);
    expect([calls(unknown.seen), unknown.envelope?.error?.code]).toEqual([['GET /api/release-profiles'], 'not_found']);
    const unknownCred = await ztab(['release', 'history', '--cred', 'nobody']);
    expect(unknownCred.envelope?.error?.code).toBe('not_found');
    const emptyFlag = await ztab(['release', 'history', '--profile', '']);
    expect([calls(emptyFlag.seen), emptyFlag.envelope?.error?.code]).toEqual([[], 'validation']);
  });

  it('sends no approval without --hash unless a terminal rendered the binding and the owner confirmed it (N-1)', async () => {
    for (const run of [await ztab(['release', 'approve', releaseId]), await ztab(['release', 'approve', releaseId], { json: false })]) {
      expect([calls(run.seen), run.exitCode]).toEqual([[], 2]);
    }
    const scripted = await ztab(['release', 'approve', releaseId]);
    expect([scripted.envelope?.error?.code, reason(scripted.envelope)]).toEqual(['validation', 'hash_required']);
    const jsonOnTerminal = await ztab(['release', 'approve', releaseId], { answer: 'y' });
    expect([calls(jsonOnTerminal.seen), reason(jsonOnTerminal.envelope)]).toEqual([[], 'hash_required']);

    const declined = await ztab(['release', 'approve', releaseId], { json: false, answer: 'n' });
    expect([calls(declined.seen), declined.exitCode]).toEqual([[`GET /api/releases/${releaseId}`], 2]);
    const silent = await ztab(['release', 'approve', releaseId], { json: false, answer: '' });
    expect(calls(silent.seen)).toEqual([`GET /api/releases/${releaseId}`]);
  });

  it('renders the binding on a terminal before the approval leaves and sends the hash it rendered, opening the lease unless --no-lease', async () => {
    const shown = await ztab(['release', 'approve', releaseId], { json: false, answer: 'yes' });
    expect(calls(shown.seen)).toEqual([`GET /api/releases/${releaseId}`, `POST /api/releases/${releaseId}/approve`]);
    expect(shown.seen[1]?.body).toEqual({ expectedReleaseHash: 'b'.repeat(64) });
    expect(shown.asked).toEqual([`Approve release ${releaseId} with bindingHash ${'b'.repeat(64)}? [y/N]  after 1 requests`]);
    const renderedBeforePost = shown.shownAt[1] ?? '';
    expect(renderedBeforePost.split('\n')[0]).toBe('Approving gives this device the value. It cannot be taken back.');
    expect(rowsOf(renderedBeforePost)).toMatchObject({
      device: `node-exec (${deviceId})`,
      target: 'env:GH_TOKEN',
      executable: '/usr/bin/gh',
      fixedArgs: '["api"]',
      lease: 'approval opens 1h from the approval',
      bindingHash: 'b'.repeat(64),
      'not approved: pool': 'fleet-test',
      'not approved: version': 'v3 now; the device receives the version current at its collect',
      'untrusted freeArgs': '["issue","list"]',
      'untrusted host': 'node-exec',
    });
    expect(rowsOf(shown.stdout.slice(renderedBeforePost.length)).decided).toBe(`owner (opened a lease) ${now}`);
    const noLease = await ztab(['release', 'approve', releaseId, '--no-lease'], { json: false, answer: 'y' });
    expect(noLease.seen[1]?.body).toEqual({ expectedReleaseHash: 'b'.repeat(64), openLease: false });
    const missing = await ztab(['release', 'approve', profileId], { json: false, answer: 'y' });
    expect([calls(missing.seen), missing.exitCode]).toEqual([[`GET /api/releases/${profileId}`], 5]);
  });

  it('approves with --hash in one request and lets the bridge refuse a hash that no longer matches (exit 22)', async () => {
    const hashed = await ztab(['release', 'approve', releaseId, '--hash', 'b'.repeat(64), '--no-lease']);
    expect(calls(hashed.seen)).toEqual([`POST /api/releases/${releaseId}/approve`]);
    expect(hashed.seen[0]?.body).toEqual({ expectedReleaseHash: 'b'.repeat(64), openLease: false });
    expect(hashed.envelope).toMatchObject({ ok: true, data: { release: { status: 'approved' } } });
    const changed = await ztab(['release', 'approve', releaseId, '--hash', 'c'.repeat(64)], {
      failures: {
        [`POST /api/releases/${releaseId}/approve`]: { status: 409, error: { code: 'approval_invalid', message: 'The release no longer matches what was rendered', details: { reason: 'release_hash_mismatch' } } },
      },
    });
    expect([calls(changed.seen), changed.envelope?.error?.code, changed.exitCode]).toEqual([[`POST /api/releases/${releaseId}/approve`], 'approval_invalid', 22]);
    const malformed = await ztab(['release', 'approve', releaseId, '--hash', 'B'.repeat(64)]);
    expect([calls(malformed.seen), reason(malformed.envelope), malformed.exitCode]).toEqual([[], 'hash_invalid', 2]);
  });

  it('prints every pending binding in full with the command that approves it, and the owner status of one release', async () => {
    const pending = await ztab(['release', 'pending'], { json: false, routes: { 'GET /api/releases?status=pending': [release] } });
    expect(calls(pending.seen)).toEqual(['GET /api/releases?status=pending', `GET /api/releases/${releaseId}`]);
    expect(rowsOf(pending.stdout)).toMatchObject({ target: 'env:GH_TOKEN', lease: 'approval opens 1h from the approval', bindingHash: 'b'.repeat(64), 'untrusted cwd': '/home/user' });
    expect(pending.stdout).toContain(`approve with: ztab release approve ${releaseId} --hash ${'b'.repeat(64)}`);
    const pendingJson = await ztab(['release', 'pending'], { routes: { 'GET /api/releases?status=pending': [release] } });
    expect([calls(pendingJson.seen), pendingJson.envelope?.data]).toEqual([['GET /api/releases?status=pending'], [release]]);
    const status = await ztab(['--as-owner', 'release', 'status', releaseId], { json: false });
    expect(rowsOf(status.stdout)).toMatchObject({ bindingHash: 'b'.repeat(64), lease: 'approval opens 1h from the approval', 'not approved: version': 'v3 now; the device receives the version current at its collect' });
  });

  it('says a release whose binding moved after the request has to be requested again, prints no approve command for it and sends nothing on a terminal', async () => {
    const moved = { ...detail, bindingCurrent: false, leaseWouldOpen: null };
    const movedLine = 'changed after the request: the grant, the release mode or the lease bound moved; approving is refused, the device has to request again';
    const pending = await ztab(['release', 'pending'], { json: false, routes: { 'GET /api/releases?status=pending': [release], [`GET /api/releases/${releaseId}`]: moved } });
    expect(rowsOf(pending.stdout)).toMatchObject({ binding: movedLine, lease: '—' });
    expect(pending.stdout).not.toContain('approve with:');
    const terminal = await ztab(['release', 'approve', releaseId], { json: false, answer: 'y', routes: { [`GET /api/releases/${releaseId}`]: moved } });
    expect([calls(terminal.seen), terminal.asked, terminal.envelope?.error?.code ?? null, terminal.exitCode]).toEqual([[`GET /api/releases/${releaseId}`], [], null, 22]);
    expect(rowsOf(terminal.stdout)).toMatchObject({ binding: movedLine });
    expect(terminal.stderr).toEqual([
      'error(approval_invalid): The release changed after it was requested; the device has to request again',
      'reason: release_binding_changed',
    ]);
  });

  it('renders a pending binding with the lease an approval would open, a purged claim and a refusal', () => {
    const rows = new Map(releaseDetailRows(releaseDetailOutputSchema.parse({ ...detail, release: { ...release, claim: null, refusal: { code: 'forbidden', reason: 'release_disabled' } } })));
    expect([rows.get('lease'), rows.get('claim'), rows.get('refusal'), rows.get('decided')]).toEqual([
      'approval opens 1h from the approval',
      '— (purged)',
      'forbidden release_disabled',
      '—',
    ]);
    const helper = new Map(
      releaseDetailRows(
        releaseDetailOutputSchema.parse({
          ...detail,
          profile: { ...detail.profile, target: { kind: 'stdout' }, command: null },
          grant: null,
          effectiveMode: null,
          leaseWouldOpen: null,
          release: { ...release, claim: { ...release.claim, freeArgs: [] } },
        }),
      ),
    );
    expect([helper.get('executable'), helper.get('mode'), helper.get('lease'), helper.get('untrusted freeArgs')]).toEqual([undefined, '—', '—', '—']);
  });

  it('rejects a release and ends a lease of a granted credential by name', async () => {
    const rejected = await ztab(['release', 'reject', releaseId], { json: false });
    expect(rejected.stdout).toContain(`${releaseId}  rejected`);
    const ended = await ztab(['release', 'lease', 'end', 'gh-fleet', '--cred', 'node-exec'], { json: false });
    expect(calls(ended.seen)).toEqual(['GET /api/release-profiles', `POST /api/release-profiles/${profileId}/grants/${deviceId}/end-lease`]);
    expect(ended.stdout).toContain('status      granted');
    const notGranted = await ztab(['release', 'lease', 'end', 'kube', '--cred', 'node-exec']);
    expect([calls(notGranted.seen), notGranted.envelope?.error?.code]).toEqual([['GET /api/release-profiles'], 'not_found']);
    const noProfile = await ztab(['release', 'lease', 'end', 'nope', '--cred', 'node-exec']);
    expect(noProfile.envelope?.error?.code).toBe('not_found');
    const emptyCred = await ztab(['release', 'lease', 'end', 'gh-fleet', '--cred', '']);
    expect([calls(emptyCred.seen), emptyCred.envelope?.error?.code]).toEqual([[], 'validation']);
  });
});

type Detail = ReleaseDetailOutput;

interface Shown {
  detail: Detail;
  maxLeaseSeconds: number;
}

const boundText = ({ detail: shown, maxLeaseSeconds }: Shown): string => {
  if (shown.grant === null || shown.release.claim === null) throw new Error('the fixture is approvable');
  return releaseBindingText(
    releaseBindingOf(
      {
        credentialId: shown.release.credential.id,
        profileId: shown.release.profile.id,
        profileConfigVersion: shown.profile.configVersion,
        secretId: shown.release.secret.id,
        releaseMode: shown.secret.releaseMode,
        grant: shown.grant,
        claim: shown.release.claim,
      },
      { maxLeaseSeconds },
    ),
  );
};

const commandOf = (shown: Detail) => {
  if (shown.profile.command === null) throw new Error('the fixture runs a command');
  return shown.profile.command;
};

const ownerEdit =
  (edit: (shown: Detail) => Detail) =>
  (shown: Shown): Shown => ({ ...shown, detail: edit(shown.detail) });

const operatorBound =
  (maxLeaseSeconds: number) =>
  ({ detail: shown }: Shown): Shown => {
    const seconds = shown.grant === null ? null : releaseLeaseLength(shown.grant, { maxLeaseSeconds });
    return { maxLeaseSeconds, detail: { ...shown, leaseWouldOpen: shown.leaseWouldOpen === null || seconds === null ? null : { seconds } } };
  };

const ownerChanges: ReadonlyArray<readonly [string, (shown: Shown) => Shown]> = [
  ['a rotation or rollback', ownerEdit((shown) => ({ ...shown, secret: { ...shown.secret, currentVersion: shown.secret.currentVersion + 1 } }))],
  ['a pool move', ownerEdit((shown) => ({ ...shown, release: { ...shown.release, secret: { ...shown.release.secret, pool: 'moved-pool' } } }))],
  ['a target change', ownerEdit((shown) => ({ ...shown, profile: { ...shown.profile, target: { kind: 'env', name: 'OTHER_TOKEN' }, configVersion: shown.profile.configVersion + 1 } }))],
  ['an executable change', ownerEdit((shown) => ({ ...shown, profile: { ...shown.profile, command: { ...commandOf(shown), executable: '/opt/gh' }, configVersion: shown.profile.configVersion + 1 } }))],
  ['a fixed argument change', ownerEdit((shown) => ({ ...shown, profile: { ...shown.profile, command: { ...commandOf(shown), fixedArgs: ['repo'] }, configVersion: shown.profile.configVersion + 1 } }))],
  ['a release mode change', ownerEdit((shown) => ({ ...shown, secret: { ...shown.secret, releaseMode: 'approval' }, effectiveMode: 'approval', leaseWouldOpen: null }))],
  ['a grant mode change', ownerEdit((shown) => ({ ...shown, grant: { mode: 'approval', leaseSeconds: null, leaseUntil: null, leaseLive: false }, effectiveMode: 'approval', leaseWouldOpen: null }))],
  ['a lease length change', ownerEdit((shown) => ({ ...shown, grant: { mode: 'lease', leaseSeconds: 1800, leaseUntil: null, leaseLive: false }, leaseWouldOpen: { seconds: 1800 } }))],
  ['a raised lease bound', operatorBound(28_800)],
  ['a lowered lease bound', operatorBound(600)],
];

const releaseStateRows = new Set(['id', 'status', 'binding', 'decided', 'refusal']);
const boundRows = new Set(['device', 'profile', 'secret', 'target', 'executable', 'fixedArgs', 'mode', 'lease', 'bindingHash']);
const isInformation = (label: string): boolean => label.startsWith(`${RELEASE_INFORMATION_PREFIX} `);
const isUntrusted = (label: string): boolean => label.startsWith('untrusted ') || label === 'claim';

describe('the trusted lane of the CLI release detail (N-8)', () => {
  const rendered: Shown = {
    detail: releaseDetailOutputSchema.parse({ ...detail, grant: { ...detail.grant, leaseSeconds: 28_800 }, leaseWouldOpen: { seconds: 3600 } }),
    maxLeaseSeconds: 3600,
  };

  it('classifies every row as bound by the hash, the release itself, information or untrusted', () => {
    for (const [label] of [...releaseDetailRows(rendered.detail), ...releaseDetailRows({ ...rendered.detail, bindingCurrent: false, leaseWouldOpen: null })]) {
      expect([boundRows.has(label), releaseStateRows.has(label), isInformation(label), isUntrusted(label)].filter(Boolean), label).toHaveLength(1);
    }
    expect(releaseDetailRows(rendered.detail).filter(([label]) => isInformation(label)).map(([label]) => label)).toEqual([`${RELEASE_INFORMATION_PREFIX} pool`, `${RELEASE_INFORMATION_PREFIX} version`]);
  });

  it.each(ownerChanges)('after %s between render and approve, every changed trusted row either changes the hash or is marked as not approved', (_change, change) => {
    const changed = change(rendered);
    const before = new Map(releaseDetailRows(rendered.detail));
    const differing = releaseDetailRows(releaseDetailOutputSchema.parse(changed.detail)).filter(([label, value]) => !isUntrusted(label) && before.get(label) !== value);
    expect(differing.length, 'the change shows on the detail').toBeGreaterThan(0);
    const hashChanged = boundText(changed) !== boundText(rendered);
    for (const [label] of differing) expect(hashChanged || isInformation(label), `${label} after ${_change}`).toBe(true);
  });

  it('leaves the hash unchanged exactly for the changes it shows only as information', () => {
    expect(ownerChanges.filter(([, change]) => boundText(change(rendered)) === boundText(rendered)).map(([name]) => name)).toEqual(['a rotation or rollback', 'a pool move']);
  });
});

describe('ztab secrets available with a release mode (N-9)', () => {
  it('names the release mode of a releasable secret and leaves an off secret line as in v3 before the v5 effective approval', () => {
    const parsed = secretsAvailableOutputSchema.parse([{ pool: 'fleet-test', name: 'github-agent', placement: secret.placement, hosts: secret.hosts, approvalPolicy: 'batch' }])[0];
    if (parsed === undefined) throw new Error('no listed secret');
    const listed = withEffectiveApproval(parsed);
    expect(availableSecretSummary(listed)).toBe('fleet-test/github-agent  batch header:Authorization:bearer https://api.github.com  call: unknown');
    expect(availableSecretSummary({ ...listed, releaseMode: 'lease' })).toBe('fleet-test/github-agent  batch header:Authorization:bearer https://api.github.com  release: lease  call: unknown');
  });
});

describe('terminal approval io', () => {
  it('counts as interactive only when stdin and stdout are terminals and shows the binding on stdout', () => {
    const shown: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((line: unknown) => {
      shown.push(String(line));
    });
    const io = terminalApprovalIo();
    io.show('binding');
    expect([io.interactive, shown]).toEqual([process.stdin.isTTY && process.stdout.isTTY, ['binding']]);
  });
});

describe('release command surface', () => {
  it('registers the owner profile, grant and approval commands and the device list, run, helpers, print and status', () => {
    expect(cliSurface().commands.filter((command) => command.startsWith('release '))).toEqual([
      'release profile create',
      'release profile list',
      'release profile show',
      'release profile set',
      'release profile delete',
      'release grant',
      'release ungrant',
      'release pending',
      'release history',
      'release approve',
      'release reject',
      'release lease end',
      'release list',
      'release run',
      'release exec-credential',
      'release git-credential',
      'release print',
      'release status',
    ]);
  });
});

describe('every release command refuses a plain http server that is not loopback (N-11)', () => {
  const agentToken = 'ztab_00000000-0000-4000-8000-000000000071_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
  const argsOf: Readonly<Record<string, readonly string[]>> = {
    'release profile create': ['gh-new', '--secret', 'fleet-test/github-agent', '--target', 'stdout'],
    'release profile list': [],
    'release profile show': ['gh-fleet'],
    'release profile set': ['gh-fleet', '--target', 'stdout'],
    'release profile delete': ['gh-fleet'],
    'release grant': ['gh-fleet', '--cred', 'node-exec', '--mode', 'approval'],
    'release ungrant': ['gh-fleet', '--cred', 'node-exec'],
    'release pending': [],
    'release history': [],
    'release approve': [releaseId, '--hash', 'b'.repeat(64)],
    'release reject': [releaseId],
    'release lease end': ['gh-fleet', '--cred', 'node-exec'],
    'release list': [],
    'release run': ['gh-fleet', '--wait-timeout', '0'],
    'release exec-credential': ['kube', '--wait-timeout', '0'],
    'release git-credential': ['git', 'get', '--wait-timeout', '0'],
    'release print': ['print', '--wait-timeout', '0'],
    'release status': [releaseId],
  };
  const releaseCommands = cliSurface().commands.filter((command) => command.startsWith('release '));

  const jsonOrNull = (line: string): unknown => {
    try {
      const parsed: unknown = JSON.parse(line);
      return parsed;
    } catch {
      return null;
    }
  };

  const ztabAt = async (server: string, command: string) => {
    const dir = await mkdtemp(join(tmpdir(), 'ztab-release-insecure-'));
    tempDirs.push(dir);
    const tokenFile = join(dir, 'owner-token');
    await writeFile(tokenFile, `${ownerToken}\n`, { mode: 0o600 });
    const seen: Seen[] = [];
    const lines: string[] = [];
    const capture = (line: unknown) => {
      lines.push(String(line));
    };
    vi.spyOn(console, 'log').mockImplementation(capture);
    vi.spyOn(console, 'error').mockImplementation(capture);
    try {
      await runCli(['node', 'ztab', '--json', ...command.split(' '), ...(argsOf[command] ?? [])], {
        env: { ZTAB_SERVER: server, ZTAB_TOKEN: agentToken, ZTAB_OWNER_TOKEN_FILE: tokenFile },
        fetchImpl: router(seen, {}, { now: () => '', at: [] }),
        approval: { interactive: false, ask: () => Promise.resolve(''), show: () => {} },
        release: { stdin: Readable.from(['protocol=https\nhost=git.example.test\n\n']), pollMs: 1 },
      });
    } finally {
      vi.restoreAllMocks();
    }
    const envelopes = lines.flatMap((line) => {
      const parsed = envelopeSchema.safeParse(jsonOrNull(line));
      return parsed.success ? [parsed.data] : [];
    });
    const exitCode = process.exitCode;
    process.exitCode = 0;
    return { seen, reasons: envelopes.map(reason), codes: envelopes.map((envelope) => envelope.error?.code ?? null), exitCode };
  };

  it('has arguments for every release command the CLI registers', () => {
    expect(Object.keys(argsOf)).toEqual(releaseCommands);
  });

  it.each(releaseCommands)('%s exits 2 with insecure_server before any request on http://bridge.example.test', async (command) => {
    const refused = await ztabAt('http://bridge.example.test', command);
    expect([refused.exitCode, refused.codes, refused.reasons, refused.seen]).toEqual([2, ['validation'], ['insecure_server'], []]);
  });

  it.each(releaseCommands)('%s still talks to a loopback http server', async (command) => {
    const admitted = await ztabAt('http://127.0.0.1:47310', command);
    expect(admitted.reasons).not.toContain('insecure_server');
    expect(admitted.seen.length).toBeGreaterThan(0);
  });
});
