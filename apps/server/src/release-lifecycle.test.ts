import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inspect } from 'node:util';

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { migrate } from '#adapters/db/migrate.js';
import {
  API_ROUTE_DOCS,
  API_ROUTES,
  apiRouteCallers,
  credentialIssueOutputSchema,
  registryReleasesOutputSchema,
  releaseAgentDetailOutputSchema,
  releaseCollectOutputSchema,
  releaseDetailOutputSchema,
  releaseProfileChangeOutputSchema,
  releasePublicSchema,
  releasesListOutputSchema,
  type NotificationEvent,
} from '#core/contract/index.js';
import { isoPlusSeconds, ok, type Credential } from '#core/domain/index.js';
import { collectRelease, releaseLimitsFrom, serverEnvSchema, sweepReleaseLifecycle } from '#core/server/index.js';

import { exposedForms } from '../../../e2e/scrub-oracle.js';

import { buildApp } from './app.js';
import { compose, type AppDeps } from './composition.js';

const masterKey = Buffer.alloc(32).toString('base64');
const start = '2026-11-20T08:00:00.000Z';
const bearer = { kind: 'header', name: 'Authorization', scheme: 'bearer' };
const claim = { freeArgs: [], hostname: 'node-exec', cwd: '/home/user', cliVersion: '0.1.0', subcommand: 'print' };

const envelopeSchema = z.discriminatedUnion('ok', [
  z.object({ ok: z.literal(true), data: z.unknown() }),
  z.object({ ok: z.literal(false), error: z.object({ code: z.string(), message: z.string(), details: z.unknown().optional() }) }),
]);
const idSchema = z.looseObject({ id: z.uuid() });
const createdSecretSchema = z.looseObject({ secret: idSchema });
const secretViewSchema = z.looseObject({ lastUsedAt: z.string().nullable() });

interface Call {
  status: number;
  text: string;
  headers: Headers;
  envelope: z.output<typeof envelopeSchema>;
}

type Requester = (token: string, method: string, path: string, body?: unknown) => Promise<Call>;

let now = start;
let deps: AppDeps;
let ownerToken = '';
let request: Requester;
let worldCount = 0;
let dataDir = '';
let close: () => Promise<void> = () => Promise.resolve();
const surfaces: string[] = [];
const collected: string[] = [];
const planted: string[] = [];
const notified: NotificationEvent[] = [];
const logSpies: { mock: { calls: unknown[][] } }[] = [];
const consoleMethods = ['log', 'info', 'warn', 'error', 'debug', 'trace', 'dir'] as const;

const requester =
  (app: ReturnType<typeof buildApp>, record = true): Requester =>
  async (token, method, path, body) => {
    const response = await app.request(path, {
      method,
      headers: { authorization: `Bearer ${token}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const text = await response.text();
    if (path.endsWith('/collect')) collected.push(text);
    else if (record) surfaces.push(text);
    return { status: response.status, text, headers: response.headers, envelope: envelopeSchema.parse(JSON.parse(text)) };
  };

const owner = (method: string, path: string, body?: unknown): Promise<Call> => request(ownerToken, method, path, body);

const tick = (seconds: number): void => {
  now = isoPlusSeconds(now, seconds);
};

const data = <Schema extends z.ZodType>(result: Call, schema: Schema): z.output<Schema> => {
  if (!result.envelope.ok) throw new Error(`expected ok, got ${result.text}`);
  return schema.parse(result.envelope.data);
};

const failure = (result: Call): { status: number; code: string; reason: unknown } => {
  if (result.envelope.ok) throw new Error(`expected an error, got ${result.text}`);
  return { status: result.status, code: result.envelope.error.code, reason: z.looseObject({ reason: z.unknown() }).safeParse(result.envelope.error.details).data?.reason };
};

beforeAll(async () => {
  dataDir = await mkdtemp(join(tmpdir(), 'ztab-release-lifecycle-'));
  const env = serverEnvSchema.parse({
    ZTAB_MASTER_KEY: masterKey,
    ZTAB_DB_PATH: dataDir,
    ZTAB_GMAIL_ADAPTER: 'fake',
    ZTAB_DRIVE_ADAPTER: 'fake',
    ZTAB_HTTP_ADAPTER: 'fake',
    ZTAB_GLOBAL_OWNER_REQUESTS_PER_MINUTE: '100000',
    ZTAB_GLOBAL_REQUESTS_PER_MINUTE: '100000',
    ZTAB_RELEASE_ENABLED: 'true',
    ZTAB_RELEASE_MAX_PENDING: '3',
  });
  await migrate(env);
  const composed = await compose(env);
  close = composed.close;
  logSpies.push(vi.spyOn(process.stdout, 'write'), vi.spyOn(process.stderr, 'write'), ...consoleMethods.map((method) => vi.spyOn(console, method)));
  deps = {
    ...composed,
    clock: { nowIso: () => now },
    peerAddress: () => '127.0.0.1',
    executorQueue: { enqueueProject: () => Promise.resolve(ok(undefined)) },
    notifier: {
      enabled: true,
      enqueue: (event) => {
        notified.push(event);
        return Promise.resolve({ deliveryId: '00000000-0000-4000-8000-0000000000d1' });
      },
      lastDeliveryFailed: () => Promise.resolve(false),
    },
  };
  const app = buildApp(deps);
  const setupCode = (await readFile(deps.ownerSetupCodeFile, 'utf8')).trim();
  const init = await app.request('/api/owner/init', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ setupCode }) });
  ownerToken = z.object({ data: z.object({ ownerToken: z.string() }) }).parse(await init.json()).data.ownerToken;
  request = requester(app);
}, 120_000);

afterAll(async () => {
  vi.restoreAllMocks();
  await close();
  await rm(dataDir, { recursive: true, force: true });
});

interface WorldOptions {
  secretMode?: 'approval' | 'lease';
  grant?: { mode: 'approval' | 'lease'; leaseSeconds?: number; releasesPerDay?: number };
  expiresAt?: string;
}

const world = async (options: WorldOptions = {}) => {
  worldCount += 1;
  now = isoPlusSeconds(start, worldCount * 2 * 86_400);
  const n = worldCount;
  const value = `planted-release-life-${String(n)}-VALUE-0123456789`;
  planted.push(value);
  const pool = data(await owner('POST', '/api/secret-pools', { name: `fleet-${String(n)}` }), idSchema);
  const secretId = data(
    await owner('POST', '/api/secrets', { poolId: pool.id, name: 'kube', value, placement: bearer, hosts: [{ host: 'api.example.com', scheme: 'https' }] }),
    createdSecretSchema,
  ).secret.id;
  data(await owner('PATCH', `/api/secrets/${secretId}`, { releaseMode: options.secretMode ?? 'approval' }), z.unknown());
  const device = data(
    await owner('POST', '/api/credentials', { name: `device-${String(n)}`, executionMode: 'approval', grants: [], ...(options.expiresAt === undefined ? {} : { expiresAt: options.expiresAt }) }),
    credentialIssueOutputSchema,
  );
  const profile = data(await owner('POST', '/api/release-profiles', { name: `print-${String(n)}`, secretId, target: { kind: 'stdout' } }), releaseProfileChangeOutputSchema).profile;
  const grantPath = `/api/release-profiles/${profile.id}/grants/${device.credential.id}`;
  data(await owner('PUT', grantPath, options.grant ?? { mode: 'approval' }), z.unknown());
  const ask = async (extra: Record<string, unknown> = {}) => request(device.token, 'POST', '/api/releases', { profile: profile.name, claim, ...extra });
  const requested = async (extra: Record<string, unknown> = {}) => data(await ask(extra), releasePublicSchema);
  const show = async (id: string) => data(await owner('GET', `/api/releases/${id}`), releaseDetailOutputSchema);
  const approve = async (id: string, body: Record<string, unknown> = {}) =>
    owner('POST', `/api/releases/${id}/approve`, { expectedReleaseHash: (await show(id)).release.bindingHash, ...body });
  const collect = async (id: string, via: Requester = request) => via(device.token, 'POST', `/api/releases/${id}/collect`);
  const events = async (action: string) =>
    (await deps.auditEvents.list()).filter((event) => event.action === action && (event.subject.profileId === profile.id || event.subject.credentialId === device.credential.id));
  return { n, value, secretId, device, token: device.token, credentialId: device.credential.id, profile, grantPath, ask, requested, show, approve, collect, events };
};

const leaseWorld = async (options: WorldOptions = {}) => {
  const w = await world({ secretMode: 'lease', grant: { mode: 'lease', leaseSeconds: 3600 }, ...options });
  const first = await w.requested();
  data(await w.approve(first.id), releaseDetailOutputSchema);
  const leased = await w.requested();
  expect([leased.status, leased.decidedBy]).toEqual(['approved', 'lease']);
  return { ...w, first, leased };
};

const agentActor = async (credentialId: string): Promise<{ actor: { kind: 'agent'; credential: Credential } }> => {
  const credential = await deps.credentials.findById(credentialId);
  if (credential === null) throw new Error('credential vanished');
  return { actor: { kind: 'agent', credential } };
};

describe('release request, approval and collect', () => {
  it('waits for the owner, then hands the planted value over exactly once to the requesting credential', async () => {
    const w = await world();
    const pending = await w.requested();
    expect(pending).toMatchObject({ status: 'pending', decidedBy: null, credential: { id: w.credentialId }, profile: { name: w.profile.name }, expiresAt: isoPlusSeconds(now, 600) });
    expect(notified.at(-1)).toEqual({ event: 'release.awaiting_approval', releaseId: pending.id, profileId: w.profile.id, credentialId: w.credentialId });
    const shown = await w.show(pending.id);
    expect(shown).toMatchObject({ effectiveMode: 'approval', leaseWouldOpen: null, grant: { mode: 'approval', leaseLive: false }, secret: { releaseMode: 'approval', currentVersion: 1, revoked: false } });
    expect(failure(await w.collect(pending.id))).toEqual({ status: 409, code: 'conflict', reason: 'release_not_approved' });

    tick(30);
    const approved = data(await w.approve(pending.id), releaseDetailOutputSchema);
    expect(approved.release).toMatchObject({ status: 'approved', decidedBy: 'owner', openedLease: false, collectableUntil: isoPlusSeconds(now, 120) });
    const other = await world();
    expect(failure(await other.collect(pending.id))).toEqual({ status: 404, code: 'not_found', reason: undefined });
    expect(failure(await owner('POST', `/api/releases/${pending.id}/collect`))).toMatchObject({ status: 403, code: 'forbidden' });

    now = isoPlusSeconds(approved.release.decidedAt ?? now, 10);
    const response = await w.collect(pending.id);
    expect(response.headers.get('cache-control')).toBe('no-store');
    const delivered = data(response, releaseCollectOutputSchema);
    expect(delivered.value).toEqual({ kind: 'token', value: w.value });
    expect(delivered).toMatchObject({ release: { status: 'collected', secretVersion: 1, collectedAt: now }, secret: { version: 1 }, leaseUntil: null, profile: { grantMode: 'approval' } });
    expect(failure(await w.collect(pending.id))).toEqual({ status: 409, code: 'conflict', reason: 'already_collected' });
    expect(data(await owner('GET', `/api/secrets/${w.secretId}`), secretViewSchema).lastUsedAt).toBe(now);

    const report = { exitCode: 0, signal: null, durationMs: 1200 };
    expect(data(await request(w.token, 'POST', `/api/releases/${pending.id}/report`, report), releasePublicSchema).report).toEqual(report);
    expect(failure(await request(w.token, 'POST', `/api/releases/${pending.id}/report`, report))).toMatchObject({ status: 409, reason: 'already_reported' });
    expect(failure(await request(other.token, 'POST', `/api/releases/${pending.id}/report`, report))).toMatchObject({ status: 404 });

    const audit = (await deps.auditEvents.list()).filter((event) => event.subject.releaseId === pending.id);
    expect(audit.map((event) => [event.action, event.actor.kind])).toEqual([
      ['release.requested', 'agent'],
      ['release.approved', 'owner'],
      ['release.collected', 'agent'],
      ['release.reported', 'agent'],
    ]);
    expect(audit.find((event) => event.action === 'release.collected')?.payload).toEqual({
      releaseId: pending.id,
      credentialId: w.credentialId,
      profileId: w.profile.id,
      secretId: w.secretId,
      secretVersion: 1,
      decidedBy: 'owner',
    });
  }, 120_000);

  it('expires a pending release after ZTAB_RELEASE_PENDING_SECONDS on the injected clock', async () => {
    const w = await world();
    const swept = await world();
    const pending = await w.requested();
    const sweptPending = await swept.requested();
    tick(599);
    expect((await w.show(pending.id)).release.status).toBe('pending');
    tick(1);
    expect(failure(await w.approve(pending.id))).toEqual({ status: 409, code: 'conflict', reason: 'release_not_pending' });
    expect((await w.show(pending.id)).release.status).toBe('expired');
    expect((await w.events('release.expired')).map((event) => [event.actor.kind, event.payload])).toEqual([['system', { releaseId: pending.id, status: 'expired' }]]);
    now = isoPlusSeconds(sweptPending.createdAt, 600);
    expect((await sweepReleaseLifecycle({ releases: deps.releases ?? never(), ids: deps.ids }, now)).expired).toBeGreaterThanOrEqual(1);
    expect((await swept.show(sweptPending.id)).release.status).toBe('expired');
  }, 120_000);

  it('closes the collect window after ZTAB_RELEASE_COLLECT_SECONDS', async () => {
    const w = await world();
    const pending = await w.requested();
    data(await w.approve(pending.id), releaseDetailOutputSchema);
    tick(120);
    expect(failure(await w.collect(pending.id))).toEqual({ status: 409, code: 'conflict', reason: 'collect_expired' });
    expect((await w.show(pending.id)).release.status).toBe('collect_expired');
    const swept = await world();
    const sweptPending = await swept.requested();
    data(await swept.approve(sweptPending.id), releaseDetailOutputSchema);
    tick(121);
    expect((await sweepReleaseLifecycle({ releases: deps.releases ?? never(), ids: deps.ids }, now)).collectExpired).toBeGreaterThanOrEqual(1);
    expect((await swept.show(sweptPending.id)).release.status).toBe('collect_expired');
  }, 120_000);

  it('replays a clientRef with the first release and refuses its reuse for another claim', async () => {
    const w = await world();
    const first = await w.requested({ clientRef: 'run-1' });
    const replay = await w.requested({ clientRef: 'run-1' });
    expect(replay.id).toBe(first.id);
    expect(failure(await w.ask({ clientRef: 'run-1', claim: { ...claim, cwd: '/tmp' } }))).toEqual({ status: 409, code: 'conflict', reason: 'client_ref_reused' });
    expect(await w.events('release.requested')).toHaveLength(1);
    const other = await world();
    expect((await other.requested({ clientRef: 'run-1' })).id).not.toBe(first.id);
  }, 120_000);

  it('gives an unknown and an ungranted profile name the same error, and checks the switches first', async () => {
    const w = await world();
    const other = await world();
    const unknown = await w.ask({ profile: 'never-made' });
    const ungranted = await w.ask({ profile: other.profile.name });
    expect(failure(unknown)).toEqual({ status: 403, code: 'forbidden', reason: 'release_not_granted' });
    expect(ungranted.text).toBe(unknown.text);
    const withSwitches = (overrides: Partial<AppDeps>) => requester(buildApp({ ...deps, ...overrides }));
    const off = withSwitches({ releaseEnabled: false });
    expect(failure(await off(w.token, 'POST', '/api/releases', { profile: 'never-made', claim }))).toEqual({ status: 403, code: 'forbidden', reason: 'release_disabled_server' });
    const killed = withSwitches({ releaseEnabled: false, killSwitch: 'agent-writes' });
    expect(failure(await killed(w.token, 'POST', '/api/releases', { profile: 'never-made', claim }))).toEqual({ status: 403, code: 'forbidden', reason: 'kill_switch' });
    const all = withSwitches({ killSwitch: 'all' });
    expect(failure(await all(w.token, 'POST', '/api/releases', { profile: w.profile.name, claim }))).toEqual({ status: 403, code: 'forbidden', reason: 'kill_switch' });
    expect(failure(await w.ask({ claim: { ...claim, freeArgs: ['--all'] } }))).toEqual({ status: 400, code: 'validation', reason: 'free_args_refused' });
    expect(failure(await w.ask({ claim: { ...claim, cwd: 'x'.repeat(9000) } }))).toEqual({ status: 400, code: 'validation', reason: 'claim_too_large' });
    expect(failure(await w.ask({ claim: { ...claim, hostname: 'a\u0000b' } }))).toMatchObject({ status: 400, code: 'validation' });
    expect(failure(await owner('POST', '/api/releases', { profile: w.profile.name, claim }))).toMatchObject({ status: 403, code: 'forbidden' });
    data(await owner('PATCH', `/api/secrets/${w.secretId}`, { releaseMode: 'off' }), z.unknown());
    expect(failure(await w.ask())).toEqual({ status: 403, code: 'forbidden', reason: 'release_disabled' });
    data(await owner('PATCH', `/api/secrets/${w.secretId}`, { releaseMode: 'approval' }), z.unknown());
    data(await owner('POST', `/api/secrets/${w.secretId}/revoke`), z.unknown());
    expect(failure(await w.ask())).toEqual({ status: 403, code: 'forbidden', reason: 'secret_revoked' });
    expect(await w.events('release.requested')).toEqual([]);
  }, 120_000);

  it('caps pending releases per credential and refuses a request once the daily bucket of the grant is spent', async () => {
    const w = await world({ grant: { mode: 'approval', releasesPerDay: 1 } });
    const first = await w.requested();
    await w.requested();
    await w.requested();
    expect(failure(await w.ask())).toEqual({ status: 429, code: 'rate_limited', reason: 'release_pending_cap' });
    data(await w.approve(first.id), releaseDetailOutputSchema);
    data(await w.collect(first.id), releaseCollectOutputSchema);
    expect(failure(await w.ask())).toEqual({ status: 429, code: 'rate_limited', reason: 'release_daily_bucket' });
    tick(86_400);
    expect((await w.requested()).status).toBe('pending');
  }, 120_000);

  it('lists and shows releases to the owner, and to an agent only its own', async () => {
    const w = await world();
    const other = await world();
    const mine = await w.requested();
    const theirs = await other.requested();
    expect(data(await request(w.token, 'GET', '/api/releases'), releasesListOutputSchema).map((release) => release.id)).toEqual([mine.id]);
    expect(data(await request(w.token, 'GET', `/api/releases?credential=${other.credentialId}`), releasesListOutputSchema).map((release) => release.id)).toEqual([mine.id]);
    expect(failure(await request(w.token, 'GET', `/api/releases/${theirs.id}`))).toMatchObject({ status: 404 });
    expect(data(await request(w.token, 'GET', `/api/releases/${mine.id}`), releaseAgentDetailOutputSchema).release.id).toBe(mine.id);
    const listed = data(await owner('GET', `/api/releases?status=pending&profile=${other.profile.id}`), releasesListOutputSchema);
    expect(listed.map((release) => release.id)).toEqual([theirs.id]);
    expect(data(await owner('GET', `/api/releases?credential=${w.credentialId}`), releasesListOutputSchema).map((release) => release.id)).toEqual([mine.id]);
    expect(failure(await owner('GET', '/api/releases?status=lost'))).toMatchObject({ status: 400 });
    expect(failure(await owner('GET', '/api/releases/not-a-uuid'))).toMatchObject({ status: 404 });
    expect(data(await request(w.token, 'GET', '/api/registry/releases'), registryReleasesOutputSchema)).toEqual([
      {
        id: w.profile.id,
        name: w.profile.name,
        description: '',
        secret: { pool: `fleet-${String(w.n)}`, name: 'kube' },
        target: { kind: 'stdout' },
        command: null,
        grantMode: 'approval',
        leaseUntil: null,
      },
    ]);
    expect(failure(await owner('GET', '/api/registry/releases'))).toMatchObject({ status: 403 });
  }, 120_000);

  it('lets the owner reject and the agent or the owner cancel a pending release, and nothing after that', async () => {
    const other = await world();
    const w = await world();
    const rejected = await w.requested();
    const cancelled = await w.requested();
    const ownerCancelled = await w.requested();
    expect(data(await owner('POST', `/api/releases/${rejected.id}/reject`), releasePublicSchema)).toMatchObject({ status: 'rejected', decidedBy: 'owner' });
    expect(failure(await w.collect(rejected.id))).toEqual({ status: 403, code: 'forbidden', reason: 'release_rejected' });
    expect(failure(await request(w.token, 'POST', `/api/releases/${rejected.id}/reject`))).toMatchObject({ status: 403 });
    expect(failure(await request(other.token, 'POST', `/api/releases/${cancelled.id}/cancel`))).toMatchObject({ status: 404 });
    expect(data(await request(w.token, 'POST', `/api/releases/${cancelled.id}/cancel`), releasePublicSchema)).toMatchObject({ status: 'cancelled', decidedBy: null });
    expect(data(await owner('POST', `/api/releases/${ownerCancelled.id}/cancel`), releasePublicSchema).status).toBe('cancelled');
    expect(failure(await owner('POST', `/api/releases/${cancelled.id}/reject`))).toEqual({ status: 409, code: 'conflict', reason: 'release_not_pending' });
    expect(failure(await w.approve(cancelled.id))).toEqual({ status: 409, code: 'conflict', reason: 'release_not_pending' });
    expect(failure(await w.collect(cancelled.id))).toEqual({ status: 409, code: 'conflict', reason: 'release_not_approved' });
    expect((await w.events('release.cancelled')).map((event) => event.actor.kind)).toEqual(['agent', 'owner']);
  }, 120_000);
});

describe('release routes', () => {
  it('refuse malformed ids, bodies and queries, and answer 500 without a release store', async () => {
    const w = await world();
    const pending = await w.requested();
    const missing = '/api/releases/not-a-uuid';
    for (const [token, method, path] of [
      [ownerToken, 'GET', missing],
      [ownerToken, 'POST', `${missing}/approve`],
      [ownerToken, 'POST', `${missing}/reject`],
      [ownerToken, 'POST', `${missing}/cancel`],
      [w.token, 'POST', `${missing}/collect`],
      [w.token, 'POST', `${missing}/report`],
    ] as const) {
      expect([method, path, failure(await request(token, method, path, method === 'POST' ? {} : undefined)).status]).toEqual([method, path, 404]);
    }
    const app = buildApp(deps);
    const raw = async (token: string, path: string) =>
      (await app.request(path, { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: '{' })).status;
    expect([await raw(ownerToken, `/api/releases/${pending.id}/approve`), await raw(w.token, '/api/releases'), await raw(w.token, `/api/releases/${pending.id}/report`)]).toEqual([400, 400, 400]);
    expect(failure(await owner('POST', `/api/releases/${pending.id}/approve`, { expectedReleaseHash: '' }))).toMatchObject({ status: 400, code: 'validation' });
    expect(failure(await w.ask({ claim: { ...claim, subcommand: 'shell' } }))).toMatchObject({ status: 400, code: 'validation' });
    expect(failure(await request(w.token, 'POST', `/api/releases/${pending.id}/report`, { exitCode: -1, signal: null, durationMs: 0 }))).toMatchObject({ status: 400 });

    const storeless = requester(buildApp({ ...deps, releases: undefined }), false);
    for (const [token, method, path, body] of [
      [ownerToken, 'GET', '/api/releases', undefined],
      [ownerToken, 'GET', `/api/releases/${pending.id}`, undefined],
      [ownerToken, 'POST', `/api/releases/${pending.id}/approve`, { expectedReleaseHash: 'h' }],
      [ownerToken, 'POST', `/api/releases/${pending.id}/reject`, undefined],
      [ownerToken, 'POST', `/api/releases/${pending.id}/cancel`, undefined],
      [w.token, 'GET', '/api/registry/releases', undefined],
      [w.token, 'POST', '/api/releases', { profile: w.profile.name, claim }],
      [w.token, 'POST', `/api/releases/${pending.id}/collect`, undefined],
      [w.token, 'POST', `/api/releases/${pending.id}/report`, { exitCode: 0, signal: null, durationMs: 1 }],
    ] as const) {
      expect([method, path, failure(await storeless(token, method, path, body)).status]).toEqual([method, path, 500]);
    }
    const defaults = requester(buildApp({ ...deps, releaseLifecycle: undefined, releaseEnabled: true }));
    const defaulted = data(await defaults(w.token, 'POST', '/api/releases', { profile: w.profile.name, claim }), releasePublicSchema);
    expect(defaulted.expiresAt).toBe(isoPlusSeconds(now, 600));
    const unswitched = requester(buildApp({ ...deps, releaseEnabled: undefined }));
    expect(failure(await unswitched(w.token, 'POST', '/api/releases', { profile: w.profile.name, claim }))).toMatchObject({ reason: 'release_disabled_server' });
  }, 120_000);
});

describe('agent-only release routes', () => {
  const agentOnlyRoutes = ['registryReleases', 'releaseRequest', 'releaseCollect', 'releaseReport'] as const;
  const ownerSession = async (): Promise<Record<string, string>> => {
    const response = await buildApp(deps).request(API_ROUTES.ownerSessionCreate.path, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ownerToken }),
    });
    const cookie = response.headers.get('set-cookie')?.split(';')[0];
    if (cookie === undefined) throw new Error('no session cookie');
    return { cookie, 'sec-fetch-site': 'same-origin' };
  };
  const unauthenticated = { status: 401, error: { code: 'unauthorized' } };
  const wrongRole = { status: 403, error: { code: 'forbidden', message: 'Actor owner cannot release:request' } };

  it.each<[string, readonly (typeof agentOnlyRoutes)[number][], () => Promise<Record<string, string>>, typeof unauthenticated]>([
    ['a request without a bearer', agentOnlyRoutes, () => Promise.resolve({}), unauthenticated],
    ['a malformed bearer', agentOnlyRoutes, () => Promise.resolve({ authorization: 'Bearer ztab_not-a-token' }), unauthenticated],
    ['an owner session', agentOnlyRoutes, ownerSession, wrongRole],
    ['the owner token', ['releaseReport'], () => Promise.resolve({ authorization: `Bearer ${ownerToken}` }), wrongRole],
  ])('refuse %s without exposing the value or changing a release', async (_caller, routes, callerHeaders, refusal) => {
    const w = await world();
    const collectable = await w.requested();
    data(await w.approve(collectable.id), releaseDetailOutputSchema);
    const reportable = await w.requested();
    data(await w.approve(reportable.id), releaseDetailOutputSchema);
    data(await w.collect(reportable.id), releaseCollectOutputSchema);
    const requests = {
      registryReleases: { id: '', body: undefined },
      releaseRequest: { id: '', body: { profile: w.profile.name, claim } },
      releaseCollect: { id: collectable.id, body: undefined },
      releaseReport: { id: reportable.id, body: { exitCode: 0, signal: null, durationMs: 5 } },
    };
    const state = async () => ({
      releases: data(await owner('GET', `/api/releases?profile=${w.profile.id}`), releasesListOutputSchema),
      audit: (await deps.auditEvents.list()).filter((event) => event.action.startsWith('release.')),
    });
    const headers = await callerHeaders();
    const before = await state();
    expect(before.releases).toHaveLength(2);
    for (const route of routes) {
      const { id, body } = requests[route];
      const response = await buildApp(deps).request(API_ROUTES[route].path.replace(':id', id), {
        method: API_ROUTES[route].method,
        headers: { ...headers, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      const text = await response.text();
      expect({ route, status: response.status, envelope: envelopeSchema.parse(JSON.parse(text)) }).toMatchObject({ route, status: refusal.status, envelope: { ok: false, error: refusal.error } });
      expect(exposedForms(text, [w.value])).toEqual([]);
    }
    expect(await state()).toEqual(before);
  }, 120_000);
});

type ReleaseRoute = Extract<
  (typeof API_ROUTE_DOCS)[number]['route'],
  `release${string}` | 'registryReleases'
>;

describe('the server switch off', () => {
  it('refuses every agent release route with release_disabled_server and keeps every owner release route working', async () => {
    const w = await world();
    const spare = await world();
    const ungranted = await world();
    const approvedOnly = await w.requested();
    data(await w.approve(approvedOnly.id), releaseDetailOutputSchema);
    const done = await w.requested();
    data(await w.approve(done.id), releaseDetailOutputSchema);
    data(await w.collect(done.id), releaseCollectOutputSchema);
    const [toApprove, toReject, toCancel] = [await w.requested(), await w.requested(), await w.requested()];
    const off = requester(buildApp({ ...deps, releaseEnabled: false }));
    const report = { exitCode: 0, signal: null, durationMs: 5 };
    const calls: Record<ReleaseRoute, { agent?: () => Promise<Call>; owner?: () => Promise<Call> }> = {
      releaseProfilesList: { owner: () => off(ownerToken, 'GET', '/api/release-profiles') },
      releaseProfileCreate: { owner: () => off(ownerToken, 'POST', '/api/release-profiles', { name: `made-off-${String(w.n)}`, secretId: w.secretId, target: { kind: 'stdout' } }) },
      releaseProfileGet: { owner: () => off(ownerToken, 'GET', `/api/release-profiles/${w.profile.id}`) },
      releaseProfileUpdate: { owner: () => off(ownerToken, 'PATCH', `/api/release-profiles/${w.profile.id}`, { description: 'prepared while off' }) },
      releaseProfileDelete: { owner: () => off(ownerToken, 'DELETE', `/api/release-profiles/${spare.profile.id}`) },
      releaseGrantPut: { owner: () => off(ownerToken, 'PUT', w.grantPath, { mode: 'approval', releasesPerDay: 40 }) },
      releaseGrantDelete: { owner: () => off(ownerToken, 'DELETE', ungranted.grantPath) },
      releaseGrantEndLease: { owner: () => off(ownerToken, 'POST', `${w.grantPath}/end-lease`) },
      releasesList: { agent: () => off(w.token, 'GET', '/api/releases'), owner: () => off(ownerToken, 'GET', '/api/releases') },
      releaseGet: { agent: () => off(w.token, 'GET', `/api/releases/${toCancel.id}`), owner: () => off(ownerToken, 'GET', `/api/releases/${toCancel.id}`) },
      releaseApprove: { owner: async () => off(ownerToken, 'POST', `/api/releases/${toApprove.id}/approve`, { expectedReleaseHash: (await w.show(toApprove.id)).release.bindingHash }) },
      releaseReject: { owner: () => off(ownerToken, 'POST', `/api/releases/${toReject.id}/reject`) },
      releaseCancel: { agent: () => off(w.token, 'POST', `/api/releases/${toCancel.id}/cancel`), owner: () => off(ownerToken, 'POST', `/api/releases/${toCancel.id}/cancel`) },
      registryReleases: { agent: () => off(w.token, 'GET', '/api/registry/releases') },
      releaseRequest: { agent: () => off(w.token, 'POST', '/api/releases', { profile: w.profile.name, claim }) },
      releaseCollect: { agent: () => off(w.token, 'POST', `/api/releases/${approvedOnly.id}/collect`) },
      releaseReport: { agent: () => off(w.token, 'POST', `/api/releases/${done.id}/report`, report) },
    };
    const releaseRoutes = API_ROUTE_DOCS.filter((doc) => /^\/api\/(release|registry\/releases)/.test(API_ROUTES[doc.route].path));
    expect(releaseRoutes.map((doc) => doc.route).sort()).toEqual(Object.keys(calls).sort());

    const agentRoutes = releaseRoutes.filter((doc) => apiRouteCallers(doc).includes('agent')).map((doc) => doc.route);
    const agentAnswers = [];
    for (const route of agentRoutes) {
      const call = Object.entries(calls).find(([name]) => name === route)?.[1].agent;
      agentAnswers.push([route, call === undefined ? 'no agent call' : failure(await call())]);
    }
    expect(agentAnswers).toEqual(agentRoutes.map((route) => [route, { status: 403, code: 'forbidden', reason: 'release_disabled_server' }]));
    expect([(await w.show(toCancel.id)).release.status, (await w.show(approvedOnly.id)).release.status, (await w.show(done.id)).release.report]).toEqual(['pending', 'refused', null]);
    expect((await w.events('release.refused')).map((event) => event.payload)).toEqual([
      { releaseId: approvedOnly.id, profileId: w.profile.id, credentialId: w.credentialId, refusal: { code: 'forbidden', reason: 'release_disabled_server' } },
    ]);

    const ownerRoutes = releaseRoutes.filter((doc) => apiRouteCallers(doc).includes('owner')).map((doc) => doc.route);
    const ownerAnswers = [];
    for (const route of ownerRoutes) {
      const call = Object.entries(calls).find(([name]) => name === route)?.[1].owner;
      const answer = call === undefined ? undefined : await call();
      ownerAnswers.push([route, answer === undefined ? 'no owner call' : answer.envelope.ok ? 'ok' : answer.text]);
    }
    expect(ownerAnswers).toEqual(ownerRoutes.map((route) => [route, 'ok']));
  }, 120_000);
});

describe('the agent view of one release', () => {
  type World = Awaited<ReturnType<typeof world>>;
  const rotatedValue = (w: World): string => {
    const value = `planted-release-rotated-${String(w.n)}-VALUE-0123456789`;
    planted.push(value);
    return value;
  };
  it.each<[string, (w: World) => Promise<Call>]>([
    ['the grant was removed', (w) => owner('DELETE', w.grantPath)],
    ['the profile was deleted', (w) => owner('DELETE', `/api/release-profiles/${w.profile.id}`)],
    ['the profile target changed', (w) => owner('PATCH', `/api/release-profiles/${w.profile.id}`, { target: { kind: 'kubectl_exec_credential', expirySeconds: 600 } })],
    ['the secret was rotated', (w) => owner('POST', `/api/secrets/${w.secretId}/rotate`, { value: rotatedValue(w) })],
    ['the secret was revoked', (w) => owner('POST', `/api/secrets/${w.secretId}/revoke`)],
    ['the release mode went off', (w) => owner('PATCH', `/api/secrets/${w.secretId}`, { releaseMode: 'off' })],
  ])('carries the release and only what the registry shows the credential now, after %s', async (_label, change) => {
    const w = await world();
    const pending = await w.requested();
    const agentView = async () => {
      const shown = data(await request(w.token, 'GET', `/api/releases/${pending.id}`), z.unknown());
      const listed = data(await request(w.token, 'GET', '/api/releases'), releasesListOutputSchema).find((release) => release.id === pending.id);
      const registry = data(await request(w.token, 'GET', '/api/registry/releases'), registryReleasesOutputSchema).find((profile) => profile.id === w.profile.id) ?? null;
      return { shown, expected: { release: listed, profile: registry } };
    };
    const before = await agentView();
    expect(before.shown).toEqual(before.expected);
    expect(before.expected.profile).not.toBeNull();
    data(await change(w), z.unknown());
    const after = await agentView();
    expect(after.shown).toEqual(after.expected);
    expect((await w.show(pending.id)).secret).toHaveProperty('currentVersion');
  }, 120_000);
});

describe('approval binding', () => {
  it('refuses an approval whose hash is not the rendered binding, or whose binding changed since', async () => {
    const w = await world();
    const pending = await w.requested();
    expect(failure(await owner('POST', `/api/releases/${pending.id}/approve`, { expectedReleaseHash: 'f'.repeat(64) }))).toEqual({
      status: 409,
      code: 'approval_invalid',
      reason: 'release_hash_mismatch',
    });
    const rendered = (await w.show(pending.id)).release.bindingHash;
    data(await owner('PATCH', `/api/release-profiles/${w.profile.id}`, { target: { kind: 'kubectl_exec_credential', expirySeconds: 600 } }), z.unknown());
    expect(failure(await owner('POST', `/api/releases/${pending.id}/approve`, { expectedReleaseHash: rendered }))).toEqual({
      status: 409,
      code: 'approval_invalid',
      reason: 'release_hash_mismatch',
    });
    const regranted = await world();
    const before = await regranted.requested();
    const beforeHash = (await regranted.show(before.id)).release.bindingHash;
    data(await owner('DELETE', regranted.grantPath), z.unknown());
    expect(failure(await owner('POST', `/api/releases/${before.id}/approve`, { expectedReleaseHash: beforeHash }))).toMatchObject({ reason: 'release_hash_mismatch' });
    expect(failure(await owner('POST', '/api/releases/00000000-0000-4000-8000-0000000000ff/approve', { expectedReleaseHash: beforeHash }))).toMatchObject({ status: 404 });
    expect(failure(await request(w.token, 'POST', `/api/releases/${pending.id}/approve`, { expectedReleaseHash: rendered }))).toMatchObject({ status: 403 });
  }, 120_000);

  it('refuses an approval after the lease length of the grant changed, so only the rendered lease length opens', async () => {
    const w = await world({ secretMode: 'lease', grant: { mode: 'lease', leaseSeconds: 900 } });
    const pending = await w.requested();
    const rendered = await w.show(pending.id);
    expect(rendered.leaseWouldOpen).toEqual({ seconds: 900 });
    data(await owner('PUT', w.grantPath, { mode: 'lease', leaseSeconds: 7200 }), z.unknown());
    expect(failure(await owner('POST', `/api/releases/${pending.id}/approve`, { expectedReleaseHash: rendered.release.bindingHash }))).toEqual({
      status: 409,
      code: 'approval_invalid',
      reason: 'release_hash_mismatch',
    });
    const after = await w.show(pending.id);
    expect([after.release.status, after.grant?.leaseLive, after.grant?.leaseSeconds, after.bindingCurrent, after.leaseWouldOpen]).toEqual(['pending', false, 7200, false, null]);
    expect(await w.events('release.lease_opened')).toEqual([]);
    const fresh = await w.requested();
    const opened = data(await w.approve(fresh.id), releaseDetailOutputSchema);
    expect([opened.release.openedLease, opened.grant?.leaseUntil]).toEqual([true, isoPlusSeconds(now, 7200)]);
  }, 120_000);

  it('refuses openLease for an approval grant and opens a lease only for a lease grant on a lease secret', async () => {
    const w = await world();
    const pending = await w.requested();
    expect(failure(await w.approve(pending.id, { openLease: true }))).toEqual({ status: 400, code: 'validation', reason: 'lease_not_admitted' });
    const leasing = await world({ secretMode: 'lease', grant: { mode: 'lease', leaseSeconds: 900 } });
    const first = await leasing.requested();
    expect((await leasing.show(first.id)).leaseWouldOpen).toEqual({ seconds: 900 });
    const only = data(await leasing.approve(first.id, { openLease: false }), releaseDetailOutputSchema);
    expect([only.release.openedLease, only.grant?.leaseLive]).toEqual([false, false]);
    const second = await leasing.requested();
    expect(second.status).toBe('pending');
    const opened = data(await leasing.approve(second.id), releaseDetailOutputSchema);
    expect([opened.release.openedLease, opened.grant?.leaseLive, opened.grant?.leaseUntil]).toEqual([true, true, isoPlusSeconds(now, 900)]);
    const third = await leasing.requested();
    expect(third).toMatchObject({ status: 'approved', decidedBy: 'lease', collectableUntil: isoPlusSeconds(now, 120) });
    expect(notified.some((event) => event.event === 'release.awaiting_approval' && event.releaseId === third.id)).toBe(false);
    expect(data(await leasing.collect(third.id), releaseCollectOutputSchema)).toMatchObject({ leaseUntil: isoPlusSeconds(now, 900), profile: { grantMode: 'lease' } });
    expect((await leasing.events('release.lease_opened')).map((event) => event.payload)).toEqual([
      { profileId: leasing.profile.id, credentialId: leasing.credentialId, releaseId: second.id, leaseUntil: isoPlusSeconds(now, 900), leaseConfigVersion: 1 },
    ]);
  }, 120_000);
});

describe('collect re-checks', () => {
  const approvedRelease = async (options: WorldOptions = {}) => {
    const w = await world(options);
    const pending = await w.requested();
    data(await w.approve(pending.id), releaseDetailOutputSchema);
    return { w, id: pending.id };
  };

  const refusedWith = async (w: Awaited<ReturnType<typeof world>>, id: string, code: string, reason: string, collectedBefore = 0) => {
    expect((await w.show(id)).release).toMatchObject({ status: 'refused', refusal: { code, reason } });
    expect((await w.events('release.refused')).map((event) => event.payload)).toEqual([{ releaseId: id, profileId: w.profile.id, credentialId: w.credentialId, refusal: { code, reason } }]);
    expect(await w.events('release.collected')).toHaveLength(collectedBefore);
  };

  it.each([
    ['agent-writes', 'kill_switch'],
    ['all', 'kill_switch'],
  ] as const)('refuses with the kill switch %s', async (killSwitch, reason) => {
    const { w, id } = await approvedRelease();
    expect(failure(await w.collect(id, requester(buildApp({ ...deps, killSwitch }))))).toEqual({ status: 403, code: 'forbidden', reason });
    await refusedWith(w, id, 'forbidden', reason);
  }, 120_000);

  it('refuses when the server switch went off', async () => {
    const { w, id } = await approvedRelease();
    expect(failure(await w.collect(id, requester(buildApp({ ...deps, releaseEnabled: false }))))).toEqual({ status: 403, code: 'forbidden', reason: 'release_disabled_server' });
    await refusedWith(w, id, 'forbidden', 'release_disabled_server');
  }, 120_000);

  it('refuses when the credential was revoked', async () => {
    const { w, id } = await approvedRelease();
    const actor = await agentActor(w.credentialId);
    data(await owner('POST', `/api/credentials/${w.credentialId}/revoke`), z.unknown());
    expect(failure(await w.collect(id))).toMatchObject({ status: 401, code: 'credential_expired' });
    expect(await collectRelease({ ...deps, releases: deps.releases ?? never(), releaseEnabled: true, releaseLimits: releaseLimitsFrom({}) }, actor, id)).toMatchObject({
      ok: false,
      error: { code: 'credential_expired', details: { reason: 'credential_expired' } },
    });
    await refusedWith(w, id, 'credential_expired', 'credential_expired');
  }, 120_000);

  it('refuses when the credential expired', async () => {
    const expiresAt = isoPlusSeconds(start, (worldCount + 1) * 2 * 86_400 + 60);
    const { w, id } = await approvedRelease({ expiresAt });
    const actor = await agentActor(w.credentialId);
    now = expiresAt;
    expect(await collectRelease({ ...deps, releases: deps.releases ?? never(), releaseEnabled: true, releaseLimits: releaseLimitsFrom({}) }, actor, id)).toMatchObject({
      ok: false,
      error: { code: 'credential_expired' },
    });
    await refusedWith(w, id, 'credential_expired', 'credential_expired');
  }, 120_000);

  it('refuses when the grant was removed', async () => {
    const { w, id } = await approvedRelease();
    data(await owner('DELETE', w.grantPath), z.unknown());
    expect(failure(await w.collect(id))).toEqual({ status: 403, code: 'forbidden', reason: 'release_not_granted' });
    await refusedWith(w, id, 'forbidden', 'release_not_granted');
  }, 120_000);

  it('refuses a lease release when the grant mode no longer admits it', async () => {
    const w = await leaseWorld();
    data(await owner('PUT', w.grantPath, { mode: 'approval' }), z.unknown());
    expect(failure(await w.collect(w.leased.id))).toEqual({ status: 403, code: 'forbidden', reason: 'release_mode_not_admitted' });
    await refusedWith(w, w.leased.id, 'forbidden', 'release_mode_not_admitted');
  }, 120_000);

  it.each([
    ['changed', (w: Awaited<ReturnType<typeof world>>) => owner('PATCH', `/api/release-profiles/${w.profile.id}`, { target: { kind: 'kubectl_exec_credential', expirySeconds: 600 } })],
    ['deleted', (w: Awaited<ReturnType<typeof world>>) => owner('DELETE', `/api/release-profiles/${w.profile.id}`)],
  ])('refuses when the profile was %s', async (_label, change) => {
    const { w, id } = await approvedRelease();
    data(await change(w), z.unknown());
    expect(failure(await w.collect(id))).toEqual({ status: 409, code: 'conflict', reason: 'release_profile_changed' });
    await refusedWith(w, id, 'conflict', 'release_profile_changed');
  }, 120_000);

  it('refuses when the secret was revoked', async () => {
    const { w, id } = await approvedRelease();
    data(await owner('POST', `/api/secrets/${w.secretId}/revoke`), z.unknown());
    expect(failure(await w.collect(id))).toEqual({ status: 403, code: 'forbidden', reason: 'secret_revoked' });
    await refusedWith(w, id, 'forbidden', 'secret_revoked');
  }, 120_000);

  it('refuses when the release mode of the secret went off, and fails its pending releases too', async () => {
    const { w, id } = await approvedRelease();
    const pending = await w.requested();
    data(await owner('PATCH', `/api/secrets/${w.secretId}`, { releaseMode: 'off' }), z.unknown());
    expect(failure(await w.collect(id))).toEqual({ status: 403, code: 'forbidden', reason: 'release_disabled' });
    expect((await w.show(pending.id)).release).toMatchObject({ status: 'refused', refusal: { code: 'forbidden', reason: 'release_disabled' } });
    expect((await w.show(id)).release).toMatchObject({ status: 'refused', refusal: { code: 'forbidden', reason: 'release_disabled' } });
  }, 120_000);

  it('refuses a lease release when the secret mode was lowered below lease, and keeps owner-approved ones', async () => {
    const w = await leaseWorld();
    const anotherLeased = await w.requested();
    expect(anotherLeased.decidedBy).toBe('lease');
    data(await owner('PATCH', `/api/secrets/${w.secretId}`, { releaseMode: 'approval' }), z.unknown());
    expect(failure(await w.collect(w.leased.id))).toEqual({ status: 403, code: 'forbidden', reason: 'release_mode_not_admitted' });
    expect((await w.show(w.leased.id)).release.refusal).toEqual({ code: 'forbidden', reason: 'release_mode_not_admitted' });
    expect(data(await w.collect(w.first.id), releaseCollectOutputSchema).value).toEqual({ kind: 'token', value: w.value });
  }, 120_000);

  it('refuses when the daily bucket of the grant was spent by another release', async () => {
    const w = await world({ grant: { mode: 'approval', releasesPerDay: 1 } });
    const first = await w.requested();
    const second = await w.requested();
    data(await w.approve(first.id), releaseDetailOutputSchema);
    data(await w.approve(second.id), releaseDetailOutputSchema);
    data(await w.collect(first.id), releaseCollectOutputSchema);
    expect(failure(await w.collect(second.id))).toEqual({ status: 429, code: 'rate_limited', reason: 'release_daily_bucket' });
    await refusedWith(w, second.id, 'rate_limited', 'release_daily_bucket', 1);
  }, 120_000);
});

describe('lease ending causes', () => {
  const leaseEndedBy = async (w: Awaited<ReturnType<typeof leaseWorld>>, cause: string, actor = 'owner') => {
    const ended = (await w.events('release.lease_ended')).map((event) => [event.actor.kind, z.looseObject({ cause: z.string() }).parse(event.payload).cause]);
    expect(ended).toEqual([[actor, cause]]);
  };

  it('ends with its time', async () => {
    const w = await leaseWorld();
    tick(3600);
    expect((await w.requested()).status).toBe('pending');
    await sweepReleaseLifecycle({ releases: deps.releases ?? never(), ids: deps.ids }, now);
    await leaseEndedBy(w, 'expired', 'system');
  }, 120_000);

  it('ends with ztab release lease end', async () => {
    const w = await leaseWorld();
    data(await owner('POST', `${w.grantPath}/end-lease`), z.unknown());
    expect((await w.requested()).status).toBe('pending');
    await leaseEndedBy(w, 'owner_ended');
  }, 120_000);

  it('ends with the removal of the grant', async () => {
    const w = await leaseWorld();
    data(await owner('DELETE', w.grantPath), z.unknown());
    expect(failure(await w.ask())).toMatchObject({ reason: 'release_not_granted' });
    await leaseEndedBy(w, 'grant_removed');
  }, 120_000);

  it('ends with a profile change', async () => {
    const w = await leaseWorld();
    data(await owner('PATCH', `/api/release-profiles/${w.profile.id}`, { target: { kind: 'kubectl_exec_credential', expirySeconds: 900 } }), z.unknown());
    expect((await w.requested()).status).toBe('pending');
    await leaseEndedBy(w, 'profile_changed');
  }, 120_000);

  it('ends with a profile delete', async () => {
    const w = await leaseWorld();
    data(await owner('DELETE', `/api/release-profiles/${w.profile.id}`), z.unknown());
    expect(failure(await w.ask())).toMatchObject({ reason: 'release_not_granted' });
    await leaseEndedBy(w, 'profile_deleted');
  }, 120_000);

  it('ends with the secret mode set below lease', async () => {
    const w = await leaseWorld();
    data(await owner('PATCH', `/api/secrets/${w.secretId}`, { releaseMode: 'approval' }), z.unknown());
    data(await owner('PATCH', `/api/secrets/${w.secretId}`, { releaseMode: 'lease' }), z.unknown());
    expect((await w.requested()).status).toBe('pending');
    await leaseEndedBy(w, 'secret_mode_lowered');
  }, 120_000);

  it('ends with a rotation of the secret', async () => {
    const w = await leaseWorld();
    data(await owner('POST', `/api/secrets/${w.secretId}/rotate`, { value: `planted-release-rotated-${String(w.n)}-0123456789`, graceSeconds: 3600 }), z.unknown());
    planted.push(`planted-release-rotated-${String(w.n)}-0123456789`);
    expect((await w.requested()).status).toBe('pending');
    await leaseEndedBy(w, 'secret_rotated');
  }, 120_000);

  it('ends with a rollback of the secret', async () => {
    const w = await leaseWorld();
    const rotated = `planted-release-rolled-${String(w.n)}-0123456789`;
    planted.push(rotated);
    data(await owner('POST', `/api/secrets/${w.secretId}/rotate`, { value: rotated, graceSeconds: 3600 }), z.unknown());
    const reopened = await w.requested();
    data(await w.approve(reopened.id), releaseDetailOutputSchema);
    expect((await w.requested()).decidedBy).toBe('lease');
    data(await owner('POST', `/api/secrets/${w.secretId}/rollback`), z.unknown());
    expect((await w.requested()).status).toBe('pending');
    expect((await w.events('release.lease_ended')).map((event) => z.looseObject({ cause: z.string() }).parse(event.payload).cause)).toEqual(['secret_rotated', 'secret_rolled_back']);
  }, 120_000);

  it('ends with a revocation of the secret', async () => {
    const w = await leaseWorld();
    data(await owner('POST', `/api/secrets/${w.secretId}/revoke`), z.unknown());
    expect(failure(await w.ask())).toMatchObject({ reason: 'secret_revoked' });
    expect(data(await owner('GET', `/api/release-profiles/${w.profile.id}`), z.looseObject({ profile: z.looseObject({ grants: z.looseObject({ leaseUntil: z.null() }).array() }) })).profile.grants).toHaveLength(1);
    await leaseEndedBy(w, 'secret_revoked');
  }, 120_000);

  it('ends with a revocation of the credential', async () => {
    const w = await leaseWorld();
    data(await owner('POST', `/api/credentials/${w.credentialId}/revoke`), z.unknown());
    await leaseEndedBy(w, 'credential_revoked');
    const unleased = await world();
    data(await owner('POST', `/api/credentials/${unleased.credentialId}/revoke`), z.unknown());
    expect(await unleased.events('release.lease_ended')).toEqual([]);
  }, 120_000);
});

const logSurface = (): string =>
  logSpies.flatMap((spy) => spy.mock.calls.map((call) => call.map((argument) => (typeof argument === 'string' ? argument : inspect(argument, { depth: null }))).join(' '))).join('\n');

const logSinks: readonly (readonly [string, (sentinel: string) => void])[] = [
  ...consoleMethods.map(
    (method) =>
      [
        `console.${method}`,
        (sentinel: string) => {
          // eslint-disable-next-line no-console -- why: the self-check must write through console exactly as a module under test would
          console[method]('release', { release: { value: sentinel } });
        },
      ] as const,
  ),
  [
    'process.stdout.write',
    (sentinel) => {
      process.stdout.write(`${sentinel}\n`);
    },
  ],
  [
    'process.stderr.write',
    (sentinel) => {
      process.stderr.write(`${sentinel}\n`);
    },
  ],
];

describe('planted values', () => {
  it.each(logSinks)('sees a value written through %s in the server log surface', (sink, write) => {
    const sentinel = `planted-log-surface-${sink}-0123456789`;
    write(sentinel);
    expect(exposedForms(logSurface(), [sentinel])).not.toEqual([]);
  });

  it('never appear on a release route other than collect, in an audit payload or in the server log', async () => {
    expect(planted.length).toBeGreaterThan(10);
    expect(collected.some((text) => planted.some((value) => text.includes(value)))).toBe(true);
    const auditText = JSON.stringify(await deps.auditEvents.list());
    for (const [label, text] of [
      ['route responses', surfaces.join('\n')],
      ['audit payloads', auditText],
      ['server log', logSurface()],
    ] as const) {
      expect([label, exposedForms(text, planted)]).toEqual([label, []]);
    }
  });
});

const never = (): never => {
  throw new Error('the release store is composed');
};
