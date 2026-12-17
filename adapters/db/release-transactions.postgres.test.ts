import { randomBytes } from 'node:crypto';

import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';

import { createAesGcmEncryptor } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import type { ReleaseRequestInput } from '#core/contract/index.js';
import { isoPlusSeconds, ok, ReleaseGrantSchema, type AppError, type Credential, type ReleaseProfile, type Result } from '#core/domain/index.js';
import {
  approveRelease,
  collectRelease,
  getRelease,
  requestRelease,
  serverEnvSchema,
  type AuditAppendInput,
  type ReleaseAuditFactory,
} from '#core/server/index.js';

import { createDb, type DbHandle } from './client.js';

const masterKey = randomBytes(32).toString('base64');
const encryptor = createAesGcmEncryptor(masterKey);
const migratedUrl = new URL(z.url().parse(process.env.DATABASE_URL));
const adminUrl = new URL(migratedUrl);
adminUrl.pathname = '/postgres';
const cloneName = `${migratedUrl.pathname.slice(1)}_release_tx_${String(process.pid)}`;
const cloneUrl = new URL(migratedUrl);
cloneUrl.pathname = `/${cloneName}`;

const admin = new pg.Client({ connectionString: adminUrl.toString() });
const watcher = new pg.Client({ connectionString: cloneUrl.toString() });
let ownerDb: DbHandle;
let deviceDb: DbHandle;

beforeAll(async () => {
  await admin.connect();
  await admin.query(`create database ${admin.escapeIdentifier(cloneName)} template ${admin.escapeIdentifier(migratedUrl.pathname.slice(1))}`);
  await watcher.connect();
  const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_DRIVER: 'postgres', DATABASE_URL: cloneUrl.toString() });
  ownerDb = await createDb(env, encryptor, sha256Hasher);
  deviceDb = await createDb(env, encryptor, sha256Hasher);
}, 60_000);

afterAll(async () => {
  await ownerDb.close();
  await deviceDb.close();
  await watcher.end();
  await admin.query(`drop database if exists ${admin.escapeIdentifier(cloneName)}`);
  await admin.end();
}, 60_000);

const t0 = '2026-11-20T08:00:00.000Z';
const setupAt = isoPlusSeconds(t0, -60);
const sweepAt = isoPlusSeconds(t0, 3700);
const lateAt = isoPlusSeconds(t0, 600);

let runCounter = 0;

const hex = (value: number, width: number): string => value.toString(16).padStart(width, '0');

const runIds = (run: number) => {
  const prefix = `${hex(run, 8)}-`;
  const id = (space: number, n: number): string => `${prefix}0000-4000-8${hex(space, 1)}00-${hex(n, 12)}`;
  const counter = (space: number) => {
    let n = 0;
    return {
      nextId: (): string => {
        n += 1;
        return id(space, n);
      },
    };
  };
  return { prefix, pool: id(0, 1), secret: id(0, 2), device: id(0, 3), profile: id(0, 4), setup: counter(3), deviceIds: counter(1), ownerIds: counter(2) };
};

type Run = ReturnType<typeof runIds>;

const auditOf =
  (ids: { nextId: () => string }, actor: AuditAppendInput['actor'], at: string): ReleaseAuditFactory =>
  (event) => ({ id: ids.nextId(), at, actor, callKind: null, ...event });

const ownerActor = { actor: { kind: 'owner', authId: null } } as const;

const deviceOf = (run: Run): Credential => ({
  id: run.device,
  name: `device-${run.prefix.slice(0, 8)}`,
  connectionId: null,
  secretHash: 'hash',
  executionMode: 'approval',
  grants: [],
  expiresAt: null,
  rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1200, googleCallsPerDay: 20000 },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: setupAt,
  lastUsedAt: setupAt,
});

const profileOf = (run: Run): ReleaseProfile => ({
  id: run.profile,
  name: `print-${run.prefix.slice(0, 8)}`,
  description: '',
  secretId: run.secret,
  target: { kind: 'stdout' },
  command: null,
  argvAcknowledged: false,
  configVersion: 1,
  createdAt: setupAt,
  updatedAt: setupAt,
  deletedAt: null,
});

const plantedValue = (version: number): string => `planted-release-tx-VALUE-v${String(version)}`;

const claim: ReleaseRequestInput['claim'] = { freeArgs: [], hostname: 'node-exec', cwd: '/home/user', cliVersion: '0.1.0', subcommand: 'print' };

const lifecycle = (db: DbHandle, ids: { nextId: () => string }, clock: () => string) => ({
  releases: db.repositories.releases,
  ids,
  clock: { nowIso: clock },
  hasher: sha256Hasher,
  killSwitch: 'off' as const,
  releaseEnabled: true,
  releaseLimits: { maxLeaseSeconds: 28_800, defaultPerDay: 500 },
  releaseLifecycle: { pendingSeconds: 600, collectSeconds: 120, maxPending: 10 },
  notifier: { enqueue: () => Promise.resolve(null) },
});

const must = <Value>(result: Result<Value, AppError>): Value => {
  if (!result.ok) throw new Error(`${result.error.code}: ${result.error.message}`);
  return result.value;
};

const leaseGrant = { mode: 'lease', leaseSeconds: 3600, releasesPerDay: 50 } as const;

type TKind = 'approve' | 'collect' | 'request';

interface Scene {
  run: Run;
  device: Credential;
  target: string | null;
  shownHash: string | null;
}

const setUp = async (t: TKind, modeAfterSetup: 'lease' | 'approval'): Promise<Scene> => {
  runCounter += 1;
  const run = runIds(runCounter);
  const setupAudit = auditOf(run.setup, { kind: 'owner', authId: null }, setupAt);
  const event = (action: AuditAppendInput['action']): AuditAppendInput => setupAudit({ action, subject: {}, payload: {} });
  const { repositories } = ownerDb;
  must(await repositories.secrets.createPool({ pool: { id: run.pool, name: `p-${run.prefix.slice(0, 8)}`, description: '', createdAt: setupAt, updatedAt: setupAt }, auditEvent: event('secret.pool_created') }));
  must(
    await repositories.secrets.create({
      secret: {
        id: run.secret,
        poolId: run.pool,
        name: 'token',
        description: '',
        placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
        hosts: [{ host: 'api.example.test', scheme: 'https' }],
        extraRequestHeaders: [],
        approvalPolicy: 'batch',
        rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
        graceSeconds: 3600,
        createdAt: setupAt,
      },
      value: { kind: 'token', value: plantedValue(1) },
      auditEvent: event('secret.created'),
    }),
  );
  must(await repositories.secrets.rotate({ secretId: run.secret, value: { kind: 'token', value: plantedValue(2) }, graceSeconds: 3600, nowIso: setupAt, auditEvent: () => event('secret.rotated') }));
  must(await repositories.releases.setReleaseMode({ secretId: run.secret, releaseMode: 'lease', updatedAt: setupAt, auditEvent: () => event('secret.release_mode_changed'), audit: setupAudit }));
  const device = deviceOf(run);
  await repositories.credentials.create(device);
  must(await repositories.releases.createProfile({ secretId: run.secret, build: () => ok(profileOf(run)), audit: setupAudit }));
  must(await repositories.releases.putGrant({ profileId: run.profile, credentialId: run.device, nowIso: setupAt, grant: leaseGrant, audit: setupAudit }));
  const deps = lifecycle(ownerDb, run.setup, () => setupAt);
  const asDevice = { actor: { kind: 'agent', credential: device } } as const;
  const request = async (): Promise<string> => must(await requestRelease(deps, asDevice, { profile: profileOf(run).name, claim }, '127.0.0.1')).id;
  const approve = async (id: string, openLease: boolean): Promise<string> => {
    const shown = must(await getRelease(deps, ownerActor, id));
    must(await approveRelease(deps, ownerActor, id, { expectedReleaseHash: shown.release.bindingHash, openLease }));
    return shown.release.bindingHash;
  };
  const warmUp = await request();
  await approve(warmUp, false);
  must(await collectRelease(deps, asDevice, warmUp));
  const scene: Scene = { run, device, target: null, shownHash: null };
  if (t === 'approve') {
    scene.target = await request();
    scene.shownHash = must(await getRelease(deps, ownerActor, scene.target)).release.bindingHash;
  } else {
    scene.target = await request();
    await approve(scene.target, true);
  }
  if (modeAfterSetup === 'approval') {
    must(await repositories.releases.setReleaseMode({ secretId: run.secret, releaseMode: 'approval', updatedAt: setupAt, auditEvent: () => event('secret.release_mode_changed'), audit: setupAudit }));
  }
  return scene;
};

type Outcome = Record<string, unknown>;

const failureOf = (error: AppError): Outcome => {
  const reason = z.object({ reason: z.string() }).safeParse(error.details).data?.reason ?? null;
  return { ok: false, code: error.code, reason };
};

const runT = async (t: TKind, scene: Scene, clock: () => string): Promise<Outcome> => {
  const deps = lifecycle(deviceDb, scene.run.deviceIds, clock);
  const asDevice = { actor: { kind: 'agent', credential: scene.device } } as const;
  if (t === 'approve') {
    const approved = await approveRelease(deps, ownerActor, scene.target ?? '', { expectedReleaseHash: scene.shownHash ?? '' });
    return approved.ok ? { ok: true, status: approved.value.release.status, openedLease: approved.value.release.openedLease, leaseUntil: approved.value.grant?.leaseUntil ?? null } : failureOf(approved.error);
  }
  if (t === 'collect') {
    const collected = await collectRelease(deps, asDevice, scene.target ?? '');
    return collected.ok
      ? { ok: true, version: collected.value.secret.version, valueMatches: collected.value.value.kind === 'token' && collected.value.value.value === plantedValue(collected.value.secret.version) }
      : failureOf(collected.error);
  }
  const requested = await requestRelease(deps, asDevice, { profile: profileOf(scene.run).name, claim }, '127.0.0.1');
  return requested.ok ? { ok: true, id: requested.value.id, status: requested.value.status, decidedBy: requested.value.decidedBy } : failureOf(requested.error);
};

interface Mutation {
  name: string;
  firstLock: 'profile' | 'secret' | 'credential' | 'sweep';
  modeAfterSetup?: 'approval';
  run: (scene: Scene) => Promise<Result<unknown, AppError> | number | null>;
}

const ownerAudit = (scene: Scene, at = t0) => auditOf(scene.run.ownerIds, { kind: 'owner', authId: null }, at);

const ownerEvent = (scene: Scene, action: AuditAppendInput['action']) => (): AuditAppendInput => ownerAudit(scene)({ action, subject: {}, payload: {} });

const grantTo = (grant: { mode: 'approval' | 'lease'; leaseSeconds: number | null; releasesPerDay: number }) => (scene: Scene) =>
  ownerDb.repositories.releases.putGrant({ profileId: scene.run.profile, credentialId: scene.run.device, nowIso: t0, grant, audit: ownerAudit(scene) });

const modeTo = (releaseMode: 'off' | 'approval' | 'lease') => (scene: Scene) =>
  ownerDb.repositories.releases.setReleaseMode({ secretId: scene.run.secret, releaseMode, updatedAt: t0, auditEvent: ownerEvent(scene, 'secret.release_mode_changed'), audit: ownerAudit(scene) });

const mutations: readonly Mutation[] = [
  { name: 'putGrant mode', firstLock: 'profile', run: grantTo({ mode: 'approval', leaseSeconds: null, releasesPerDay: 50 }) },
  { name: 'putGrant leaseSeconds', firstLock: 'profile', run: grantTo({ mode: 'lease', leaseSeconds: 600, releasesPerDay: 50 }) },
  { name: 'putGrant releasesPerDay', firstLock: 'profile', run: grantTo({ mode: 'lease', leaseSeconds: 3600, releasesPerDay: 1 }) },
  { name: 'removeGrant', firstLock: 'profile', run: (scene) => ownerDb.repositories.releases.removeGrant({ profileId: scene.run.profile, credentialId: scene.run.device, nowIso: t0, audit: ownerAudit(scene) }) },
  { name: 'endLease', firstLock: 'profile', run: (scene) => ownerDb.repositories.releases.endLease({ profileId: scene.run.profile, credentialId: scene.run.device, nowIso: t0, audit: ownerAudit(scene) }) },
  {
    name: 'changeProfile',
    firstLock: 'profile',
    run: (scene) =>
      ownerDb.repositories.releases.changeProfile({
        profileId: scene.run.profile,
        nowIso: t0,
        change: (current) => ok({ description: current.profile.description, config: { ...current.profile, argvAcknowledged: true } }),
        audit: ownerAudit(scene),
      }),
  },
  { name: 'deleteProfile', firstLock: 'profile', run: (scene) => ownerDb.repositories.releases.deleteProfile({ profileId: scene.run.profile, nowIso: t0, audit: ownerAudit(scene) }) },
  { name: 'setReleaseMode off', firstLock: 'secret', run: modeTo('off') },
  { name: 'setReleaseMode approval', firstLock: 'secret', run: modeTo('approval') },
  { name: 'setReleaseMode lease', firstLock: 'secret', modeAfterSetup: 'approval', run: modeTo('lease') },
  {
    name: 'secret rotate',
    firstLock: 'secret',
    run: (scene) =>
      ownerDb.repositories.secrets.rotate({
        secretId: scene.run.secret,
        value: { kind: 'token', value: plantedValue(3) },
        graceSeconds: 0,
        nowIso: t0,
        auditEvent: ownerEvent(scene, 'secret.rotated'),
        leaseAudit: ownerAudit(scene),
      }),
  },
  {
    name: 'secret rollback',
    firstLock: 'secret',
    run: (scene) => ownerDb.repositories.secrets.rollback({ secretId: scene.run.secret, nowIso: t0, auditEvent: ownerEvent(scene, 'secret.rolled_back'), leaseAudit: ownerAudit(scene) }),
  },
  {
    name: 'secret revoke',
    firstLock: 'secret',
    run: (scene) => ownerDb.repositories.secrets.revoke({ secretId: scene.run.secret, nowIso: t0, auditEvent: ownerEvent(scene, 'secret.revoked'), leaseAudit: ownerAudit(scene) }),
  },
  {
    name: 'credential revoke',
    firstLock: 'credential',
    run: async (scene) => {
      await ownerDb.repositories.credentials.revoke(scene.run.device, t0);
      return ownerDb.repositories.releases.endCredentialLeases({ credentialId: scene.run.device, nowIso: t0, audit: ownerAudit(scene) });
    },
  },
  {
    name: 'sweepReleases',
    firstLock: 'sweep',
    run: async (scene) => {
      await ownerDb.repositories.releases.sweepReleases({ nowIso: sweepAt, systemAudit: auditOf(scene.run.ownerIds, { kind: 'system' }, sweepAt) });
      return null;
    },
  },
];

const mutationOutcome = (result: Result<unknown, AppError> | number | null): Outcome =>
  result === null || typeof result === 'number' ? { ok: true } : result.ok ? { ok: true } : failureOf(result.error);

const isoOf = (value: unknown): unknown => (value instanceof Date ? value.toISOString() : value);

const rowsOf = async (sql: string, params: readonly unknown[]): Promise<Record<string, unknown>[]> =>
  z
    .record(z.string(), z.unknown())
    .array()
    .parse((await watcher.query(sql, [...params])).rows)
    .map((row) => Object.fromEntries(Object.entries(row).map(([key, value]) => [key, isoOf(value)])));

const finalRows = async (scene: Scene) => {
  const { run } = scene;
  const grants = await rowsOf(
    'select profile_id, credential_id, mode, lease_seconds, releases_per_day, lease_until, lease_config_version, lease_opened_at, created_at, removed_at from release_grants where profile_id = $1',
    [run.profile],
  );
  for (const row of grants) {
    const parsed = ReleaseGrantSchema.safeParse({
      profileId: row.profile_id,
      credentialId: row.credential_id,
      mode: row.mode,
      leaseSeconds: row.lease_seconds,
      releasesPerDay: row.releases_per_day,
      leaseUntil: row.lease_until,
      leaseConfigVersion: row.lease_config_version,
      leaseOpenedAt: row.lease_opened_at,
      createdAt: row.created_at,
      removedAt: row.removed_at,
    });
    expect(parsed.success, `release_grants row ${JSON.stringify(row)} parses with ReleaseGrantSchema`).toBe(true);
  }
  const actions = (
    await rowsOf("select action::text as action from audit_events where subject->>'profileId' = $1 or subject->>'secretId' = $2 or subject->>'credentialId' = $3", [run.profile, run.secret, run.device])
  )
    .map((row) => String(row.action))
    .sort();
  return {
    grants,
    releases: await rowsOf(
      'select id, status, decided_by, opened_lease, refusal, secret_version, decided_at, collected_at, collectable_until, expires_at from secret_releases where profile_id = $1 order by id',
      [run.profile],
    ),
    secret: await rowsOf('select release_mode, current_version, revoked_at, last_used_at from secrets where id = $1', [run.secret]),
    credential: await rowsOf('select revoked_at from credentials where id = $1', [run.device]),
    profile: await rowsOf('select config_version, argv_acknowledged, deleted_at from release_profiles where id = $1', [run.profile]),
    actions,
  };
};

const normalised = (scene: Scene, value: unknown): string => JSON.stringify(value).replaceAll(scene.run.prefix, 'RUN-');

const lockWaiters = async (): Promise<number> =>
  z.object({ count: z.number() }).array().parse((await watcher.query("select count(*)::int as count from pg_stat_activity where datname = $1 and wait_event_type = 'Lock'", [cloneName])).rows)[0]?.count ?? 0;

const settled = (promise: Promise<unknown>): (() => boolean) => {
  let done = false;
  void promise.then(
    () => {
      done = true;
    },
    () => {
      done = true;
    },
  );
  return () => done;
};

const waitFor = async (condition: () => Promise<boolean>, what: string): Promise<void> => {
  const deadline = Date.now() + 15_000;
  while (!(await condition())) {
    if (Date.now() > deadline) throw new Error(`timed out waiting until ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
};

const blockerSql = (mutation: Mutation, scene: Scene): readonly [string, readonly string[]][] => {
  const profileLock: [string, readonly string[]] = ['select 1 from release_profiles where id = $1 for update', [scene.run.profile]];
  switch (mutation.firstLock) {
    case 'profile':
      return [profileLock];
    case 'secret':
      return [profileLock, ['select 1 from secrets where id = $1 for update', [scene.run.secret]]];
    case 'credential':
      return [profileLock, ['select 1 from credentials where id = $1 for update', [scene.run.device]]];
    case 'sweep':
      return [
        profileLock,
        ['select 1 from release_grants where profile_id = $1 for update', [scene.run.profile]],
        ['select 1 from secret_releases where profile_id = $1 and status in ($2, $3) for update', [scene.run.profile, 'pending', 'approved']],
      ];
  }
};

type Order = 'concurrent' | 'mutation-first' | 'transaction-first';

const play = async (t: TKind, mutation: Mutation, order: Order, clockOf: (mutationDone: () => boolean) => () => string = () => () => t0) => {
  const scene = await setUp(t, mutation.modeAfterSetup ?? 'lease');
  let tOutcome: Outcome;
  let mOutcome: Outcome;
  const guard = async (work: () => Promise<Outcome>): Promise<Outcome> => {
    try {
      return await work();
    } catch (cause) {
      return { threw: cause instanceof Error ? cause.message : String(cause) };
    }
  };
  if (order === 'mutation-first') {
    mOutcome = await guard(async () => mutationOutcome(await mutation.run(scene)));
    tOutcome = await guard(() => runT(t, scene, () => t0));
  } else if (order === 'transaction-first') {
    tOutcome = await guard(() => runT(t, scene, () => t0));
    mOutcome = await guard(async () => mutationOutcome(await mutation.run(scene)));
  } else {
    const blocker = new pg.Client({ connectionString: cloneUrl.toString() });
    await blocker.connect();
    try {
      await blocker.query('begin');
      for (const [statement, params] of blockerSql(mutation, scene)) await blocker.query(statement, [...params]);
      const mPromise = guard(async () => mutationOutcome(await mutation.run(scene)));
      const mDone = settled(mPromise);
      await waitFor(async () => mDone() || (await lockWaiters()) >= 1, `${mutation.name} waits behind the blocker`);
      expect(mDone(), `${mutation.name} waits behind the blocker`).toBe(false);
      const tPromise = guard(() => runT(t, scene, clockOf(mDone)));
      const tDone = settled(tPromise);
      await waitFor(async () => tDone() || (await lockWaiters()) >= 2, `${t} waits for its first lock`);
      expect(tDone(), `${t} waits for its first lock while ${mutation.name} is queued`).toBe(false);
      await blocker.query('commit');
      [mOutcome, tOutcome] = await Promise.all([mPromise, tPromise]);
    } finally {
      await blocker.query('rollback').catch(() => undefined);
      await blocker.end();
    }
  }
  return { scene, t: tOutcome, m: mOutcome, rows: await finalRows(scene) };
};

const comparable = (played: Awaited<ReturnType<typeof play>>): string => normalised(played.scene, { t: played.t, m: played.m, rows: played.rows });

const sound = (played: Awaited<ReturnType<typeof play>>): void => {
  for (const outcome of [played.t, played.m]) {
    expect(outcome.threw, 'no transaction throws (deadlock, serialization or a broken row)').toBeUndefined();
    expect(outcome.code, 'no transaction ends internal').not.toBe('internal');
  }
};

const transactions: readonly TKind[] = ['approve', 'collect', 'request'];

describe('release transactions against concurrent owner writes on two connections (N-2)', () => {
  describe.each(transactions)('%s', (t) => {
    it.each(mutations.map((mutation) => [mutation.name, mutation] as const))(
      'equals a serial order when %s commits while it waits for its first lock, and when it commits just before',
      async (_name, mutation) => {
        const before = await play(t, mutation, 'mutation-first');
        const after = await play(t, mutation, 'transaction-first');
        const concurrent = await play(t, mutation, 'concurrent');
        for (const played of [before, after, concurrent]) sound(played);
        expect([comparable(before), comparable(after)]).toContain(comparable(concurrent));
      },
      60_000,
    );
  });

  it.each(['approve', 'collect'] as const)('reads the clock for %s only once its locks are held', async (t) => {
    const mutation: Mutation = { name: 'putGrant same lease', firstLock: 'profile', run: grantTo({ mode: 'lease', leaseSeconds: 3600, releasesPerDay: 49 }) };
    const played = await play(t, mutation, 'concurrent', (mutationDone) => () => (mutationDone() ? lateAt : t0));
    sound(played);
    expect(played.t).toEqual({ ok: false, code: 'conflict', reason: t === 'approve' ? 'release_not_pending' : 'collect_expired' });
  }, 60_000);
});
