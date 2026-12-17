import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { PGlite } from '@electric-sql/pglite';
import { drizzle } from 'drizzle-orm/pglite';
import { afterEach, describe, expect, it } from 'vitest';

import { createAesGcmEncryptor } from '#adapters/crypto/encryptor.js';
import type { ReleaseRequestInput } from '#core/contract/index.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import { ok, releaseLeaseLength, type Credential, type ReleaseProfile } from '#core/domain/index.js';
import {
  approveRelease,
  collectRelease,
  getRelease,
  putReleaseGrant,
  requestRelease,
  serverEnvSchema,
  type AuditAppendInput,
  type ReleaseAuditFactory,
} from '#core/server/index.js';

import { createDb, type DbHandle } from './client.js';
import { createReleaseRepository } from './release-repository.js';
import * as schema from './schema.js';

const masterKey = Buffer.alloc(32, 3).toString('base64');
const encryptor = createAesGcmEncryptor(masterKey);
const tempDirs: string[] = [];

afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

const openPglite = async (): Promise<DbHandle> => {
  const dataDir = await mkdtemp(join(tmpdir(), 'ztab-lease-bound-'));
  tempDirs.push(dataDir);
  return createDb(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir }), encryptor, sha256Hasher);
};

const t0 = Date.parse('2026-11-20T08:00:00.000Z');
const poolId = '00000000-0000-4000-8000-00000000b001';
const secretId = '00000000-0000-4000-8000-00000000b002';
const deviceId = '00000000-0000-4000-8000-00000000b003';
const profileId = '00000000-0000-4000-8000-00000000b004';

let counter = 0;
const nextId = (): string => {
  counter += 1;
  return `00000000-0000-4000-8000-${counter.toString(16).padStart(12, '0')}`;
};

const ownerEvent = (action: AuditAppendInput['action'], at: string): AuditAppendInput => ({
  id: nextId(),
  at,
  actor: { kind: 'owner', authId: null },
  action,
  subject: {},
  callKind: null,
  payload: {},
});

const audit: ReleaseAuditFactory = (event) => ({ id: nextId(), at: new Date(t0).toISOString(), actor: { kind: 'owner', authId: null }, callKind: null, ...event });

const device: Credential = {
  id: deviceId,
  name: 'device-a',
  connectionId: null,
  secretHash: 'hash',
  executionMode: 'approval',
  grants: [],
  expiresAt: null,
  rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1200, googleCallsPerDay: 20000 },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: new Date(t0).toISOString(),
  lastUsedAt: new Date(t0).toISOString(),
};

const printProfile: ReleaseProfile = {
  id: profileId,
  name: 'lease-print',
  description: '',
  secretId,
  target: { kind: 'stdout' },
  command: null,
  argvAcknowledged: false,
  configVersion: 1,
  createdAt: new Date(t0).toISOString(),
  updatedAt: new Date(t0).toISOString(),
  deletedAt: null,
};

const seed = async (db: DbHandle): Promise<void> => {
  await db.migrate();
  const at = new Date(t0).toISOString();
  expect(await db.repositories.secrets.createPool({ pool: { id: poolId, name: 'apis', description: '', createdAt: at, updatedAt: at }, auditEvent: ownerEvent('secret.pool_created', at) })).toMatchObject({ ok: true });
  expect(
    await db.repositories.secrets.create({
      secret: {
        id: secretId,
        poolId,
        name: 'todoist',
        description: '',
        placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
        hosts: [{ host: 'api.todoist.com', scheme: 'https' }],
        extraRequestHeaders: [],
        approvalPolicy: 'batch',
        rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
        graceSeconds: 0,
        createdAt: at,
      },
      value: { kind: 'token', value: 'planted-lease-bound-VALUE-0042' },
      auditEvent: ownerEvent('secret.created', at),
    }),
  ).toMatchObject({ ok: true });
  await db.repositories.credentials.create(device);
  expect(
    await db.repositories.releases.setReleaseMode({
      secretId,
      releaseMode: 'lease',
      updatedAt: at,
      auditEvent: (facts): AuditAppendInput => ({ ...ownerEvent('secret.release_mode_changed', at), payload: { ...facts } }),
      audit,
    }),
  ).toMatchObject({ ok: true });
  expect(await db.repositories.releases.createProfile({ secretId, build: () => ok(printProfile), audit })).toMatchObject({ ok: true });
};

const mulberry32 = (seedValue: number) => {
  let state = seedValue >>> 0;
  return (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let mixed = Math.imul(state ^ (state >>> 15), 1 | state);
    mixed = (mixed + Math.imul(mixed ^ (mixed >>> 7), 61 | mixed)) ^ mixed;
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 4_294_967_296;
  };
};

const pick = <Item,>(random: () => number, items: readonly Item[]): Item => items[Math.floor(random() * items.length)] ?? items[0] ?? (() => {
  throw new Error('empty choice');
})();

const leaseLengths = [60, 120, 600, 3600, 7200, 28_800] as const;
const bounds = [60, 300, 900, 3600, 28_800] as const;
const steps = [10, 59, 300, 1800, 3600, 7200] as const;
const claim: ReleaseRequestInput['claim'] = { freeArgs: [], hostname: 'node-exec', cwd: '/home/user', cliVersion: '0.1.0', subcommand: 'print' };
const deviceActor = { actor: { kind: 'agent', credential: device } } as const;
const ownerActor = { actor: { kind: 'owner', authId: null } } as const;

type Step =
  | { kind: 'grant'; leaseSeconds: number | null }
  | { kind: 'bound'; maxLeaseSeconds: number }
  | { kind: 'advance'; seconds: number }
  | { kind: 'release' }
  | { kind: 'boundBeforeApprove'; maxLeaseSeconds: number }
  | { kind: 'boundBeforeRender'; maxLeaseSeconds: number }
  | { kind: 'collect' };

type ApprovalOutcome = 'opened' | 'approved' | 'refused';

const generated = (seedValue: number, length: number): Step[] => {
  const random = mulberry32(seedValue);
  return Array.from({ length }, (): Step => {
    const roll = random();
    if (roll < 0.15) return { kind: 'grant', leaseSeconds: random() < 0.15 ? null : pick(random, leaseLengths) };
    if (roll < 0.3) return { kind: 'bound', maxLeaseSeconds: pick(random, bounds) };
    if (roll < 0.5) return { kind: 'advance', seconds: pick(random, steps) };
    if (roll < 0.65) return { kind: 'release' };
    if (roll < 0.77) return { kind: 'boundBeforeApprove', maxLeaseSeconds: pick(random, bounds) };
    if (roll < 0.89) return { kind: 'boundBeforeRender', maxLeaseSeconds: pick(random, bounds) };
    return { kind: 'collect' };
  });
};

const runSequence = async (sequence: readonly Step[]): Promise<ApprovalOutcome[]> => {
  const db = await openPglite();
  try {
    await seed(db);
    let now = t0;
    let maxLeaseSeconds = 28_800;
    let openedAt: number | null = null;
    const leaseDecided: string[] = [];
    const deps = () => ({
      releases: db.repositories.releases,
      ids: { nextId },
      clock: { nowIso: () => new Date(now).toISOString() },
      hasher: sha256Hasher,
      killSwitch: 'off' as const,
      releaseEnabled: true,
      releaseLimits: { maxLeaseSeconds, defaultPerDay: 1000 },
      releaseLifecycle: { pendingSeconds: 600, collectSeconds: 120, maxPending: 1000 },
      notifier: { enqueue: () => Promise.resolve(null) },
    });
    const leaseDecisionInBound = (at: number, what: string): void => {
      expect(openedAt, `${what} decided by a lease that never opened`).not.toBeNull();
      expect(at - (openedAt ?? 0), `${what} decided by a lease ${String((at - (openedAt ?? 0)) / 1000)} s after its opening under a bound of ${String(maxLeaseSeconds)} s`).toBeLessThan(maxLeaseSeconds * 1000);
    };
    const outcomes: ApprovalOutcome[] = [];
    const ownerDetail = async (releaseId: string) => {
      const shown = await getRelease(deps(), ownerActor, releaseId);
      if (!shown.ok) throw new Error(shown.error.message);
      if (!('leaseWouldOpen' in shown.value)) throw new Error('the owner got the agent view of a release');
      return shown.value;
    };
    const requestAndApprove = async ({ boundAtRender, boundAtApprove }: { boundAtRender: number; boundAtApprove: number }): Promise<void> => {
      const boundAtRequest = maxLeaseSeconds;
      const requested = await requestRelease(deps(), deviceActor, { profile: printProfile.name, claim }, '127.0.0.1');
      if (!requested.ok) return;
      if (requested.value.status === 'approved') {
        leaseDecisionInBound(now, `request ${requested.value.id}`);
        leaseDecided.push(requested.value.id);
        return;
      }
      maxLeaseSeconds = boundAtRender;
      const shown = await ownerDetail(requested.value.id);
      const lengthUnder = (bound: number) => (shown.grant === null ? null : releaseLeaseLength(shown.grant, { maxLeaseSeconds: bound }));
      expect(shown.bindingCurrent, 'the card says the binding is current exactly when the clamp sits where it sat at the request').toBe(lengthUnder(boundAtRequest) === lengthUnder(boundAtRender));
      if (!shown.bindingCurrent) expect(shown.leaseWouldOpen, 'a card whose binding moved offers no lease').toBeNull();
      maxLeaseSeconds = boundAtApprove;
      const approved = await approveRelease(deps(), ownerActor, requested.value.id, { expectedReleaseHash: shown.release.bindingHash });
      expect(approved.ok, 'an approval is refused exactly when the bound moved the lease length since the request').toBe(lengthUnder(boundAtRequest) === lengthUnder(boundAtApprove));
      if (boundAtRender === boundAtApprove) expect(approved.ok, 'an approval succeeds exactly when the card it follows said the binding is current').toBe(shown.bindingCurrent);
      if (!approved.ok) {
        expect(approved.error).toMatchObject({ code: 'approval_invalid', details: { reason: 'release_hash_mismatch' } });
        const after = await ownerDetail(requested.value.id);
        expect([after.release.status, after.release.openedLease, after.grant?.leaseUntil ?? null], 'a refused approval leaves the release pending and opens no lease').toEqual([
          'pending',
          false,
          shown.grant?.leaseUntil ?? null,
        ]);
        expect([after.bindingCurrent, after.leaseWouldOpen], 'rendering it again says the binding moved and offers no lease').toEqual([false, null]);
        const again = await approveRelease(deps(), ownerActor, requested.value.id, { expectedReleaseHash: after.release.bindingHash });
        expect(again, 'a second rendering is refused again').toMatchObject({ ok: false, error: { code: 'approval_invalid', details: { reason: 'release_hash_mismatch' } } });
        outcomes.push('refused');
        return;
      }
      const opened = shown.leaseWouldOpen;
      if (opened === null) {
        expect(approved.value.release.openedLease).toBe(false);
        outcomes.push('approved');
        return;
      }
      expect(approved.value.release.openedLease).toBe(true);
      expect(opened.seconds).toBeLessThanOrEqual(maxLeaseSeconds);
      expect(Date.parse(approved.value.grant?.leaseUntil ?? '') - now, 'the lease opened for the length the card showed').toBe(opened.seconds * 1000);
      openedAt = now;
      outcomes.push('opened');
    };
    for (const step of sequence) {
      if (step.kind === 'grant') {
        await putReleaseGrant(deps(), ownerActor, { profileId, credentialId: deviceId }, step.leaseSeconds === null ? { mode: 'approval', releasesPerDay: 1000 } : { mode: 'lease', leaseSeconds: step.leaseSeconds, releasesPerDay: 1000 });
      } else if (step.kind === 'bound') {
        maxLeaseSeconds = step.maxLeaseSeconds;
      } else if (step.kind === 'advance') {
        now += step.seconds * 1000;
      } else if (step.kind === 'release') {
        await requestAndApprove({ boundAtRender: maxLeaseSeconds, boundAtApprove: maxLeaseSeconds });
      } else if (step.kind === 'boundBeforeApprove') {
        await requestAndApprove({ boundAtRender: maxLeaseSeconds, boundAtApprove: step.maxLeaseSeconds });
      } else if (step.kind === 'boundBeforeRender') {
        await requestAndApprove({ boundAtRender: step.maxLeaseSeconds, boundAtApprove: step.maxLeaseSeconds });
      } else {
        const id = leaseDecided.pop();
        if (id === undefined) continue;
        const collected = await collectRelease(deps(), deviceActor, id);
        if (collected.ok) leaseDecisionInBound(now, `collect ${id}`);
      }
    }
    return outcomes;
  } finally {
    await db.close();
  }
};

describe('lease bound in force at every decision (N-3)', () => {
  it('opens a lease written under a higher bound for the lowered bound and stops deciding by it once that bound has passed', async () => {
    await runSequence([
      { kind: 'grant', leaseSeconds: 28_800 },
      { kind: 'bound', maxLeaseSeconds: 3600 },
      { kind: 'release' },
      { kind: 'advance', seconds: 1800 },
      { kind: 'release' },
      { kind: 'advance', seconds: 3600 },
      { kind: 'release' },
    ]);
  }, 60_000);

  it('cuts a running lease when the bound is lowered below the time it has run', async () => {
    await runSequence([
      { kind: 'grant', leaseSeconds: 7200 },
      { kind: 'release' },
      { kind: 'bound', maxLeaseSeconds: 900 },
      { kind: 'advance', seconds: 1800 },
      { kind: 'release' },
      { kind: 'collect' },
    ]);
  }, 60_000);

  it('refuses an approval after a bound change that moved the shown lease length, raised or lowered, and approves a new request', async () => {
    expect(
      await runSequence([
        { kind: 'grant', leaseSeconds: 28_800 },
        { kind: 'bound', maxLeaseSeconds: 3600 },
        { kind: 'boundBeforeApprove', maxLeaseSeconds: 28_800 },
        { kind: 'boundBeforeApprove', maxLeaseSeconds: 3600 },
        { kind: 'release' },
      ]),
    ).toEqual(['refused', 'refused', 'opened']);
  }, 60_000);

  it('approves across a bound change that leaves the shown lease length as it was', async () => {
    expect(
      await runSequence([
        { kind: 'grant', leaseSeconds: 600 },
        { kind: 'boundBeforeApprove', maxLeaseSeconds: 3600 },
        { kind: 'advance', seconds: 700 },
        { kind: 'boundBeforeApprove', maxLeaseSeconds: 28_800 },
        { kind: 'advance', seconds: 700 },
        { kind: 'grant', leaseSeconds: null },
        { kind: 'boundBeforeApprove', maxLeaseSeconds: 60 },
      ]),
    ).toEqual(['opened', 'opened', 'approved']);
  }, 60_000);

  it('says the binding moved on a card rendered after a bound change that moved the clamp since the request, raised or lowered, and offers no approval', async () => {
    expect(
      await runSequence([
        { kind: 'grant', leaseSeconds: 28_800 },
        { kind: 'bound', maxLeaseSeconds: 3600 },
        { kind: 'boundBeforeRender', maxLeaseSeconds: 28_800 },
        { kind: 'boundBeforeRender', maxLeaseSeconds: 3600 },
        { kind: 'release' },
      ]),
    ).toEqual(['refused', 'refused', 'opened']);
  }, 60_000);

  it('keeps the binding current on a card rendered after a bound change that leaves the clamp where it was', async () => {
    expect(
      await runSequence([
        { kind: 'grant', leaseSeconds: 600 },
        { kind: 'boundBeforeRender', maxLeaseSeconds: 3600 },
        { kind: 'advance', seconds: 700 },
        { kind: 'boundBeforeRender', maxLeaseSeconds: 28_800 },
      ]),
    ).toEqual(['opened', 'opened']);
  }, 60_000);

  it.each(Array.from({ length: 8 }, (_, index) => index + 1))('holds for generated sequence %i of grant writes, bound changes, approvals, requests and collects', async (seedValue) => {
    await runSequence(generated(seedValue, 40));
  }, 60_000);

  it('generates bound changes between render and approve that move the shown lease length', async () => {
    const outcomes: ApprovalOutcome[] = [];
    for (const seedValue of [1, 2, 3, 4, 5, 6, 7, 8]) outcomes.push(...(await runSequence(generated(seedValue, 40))));
    expect(outcomes).toContain('refused');
    expect(outcomes).toContain('opened');
  }, 120_000);
});

type GrantInput = Parameters<typeof putReleaseGrant>[3];

interface PendingWorld {
  db: DbHandle;
  setBound: (maxLeaseSeconds: number) => void;
  grant: (input: GrantInput) => Promise<unknown>;
}

type Change = (world: PendingWorld) => Promise<void>;

const grantWrite =
  (input: GrantInput): Change =>
  async ({ grant }) => {
    expect(await grant(input)).toMatchObject({ ok: true });
  };

const changesBetweenRequestAndRender: ReadonlyArray<readonly [string, Change]> = [
  ['a grant length change', grantWrite({ mode: 'lease', leaseSeconds: 1800, releasesPerDay: 1000 })],
  ['a grant mode change', grantWrite({ mode: 'approval', releasesPerDay: 1000 })],
  [
    'a release mode change from lease to approval',
    async ({ db }) => {
      const at = new Date(t0).toISOString();
      expect(
        await db.repositories.releases.setReleaseMode({
          secretId,
          releaseMode: 'approval',
          updatedAt: at,
          auditEvent: (facts): AuditAppendInput => ({ ...ownerEvent('secret.release_mode_changed', at), payload: { ...facts } }),
          audit,
        }),
      ).toMatchObject({ ok: true });
    },
  ],
  [
    'a raised lease bound',
    ({ setBound }) => {
      setBound(28_800);
      return Promise.resolve();
    },
  ],
  [
    'a lowered lease bound',
    ({ setBound }) => {
      setBound(600);
      return Promise.resolve();
    },
  ],
];

describe('a card rendered after a change between request and render (Q-1)', () => {
  const pending = async () => {
    const db = await openPglite();
    await seed(db);
    let maxLeaseSeconds = 28_800;
    const deps = () => ({
      releases: db.repositories.releases,
      ids: { nextId },
      clock: { nowIso: () => new Date(t0).toISOString() },
      hasher: sha256Hasher,
      killSwitch: 'off' as const,
      releaseEnabled: true,
      releaseLimits: { maxLeaseSeconds, defaultPerDay: 1000 },
      releaseLifecycle: { pendingSeconds: 600, collectSeconds: 120, maxPending: 1000 },
      notifier: { enqueue: () => Promise.resolve(null) },
    });
    const grant = (input: GrantInput) => putReleaseGrant(deps(), ownerActor, { profileId, credentialId: deviceId }, input);
    expect(await grant({ mode: 'lease', leaseSeconds: 7200, releasesPerDay: 1000 })).toMatchObject({ ok: true });
    maxLeaseSeconds = 3600;
    const requested = await requestRelease(deps(), deviceActor, { profile: printProfile.name, claim }, '127.0.0.1');
    if (!requested.ok) throw new Error(requested.error.message);
    expect(requested.value.status).toBe('pending');
    const setBound = (bound: number): void => {
      maxLeaseSeconds = bound;
    };
    return { db, deps, grant, setBound, releaseId: requested.value.id };
  };

  const shownAndApproved = async ({ db, deps, releaseId }: Awaited<ReturnType<typeof pending>>) => {
    try {
      const shown = await getRelease(deps(), ownerActor, releaseId);
      if (!shown.ok || !('bindingCurrent' in shown.value)) throw new Error('no owner detail');
      const approved = await approveRelease(deps(), ownerActor, releaseId, { expectedReleaseHash: shown.value.release.bindingHash });
      return { shown: shown.value, approved };
    } finally {
      await db.close();
    }
  };

  it('keeps the binding current and approves when nothing changed', async () => {
    const { shown, approved } = await shownAndApproved(await pending());
    expect([shown.bindingCurrent, shown.leaseWouldOpen, approved.ok]).toEqual([true, { seconds: 3600 }, true]);
  }, 60_000);

  it.each(changesBetweenRequestAndRender)('after %s, says the binding moved, offers no lease and the approval is refused', async (_name, change) => {
    const world = await pending();
    await change(world);
    const { shown, approved } = await shownAndApproved(world);
    expect([shown.release.status, shown.bindingCurrent, shown.leaseWouldOpen]).toEqual(['pending', false, null]);
    expect(approved).toMatchObject({ ok: false, error: { code: 'approval_invalid', details: { reason: 'release_hash_mismatch' } } });
  }, 60_000);
});

describe('request existence hiding (N-16)', () => {
  it('issues the same statements for an unknown and for an existing but ungranted profile name', async () => {
    const seeded = await openPglite();
    await seed(seeded);
    await seeded.close();
    const dataDir = tempDirs.at(-1) ?? '';
    const client = new PGlite(dataDir);
    try {
      const statements: string[] = [];
      const logged = drizzle(client, { schema, logger: { logQuery: (query) => statements.push(query) } });
      const releases = createReleaseRepository(logged, () => Promise.reject(new Error('a refused request appends no audit event')), encryptor);
      const deps = {
        releases,
        ids: { nextId },
        clock: { nowIso: () => new Date(t0).toISOString() },
        hasher: sha256Hasher,
        killSwitch: 'off' as const,
        releaseEnabled: true,
        releaseLimits: { maxLeaseSeconds: 28_800 },
        releaseLifecycle: { pendingSeconds: 600, collectSeconds: 120, maxPending: 5 },
        notifier: { enqueue: () => Promise.resolve(null) },
      };
      const issued = async (profile: string) => {
        statements.length = 0;
        const result = await requestRelease(deps, deviceActor, { profile, claim }, '127.0.0.1');
        return { result, statements: [...statements] };
      };
      const unknown = await issued('never-made');
      const ungranted = await issued(printProfile.name);
      expect(unknown.result).toEqual(ungranted.result);
      expect(unknown.result).toMatchObject({ ok: false, error: { code: 'forbidden', details: { reason: 'release_not_granted' } } });
      expect(ungranted.statements).toEqual(unknown.statements);
      expect(unknown.statements.length).toBeGreaterThan(0);
    } finally {
      await client.close();
    }
  }, 60_000);
});
