import { describe, expect, it } from 'vitest';

import type { ReleaseRequestInput } from '#core/contract/index.js';

import { err, notFound, ok, type AppError, type Credential, type ReleaseGrant, type ReleaseProfile, type SecretRelease } from '#core/domain/index.js';

import type { UseCaseContext } from '../authorize.js';
import type { ReleaseCollectFacts, ReleaseCollectVerdict, ReleaseRequestFacts, ReleaseView } from '../ports.js';

import {
  approveRelease,
  cancelRelease,
  collectRelease,
  getRelease,
  grantedReleaseProfiles,
  listReleases,
  rejectRelease,
  reportRelease,
  requestRelease,
} from './release-lifecycle.js';

const now = '2026-11-20T08:00:00.000Z';
const later = '2026-11-20T09:00:00.000Z';
const earlier = '2026-11-20T07:00:00.000Z';
const credentialId = '00000000-0000-4000-8000-000000000071';
const profileId = '00000000-0000-4000-8000-000000000061';
const secretId = '00000000-0000-4000-8000-000000000041';
const releaseId = '00000000-0000-4000-8000-000000000081';
const claim: ReleaseRequestInput['claim'] = { freeArgs: [], hostname: 'node-exec', cwd: '/home/user', cliVersion: '0.1.0', subcommand: 'print' };

const credential: Credential = {
  id: credentialId,
  name: 'node-exec',
  connectionId: null,
  secretHash: 'hash',
  executionMode: 'approval',
  grants: [],
  expiresAt: null,
  rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1_200, googleCallsPerDay: 20_000 },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: now,
  lastUsedAt: now,
};

const agent: UseCaseContext = { actor: { kind: 'agent', credential } };
const owner: UseCaseContext = { actor: { kind: 'owner', authId: null } };

const profile: ReleaseProfile = {
  id: profileId,
  name: 'kube-test-1',
  description: '',
  secretId,
  target: { kind: 'stdout' },
  command: null,
  argvAcknowledged: false,
  configVersion: 1,
  createdAt: now,
  updatedAt: now,
  deletedAt: null,
};

const grant: ReleaseGrant = {
  profileId,
  credentialId,
  mode: 'lease',
  leaseSeconds: 600,
  releasesPerDay: 5,
  leaseUntil: later,
  leaseConfigVersion: 1,
  leaseOpenedAt: now,
  createdAt: now,
  removedAt: null,
};

const secret = { id: secretId, pool: 'fleet-test', name: 'kube-agent', placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' }, releaseMode: 'lease', revokedAt: null, currentVersion: 2, currentVersionUsable: true } as const;

const release: SecretRelease = {
  id: releaseId,
  credentialId,
  profileId,
  secretId,
  profileConfigVersion: 1,
  status: 'approved',
  clientRef: null,
  claim,
  peer: '127.0.0.1',
  bindingHash: 'h',
  decidedBy: 'lease',
  openedLease: false,
  createdAt: now,
  decidedAt: now,
  collectableUntil: later,
  collectedAt: null,
  expiresAt: null,
  secretVersion: null,
  refusal: null,
  report: null,
};

const view: ReleaseView = { release, credentialName: credential.name, profile, secret, grant };

const requestFacts: ReleaseRequestFacts = { profile, secret, grant: { ...grant, mode: 'approval', leaseSeconds: null, leaseUntil: null, leaseConfigVersion: null, leaseOpenedAt: null }, existing: null, pendingCount: 0, usedToday: 0 };

const collectFacts: ReleaseCollectFacts = { ...view, credential: { revokedAt: null, expiresAt: null }, usedToday: 0 };

const unused = () => Promise.reject(new Error('not used by this test'));

type Releases = Parameters<typeof requestRelease>[0]['releases'];

const deps = (releases: Partial<Releases>, overrides: { killSwitch?: 'off' | 'all'; releaseEnabled?: boolean } = {}) => {
  const notified: unknown[] = [];
  return {
    notified,
    deps: {
      releases: {
        listReleases: unused,
        findRelease: unused,
        grantedProfiles: unused,
        request: unused,
        approve: unused,
        close: unused,
        collect: unused,
        report: unused,
        ...releases,
      },
      ids: { nextId: () => '00000000-0000-4000-8000-0000000000a1' },
      clock: { nowIso: () => now },
      hasher: { sha256Hex: (input: string) => `sha:${String(input.length)}` },
      killSwitch: overrides.killSwitch ?? 'off',
      releaseEnabled: overrides.releaseEnabled ?? true,
      releaseLifecycle: { pendingSeconds: 600, collectSeconds: 120, maxPending: 2 },
      releaseLimits: { maxLeaseSeconds: 28_800 },
      notifier: {
        enqueue: (event: unknown) => {
          notified.push(event);
          return Promise.resolve(null);
        },
      },
    },
  };
};

const reasonOf = (error: AppError | undefined): unknown => (error?.details !== null && typeof error?.details === 'object' && 'reason' in error.details ? error.details.reason : undefined);

const planOutcome = async (facts: ReleaseRequestFacts, input: { claim?: ReleaseRequestInput['claim']; clientRef?: string } = {}) => {
  let planned: unknown = null;
  const { deps: d } = deps({
    request: (call) => {
      const result = call.plan(facts, now);
      planned = result;
      return Promise.resolve(result.ok ? ok({ view: { ...view, release: result.value.release }, created: true }) : result);
    },
  });
  const result = await requestRelease(d, agent, { profile: profile.name, claim: input.claim ?? claim, ...(input.clientRef === undefined ? {} : { clientRef: input.clientRef }) }, 'p'.repeat(300));
  return { result, planned };
};

describe('requestRelease checks in order', () => {
  it.each<[string, ReleaseRequestFacts, string]>([
    ['the release mode before revocation', { ...requestFacts, secret: { ...secret, releaseMode: 'off', revokedAt: now, currentVersionUsable: false } }, 'release_disabled'],
    ['revocation before the usable version', { ...requestFacts, secret: { ...secret, revokedAt: now, currentVersionUsable: false } }, 'secret_revoked'],
    ['the usable version before the claim', { ...requestFacts, secret: { ...secret, currentVersionUsable: false } }, 'secret_no_usable_version'],
    ['the pending cap before the daily bucket', { ...requestFacts, pendingCount: 2, usedToday: 5 }, 'release_pending_cap'],
    ['the daily bucket last', { ...requestFacts, usedToday: 5 }, 'release_daily_bucket'],
  ])('reports %s', async (_label, facts, reason) => {
    const { result } = await planOutcome(facts);
    expect(result.ok ? null : reasonOf(result.error)).toBe(reason);
  });

  it('refuses free arguments for a profile without them before the pending cap, and a placeholder even when admitted', async () => {
    const withArgs: ReleaseRequestInput['claim'] = { ...claim, subcommand: 'run', freeArgs: ['--all'] };
    expect((await planOutcome({ ...requestFacts, pendingCount: 2 }, { claim: withArgs })).result).toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'free_args_refused' } } });
    const admitting = { ...profile, command: { executable: '/usr/bin/gh', sha256: null, fixedArgs: [], freeArgs: 'any' as const, maxRunSeconds: null } };
    expect((await planOutcome({ ...requestFacts, profile: admitting }, { claim: withArgs })).result).toMatchObject({ ok: true });
    expect((await planOutcome({ ...requestFacts, profile: admitting }, { claim: { ...withArgs, freeArgs: ['{{ztab:value}}'] } })).result).toMatchObject({
      ok: false,
      error: { details: { reason: 'free_args_refused' } },
    });
  });

  it('creates a pending release with an expiry and a notification, or an approved one under a live lease without one', async () => {
    const pending = await planOutcome(requestFacts);
    expect(pending.planned).toMatchObject({ ok: true, value: { kind: 'create', release: { status: 'pending', decidedBy: null, expiresAt: '2026-11-20T08:10:00.000Z', collectableUntil: null, peer: 'p'.repeat(256) } } });
    const leased = await planOutcome({ ...requestFacts, grant });
    expect(leased.planned).toMatchObject({ ok: true, value: { release: { status: 'approved', decidedBy: 'lease', decidedAt: now, collectableUntil: '2026-11-20T08:02:00.000Z', expiresAt: null } } });
    const stale = await planOutcome({ ...requestFacts, grant: { ...grant, leaseConfigVersion: 9 } });
    expect(stale.planned).toMatchObject({ value: { release: { status: 'pending' } } });
    const approvalSecret = await planOutcome({ ...requestFacts, grant, secret: { ...secret, releaseMode: 'approval' } });
    expect(approvalSecret.planned).toMatchObject({ value: { release: { status: 'pending' } } });
  });

  it('replays the first release for the same profile and claim, and nothing else', async () => {
    const existing = { ...release, status: 'pending' as const, clientRef: 'run-1' };
    expect((await planOutcome({ ...requestFacts, existing, secret: { ...secret, releaseMode: 'off' } }, { clientRef: 'run-1' })).planned).toMatchObject({ ok: true, value: { kind: 'replay' } });
    expect((await planOutcome({ ...requestFacts, existing: { ...existing, claim: null } }, { clientRef: 'run-1' })).result).toMatchObject({ ok: false, error: { details: { reason: 'client_ref_reused' } } });
    expect((await planOutcome({ ...requestFacts, existing: { ...existing, profileId: secretId } }, { clientRef: 'run-1' })).result).toMatchObject({ ok: false, error: { code: 'conflict' } });
  });

  it('notifies only for a newly created pending release and passes refusals through', async () => {
    const created = deps({ request: () => Promise.resolve(ok({ view: { ...view, release: { ...release, status: 'pending' } }, created: true })) });
    await requestRelease(created.deps, agent, { profile: profile.name, claim }, '127.0.0.1');
    const replayed = deps({ request: () => Promise.resolve(ok({ view: { ...view, release: { ...release, status: 'pending' } }, created: false })) });
    await requestRelease(replayed.deps, agent, { profile: profile.name, claim }, '127.0.0.1');
    const refused = deps({ request: () => Promise.resolve(err(notFound('x'))) });
    expect(await requestRelease(refused.deps, agent, { profile: profile.name, claim }, '127.0.0.1')).toMatchObject({ ok: false });
    expect([created.notified.length, replayed.notified.length, refused.notified.length]).toEqual([1, 0, 0]);
    expect(await requestRelease(created.deps, owner, { profile: profile.name, claim }, '127.0.0.1')).toMatchObject({ ok: false, error: { code: 'forbidden' } });
  });
});

const verdictOf = async (facts: ReleaseCollectFacts, overrides: { killSwitch?: 'off' | 'all'; releaseEnabled?: boolean } = {}) => {
  const box: { decided: ReleaseCollectVerdict | null } = { decided: null };
  const { deps: d } = deps(
    {
      collect: (call) => {
        box.decided = call.verdict(facts, now);
        return Promise.resolve(err(notFound('stop')));
      },
    },
    overrides,
  );
  await collectRelease(d, agent, releaseId);
  return box.decided;
};

describe('collectRelease re-checks in order', () => {
  it.each<[string, ReleaseCollectFacts, string, string]>([
    ['a collected release', { ...collectFacts, release: { ...release, status: 'collected' } }, 'deny', 'already_collected'],
    ['a refused release without a stored refusal', { ...collectFacts, release: { ...release, status: 'refused' } }, 'deny', 'release_not_approved'],
    ['a refused release with its stored refusal', { ...collectFacts, release: { ...release, status: 'refused', refusal: { code: 'forbidden', reason: 'release_disabled' } } }, 'deny', 'release_disabled'],
    ['an expired credential before the grant', { ...collectFacts, credential: { revokedAt: null, expiresAt: earlier }, grant: null }, 'refuse', 'credential_expired'],
    ['a missing grant before the profile', { ...collectFacts, grant: null, profile: { ...profile, deletedAt: now } }, 'refuse', 'release_not_granted'],
    ['a lease that ended before the profile', { ...collectFacts, grant: { ...grant, leaseUntil: null, leaseConfigVersion: null, leaseOpenedAt: null }, profile: { ...profile, deletedAt: now } }, 'refuse', 'release_mode_not_admitted'],
    ['a profile change before the secret', { ...collectFacts, profile: { ...profile, configVersion: 2 }, grant: { ...grant, leaseConfigVersion: 1 }, release: { ...release, decidedBy: 'owner' }, secret: { ...secret, revokedAt: now } }, 'refuse', 'release_profile_changed'],
    ['a revoked secret before its mode', { ...collectFacts, secret: { ...secret, revokedAt: now, releaseMode: 'off' } }, 'refuse', 'secret_revoked'],
    ['a secret mode off', { ...collectFacts, secret: { ...secret, releaseMode: 'off' } }, 'refuse', 'release_disabled'],
    ['a lease release on a secret no longer in lease', { ...collectFacts, secret: { ...secret, releaseMode: 'approval', currentVersionUsable: false } }, 'refuse', 'release_mode_not_admitted'],
    ['a destroyed current version before the bucket', { ...collectFacts, secret: { ...secret, currentVersionUsable: false }, usedToday: 5 }, 'refuse', 'secret_no_usable_version'],
    ['a spent bucket', { ...collectFacts, usedToday: 5 }, 'refuse', 'release_daily_bucket'],
  ])('stops at %s', async (_label, facts, kind, reason) => {
    const decided = await verdictOf(facts);
    expect(decided).toMatchObject({ kind });
    expect(decided !== null && decided.kind !== 'collect' ? reasonOf(decided.error) : null).toBe(reason);
  });

  it('answers the switches first, refuses only an approved release with them, and collects when everything holds', async () => {
    expect(await verdictOf({ ...collectFacts, credential: { revokedAt: now, expiresAt: null } }, { killSwitch: 'all' })).toMatchObject({ kind: 'refuse', error: { details: { reason: 'kill_switch' } } });
    expect(await verdictOf({ ...collectFacts, release: { ...release, status: 'pending' } }, { releaseEnabled: false })).toMatchObject({ kind: 'deny', error: { details: { reason: 'release_disabled_server' } } });
    expect(await verdictOf({ ...collectFacts, release: { ...release, status: 'collected' } }, { killSwitch: 'all' })).toMatchObject({ kind: 'deny', error: { details: { reason: 'kill_switch' } } });
    expect(await verdictOf(collectFacts)).toEqual({ kind: 'collect' });
    expect(await verdictOf({ ...collectFacts, release: { ...release, decidedBy: 'owner' }, grant: { ...grant, mode: 'approval', leaseSeconds: null, leaseUntil: null, leaseConfigVersion: null, leaseOpenedAt: null }, secret: { ...secret, releaseMode: 'approval' } })).toEqual({
      kind: 'collect',
    });
  });

  it('reports the lease end only while the lease is live and refuses an owner', async () => {
    const collected = (grantNow: ReleaseGrant | null) =>
      deps({ collect: () => Promise.resolve(ok({ view: { ...view, grant: grantNow, release: { ...release, status: 'collected', secretVersion: 2 } }, value: { kind: 'token', value: 'v' }, nowIso: now })) }).deps;
    expect(await collectRelease(collected(grant), agent, releaseId)).toMatchObject({ ok: true, value: { leaseUntil: later, profile: { grantMode: 'lease' }, secret: { version: 2 } } });
    expect(await collectRelease(collected(null), agent, releaseId)).toMatchObject({ ok: true, value: { leaseUntil: null, profile: { grantMode: 'approval' } } });
    expect(await collectRelease(collected(grant), owner, releaseId)).toMatchObject({ ok: false, error: { code: 'forbidden' } });
  });

  it('names the collected version even when a rotation committed during the collect, and never the current one in its place', async () => {
    const rotatedDuring = (secretVersion: number | null) =>
      deps({ collect: () => Promise.resolve(ok({ view: { ...view, secret: { ...secret, currentVersion: 3 }, release: { ...release, status: 'collected', secretVersion } }, value: { kind: 'token', value: 'v' }, nowIso: now })) }).deps;
    expect(await collectRelease(rotatedDuring(2), agent, releaseId)).toMatchObject({ ok: true, value: { secret: { version: 2 }, release: { secretVersion: 2 } } });
    const unversioned = await collectRelease(rotatedDuring(null), agent, releaseId);
    expect(unversioned).toMatchObject({ ok: false, error: { code: 'internal' } });
    expect(JSON.stringify(unversioned)).not.toContain('"v"');
  });
});

describe('approveRelease binding', () => {
  const approveWith = async (current: ReleaseView, input: { expectedReleaseHash: string; openLease?: boolean }) => {
    let planned: unknown = null;
    const { deps: d } = deps({
      approve: (call) => {
        planned = call.plan(current, now);
        return Promise.resolve(err(notFound('stop')));
      },
    });
    await approveRelease(d, owner, releaseId, input);
    return planned;
  };
  const pending = { ...release, status: 'pending' as const, decidedBy: null };
  const bound = async (current: ReleaseView): Promise<string> => {
    let hash = '';
    const { deps: d } = deps({
      request: (call) => {
        const result = call.plan({ ...requestFacts, profile: current.profile, secret: current.secret, grant: current.grant ?? grant }, now);
        if (result.ok) hash = result.value.release.bindingHash;
        return Promise.resolve(err(notFound('stop')));
      },
    });
    await requestRelease(d, agent, { profile: profile.name, claim }, '127.0.0.1');
    return hash;
  };

  it('refuses a deleted profile, a purged claim and a lease on an approval secret', async () => {
    const current = { ...view, release: { ...pending, bindingHash: await bound(view) } };
    expect(await approveWith(current, { expectedReleaseHash: current.release.bindingHash })).toEqual({ ok: true, value: { leaseSeconds: 600 } });
    expect(await approveWith({ ...current, profile: { ...profile, deletedAt: now } }, { expectedReleaseHash: current.release.bindingHash })).toMatchObject({
      ok: false,
      error: { code: 'approval_invalid', details: { reason: 'release_hash_mismatch' } },
    });
    expect(await approveWith({ ...current, release: { ...current.release, claim: null } }, { expectedReleaseHash: current.release.bindingHash })).toMatchObject({ ok: false });
    const approvalSecret = { ...view, secret: { ...secret, releaseMode: 'approval' as const } };
    const onApproval = { ...approvalSecret, release: { ...pending, bindingHash: await bound(approvalSecret) } };
    expect(await approveWith(onApproval, { expectedReleaseHash: onApproval.release.bindingHash })).toEqual({ ok: true, value: { leaseSeconds: null } });
    expect(await approveWith(onApproval, { expectedReleaseHash: onApproval.release.bindingHash, openLease: true })).toMatchObject({ ok: false, error: { details: { reason: 'lease_not_admitted' } } });
    const { deps: d } = deps({});
    expect(await approveRelease(d, agent, releaseId, { expectedReleaseHash: 'x' })).toMatchObject({ ok: false, error: { code: 'forbidden' } });
  });
});

describe('release reads', () => {
  it('lists with the owner filters, forces an agent to its own credential and hides another credential release', async () => {
    const calls: unknown[] = [];
    const listing: Partial<Releases> = {
      listReleases: (filter) => {
        calls.push(filter);
        return Promise.resolve([view]);
      },
      findRelease: () => Promise.resolve({ ...view, release: { ...release, credentialId: profileId } }),
    };
    const { deps: d } = deps(listing);
    await listReleases(d, owner, { status: 'pending', credential: secretId });
    await listReleases(d, agent, { credential: secretId });
    expect(calls).toEqual([
      { credentialId: secretId, profileId: undefined, status: 'pending', limit: 200 },
      { credentialId, profileId: undefined, status: undefined, limit: 200 },
    ]);
    expect(await getRelease(d, agent, releaseId)).toMatchObject({ ok: false, error: { code: 'not_found' } });
    expect(await getRelease(d, owner, releaseId)).toMatchObject({ ok: true, value: { effectiveMode: 'lease', leaseWouldOpen: null } });
    const { deps: ungranted } = deps({ findRelease: () => Promise.resolve({ ...view, grant: null, release: { ...release, status: 'pending' } }) });
    expect(await getRelease(ungranted, owner, releaseId)).toMatchObject({ ok: true, value: { grant: null, effectiveMode: null, leaseWouldOpen: null } });
    const { deps: none } = deps({ findRelease: () => Promise.resolve(null) });
    expect(await getRelease(none, owner, releaseId)).toMatchObject({ ok: false, error: { code: 'not_found' } });
    expect(await listReleases(d, { actor: { kind: 'system' } }, {})).toMatchObject({ ok: false, error: { code: 'forbidden' } });
    expect(await getRelease(d, { actor: { kind: 'system' } }, releaseId)).toMatchObject({ ok: false, error: { code: 'forbidden' } });
    expect(await cancelRelease(d, { actor: { kind: 'system' } }, releaseId)).toMatchObject({ ok: false, error: { code: 'forbidden' } });
    expect(await rejectRelease(d, agent, releaseId)).toMatchObject({ ok: false, error: { code: 'forbidden' } });
  });

  it('shows a granted profile with its lease end only while the lease is live, and reports pass through', async () => {
    const { deps: d } = deps({
      grantedProfiles: () =>
        Promise.resolve([
          { profile, secret: { pool: 'fleet-test', name: 'kube-agent' }, grant },
          { profile: { ...profile, configVersion: 2 }, secret: { pool: 'fleet-test', name: 'kube-agent' }, grant },
        ]),
      report: (call) => Promise.resolve(ok({ ...view, release: { ...release, report: call.report } })),
    });
    expect(await grantedReleaseProfiles(d, agent)).toMatchObject({ ok: true, value: [{ leaseUntil: later, grantMode: 'lease' }, { leaseUntil: null }] });
    expect(await grantedReleaseProfiles(d, owner)).toMatchObject({ ok: false });
    expect(await reportRelease(d, agent, releaseId, { exitCode: 0, signal: null, durationMs: 5 })).toMatchObject({ ok: true, value: { report: { durationMs: 5 } } });
    expect(await reportRelease(d, owner, releaseId, { exitCode: 0, signal: null, durationMs: 5 })).toMatchObject({ ok: false });
    const { deps: failing } = deps({ report: () => Promise.resolve(err(notFound('x'))) });
    expect(await reportRelease(failing, agent, releaseId, { exitCode: 0, signal: null, durationMs: 5 })).toMatchObject({ ok: false, error: { code: 'not_found' } });
  });
});

