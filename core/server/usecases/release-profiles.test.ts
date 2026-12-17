import { describe, expect, it } from 'vitest';

import { ok, type ReleaseProfile, type SecretRelease } from '#core/domain/index.js';

import type { UseCaseContext } from '../authorize.js';
import type { ReleaseGrantView, ReleaseProfileView } from '../ports.js';

import { deleteReleaseProfile, getReleaseProfile, listReleaseProfiles, releaseHealthFacts, updateReleaseProfile } from './releases.js';

const now = '2026-11-20T08:00:00.000Z';
const profileId = '00000000-0000-4000-8000-000000000061';
const secretId = '00000000-0000-4000-8000-000000000041';
const owner = { actor: { kind: 'owner', authId: null } } as const;

const profile: ReleaseProfile = {
  id: profileId,
  name: 'kube-test-1',
  description: '',
  secretId,
  target: { kind: 'kubectl_exec_credential', expirySeconds: 600 },
  command: null,
  argvAcknowledged: false,
  configVersion: 1,
  createdAt: now,
  updatedAt: now,
  deletedAt: null,
};

const view: ReleaseProfileView = { profile, secret: { id: secretId, pool: 'fleet-test', name: 'kube-agent' }, grants: [] };

const release: SecretRelease = {
  id: '00000000-0000-4000-8000-000000000081',
  credentialId: '00000000-0000-4000-8000-000000000071',
  profileId,
  secretId,
  profileConfigVersion: 1,
  status: 'collected',
  clientRef: null,
  claim: { freeArgs: [], hostname: 'node-exec', cwd: '/home/user', cliVersion: '0.1.0', subcommand: 'exec-credential' },
  peer: '100.64.0.7',
  bindingHash: 'c'.repeat(64),
  decidedBy: 'lease',
  openedLease: false,
  createdAt: now,
  decidedAt: now,
  collectableUntil: now,
  collectedAt: now,
  expiresAt: null,
  secretVersion: 2,
  refusal: null,
  report: null,
};

const unused = () => Promise.reject(new Error('not used by this test'));

const releases = (overrides: Partial<Parameters<typeof listReleaseProfiles>[0]['releases']> = {}): Parameters<typeof listReleaseProfiles>[0]['releases'] => ({
  listProfiles: () => Promise.resolve([view]),
  findProfile: () => Promise.resolve(view),
  recentReleases: () => Promise.resolve([release]),
  credentialGrants: unused,
  createProfile: unused,
  changeProfile: unused,
  deleteProfile: unused,
  putGrant: unused,
  removeGrant: unused,
  endLease: unused,
  ...overrides,
});

const deps = (overrides: Partial<Parameters<typeof listReleaseProfiles>[0]['releases']> = {}) => ({
  releases: releases(overrides),
  ids: { nextId: () => '00000000-0000-4000-8000-0000000000a1' },
  clock: { nowIso: () => now },
  releaseLimits: { maxLeaseSeconds: 28_800, defaultPerDay: 500 },
});

describe('release profile use cases', () => {
  it('summarises the recent releases of a profile without their claim, report or binding', async () => {
    const shown = await getReleaseProfile(deps(), owner, profileId);
    expect(shown).toEqual({
      ok: true,
      value: {
        profile: {
          id: profileId,
          name: 'kube-test-1',
          description: '',
          secret: view.secret,
          target: profile.target,
          command: null,
          argvAcknowledged: false,
          configVersion: 1,
          createdAt: now,
          updatedAt: now,
          deletedAt: null,
          grants: [],
        },
        releases: [
          {
            id: release.id,
            credentialId: release.credentialId,
            status: 'collected',
            profileConfigVersion: 1,
            decidedBy: 'lease',
            openedLease: false,
            secretVersion: 2,
            createdAt: now,
            decidedAt: now,
            collectedAt: now,
          },
        ],
      },
    });
    expect(JSON.stringify(shown)).not.toContain('node-exec');
    await expect(getReleaseProfile(deps({ findProfile: () => Promise.resolve(null) }), owner, profileId)).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
  });

  it('warns about affected grants only when a configuration change meets live grants', async () => {
    const changed = await updateReleaseProfile(
      deps({
        changeProfile: async ({ change }) => {
          const result = change(view, { id: secretId, pool: 'fleet-test', name: 'kube-agent', placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' }, releaseMode: 'lease', revokedAt: null });
          expect(result).toMatchObject({ ok: true, value: { config: { target: { kind: 'kubectl_exec_credential', expirySeconds: 300 } } } });
          return Promise.resolve(ok({ ...view, profile: { ...profile, configVersion: 2 } }));
        },
      }),
      owner,
      profileId,
      { target: { kind: 'kubectl_exec_credential', expirySeconds: 300 } },
    );
    expect(changed).toMatchObject({ ok: true, value: { profile: { configVersion: 2 }, warnings: [] } });
    const deleted = await deleteReleaseProfile(deps({ deleteProfile: () => Promise.resolve(ok({ view, removed: [] })) }), owner, profileId);
    expect(deleted).toMatchObject({ ok: true, value: { warnings: [] } });
  });

  it('refuses every profile use case to an agent before the repository is read', async () => {
    const agent: UseCaseContext = {
      actor: {
        kind: 'agent',
        credential: {
          id: '00000000-0000-4000-8000-000000000071',
          name: 'device',
          connectionId: null,
          secretHash: 'h',
          executionMode: 'approval',
          grants: [],
          expiresAt: null,
          rateLimit: { requestsPerMinute: 1, googleCallsPerMinute: 1, googleCallsPerDay: 1 },
          allowHighRiskAuto: false,
          revokedAt: null,
          createdAt: now,
          lastUsedAt: now,
        },
      },
    };
    const locked = deps({ listProfiles: unused, findProfile: unused });
    for (const result of [await listReleaseProfiles(locked, agent), await getReleaseProfile(locked, agent, profileId), await deleteReleaseProfile(locked, agent, profileId)]) {
      expect(result).toMatchObject({ ok: false, error: { code: 'forbidden' } });
    }
  });
});

describe('release health facts for doctor', () => {
  const grantOf = (credentialName: string, mode: 'approval' | 'lease', leaseSeconds = 3600): ReleaseGrantView => ({
    profileId,
    credentialId: '00000000-0000-4000-8000-000000000071',
    credentialName,
    mode,
    leaseSeconds: mode === 'lease' ? leaseSeconds : null,
    releasesPerDay: 500,
    leaseUntil: null,
    leaseConfigVersion: null,
    leaseOpenedAt: null,
    createdAt: now,
    removedAt: null,
  });
  const profileView = (name: string, target: ReleaseProfile['target'], grants: readonly ReleaseGrantView[] = []): ReleaseProfileView => ({
    ...view,
    profile: { ...profile, name, target, command: null },
    grants,
  });

  it('names lease grants, arg and stdout profiles and counts overdue collects, as names only', async () => {
    const seen: string[] = [];
    const facts = await releaseHealthFacts({
      releases: {
        listProfiles: () =>
          Promise.resolve([
            profileView('kube-test-1', { kind: 'kubectl_exec_credential', expirySeconds: 600 }, [grantOf('node-build', 'lease', 28_800), grantOf('node-exec', 'lease'), grantOf('node-hub', 'approval')]),
            profileView('print-b', { kind: 'stdout' }),
            profileView('legacy-tool', { kind: 'arg' }, [grantOf('node-exec', 'approval')]),
            profileView('print-a', { kind: 'stdout' }, [grantOf('node-exec', 'lease')]),
            profileView('gh-fleet', { kind: 'env', name: 'GH_TOKEN' }),
          ]),
        countCollectOverdue: (nowIso) => {
          seen.push(nowIso);
          return Promise.resolve(2);
        },
      },
      clock: { nowIso: () => now },
      releaseLimits: { maxLeaseSeconds: 3600 },
    });

    expect(facts).toEqual({
      leaseGrants: ['kube-test-1/node-build', 'kube-test-1/node-exec', 'print-a/node-exec'],
      leaseGrantsOverBound: ['kube-test-1/node-build (28800 s)'],
      maxLeaseSeconds: 3600,
      argvProfiles: ['legacy-tool'],
      stdoutProfiles: ['print-a', 'print-b'],
      collectOverdue: 2,
    });
    expect(seen).toEqual([now]);
  });
});
