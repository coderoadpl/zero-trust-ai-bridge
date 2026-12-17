import { describe, expect, it } from 'vitest';

import type { AuditEventPlaintext, ReleaseLeaseEndCause } from '#core/server/index.js';

import { collectedReleasesWithoutOwnerAct } from './seed.js';

const releaseId = '00000000-0000-4000-8000-000000000081';
const secretId = '00000000-0000-4000-8000-000000000041';
const profileId = '00000000-0000-4000-8000-000000000061';
const credentialId = '00000000-0000-4000-8000-000000000071';
const bindingHash = 'b'.repeat(64);

const collected = {
  id: releaseId,
  secret_id: secretId,
  profile_id: profileId,
  credential_id: credentialId,
  binding_hash: bindingHash,
  decided_by: 'owner' as const,
  profile_config_version: 1,
  created_at: '2026-11-20T08:03:00.000Z',
  collected_at: '2026-11-20T08:05:00.000Z',
};

let seq = 0;

const event = (at: string, action: AuditEventPlaintext['action'], subject: AuditEventPlaintext['subject'], payload: AuditEventPlaintext['payload'] = null): AuditEventPlaintext => {
  seq += 1;
  return {
    id: `00000000-0000-4000-8000-${String(seq).padStart(12, '0')}`,
    seq,
    at,
    actor: { kind: 'owner' },
    action,
    subject,
    callKind: null,
    payload,
    payloadHash: 'p'.repeat(64),
    prevHash: 'q'.repeat(64),
    hash: 'h'.repeat(64),
  };
};

const grantSubject = { profileId, credentialId, secretId };

const modeOn = event('2026-11-20T08:00:00.000Z', 'secret.release_mode_changed', { secretId }, { secretId, before: 'off', after: 'approval' });
const granted = event('2026-11-20T08:01:00.000Z', 'release.grant_added', grantSubject);
const approved = event('2026-11-20T08:04:00.000Z', 'release.approved', { releaseId, profileId, credentialId, secretId }, { bindingHash });

describe('G17 smoke invariant', () => {
  it('accepts a release collected while its grant was live', () => {
    expect(collectedReleasesWithoutOwnerAct([collected], [modeOn, granted, approved])).toEqual([]);
  });

  it('lists a release collected after its grant was removed, although a grant row once existed', () => {
    const removed = event('2026-11-20T08:04:30.000Z', 'release.grant_removed', grantSubject);
    expect(collectedReleasesWithoutOwnerAct([collected], [modeOn, granted, approved, removed])).toEqual([releaseId]);
  });

  it('reads the grant state at collect time, not later or for another credential', () => {
    const removedLater = event('2026-11-20T08:06:00.000Z', 'release.grant_removed', grantSubject);
    const otherRemoved = event('2026-11-20T08:04:30.000Z', 'release.grant_removed', { ...grantSubject, credentialId: '00000000-0000-4000-8000-000000000072' });
    expect(collectedReleasesWithoutOwnerAct([collected], [modeOn, granted, approved, otherRemoved, removedLater])).toEqual([]);
    expect(collectedReleasesWithoutOwnerAct([collected], [modeOn, approved])).toEqual([releaseId]);
  });

  it('lists a release whose grant was removed and added again between the owner act and the collect, and accepts one re-added before the act (N-7)', () => {
    const removed = event('2026-11-20T08:04:30.000Z', 'release.grant_removed', grantSubject);
    const readded = event('2026-11-20T08:04:40.000Z', 'release.grant_added', grantSubject);
    expect(collectedReleasesWithoutOwnerAct([collected], [modeOn, granted, approved, removed, readded])).toEqual([releaseId]);
    const removedBefore = event('2026-11-20T08:02:00.000Z', 'release.grant_removed', grantSubject);
    const readdedBefore = event('2026-11-20T08:02:30.000Z', 'release.grant_added', grantSubject);
    expect(collectedReleasesWithoutOwnerAct([collected], [modeOn, granted, removedBefore, readdedBefore, approved])).toEqual([]);
  });
});

const leaseReleaseId = '00000000-0000-4000-8000-000000000082';

const leased = { ...collected, id: leaseReleaseId, decided_by: 'lease' as const, created_at: '2026-11-20T08:10:00.000Z', collected_at: '2026-11-20T08:11:00.000Z' };

const leaseHistory = (): AuditEventPlaintext[] => [
  event('2026-11-20T08:00:00.000Z', 'secret.release_mode_changed', { secretId }, { secretId, before: 'off', after: 'lease' }),
  event('2026-11-20T08:01:00.000Z', 'release.grant_added', grantSubject, { profileId, credentialId, mode: 'lease', leaseSeconds: 3600, releasesPerDay: 5, previous: null }),
  event('2026-11-20T08:05:00.000Z', 'release.lease_opened', grantSubject, { profileId, credentialId, releaseId, leaseUntil: '2026-11-20T09:05:00.000Z', leaseConfigVersion: 1 }),
];

const chain = (events: readonly AuditEventPlaintext[]): AuditEventPlaintext[] =>
  [...events].sort((left, right) => Date.parse(left.at) - Date.parse(right.at)).map((entry, index) => ({ ...entry, seq: index + 1 }));

const leaseEndCauses = Object.keys({
  profile_changed: true,
  profile_deleted: true,
  grant_changed: true,
  grant_removed: true,
  owner_ended: true,
  expired: true,
  secret_mode_lowered: true,
  secret_rotated: true,
  secret_rolled_back: true,
  secret_revoked: true,
  credential_revoked: true,
} satisfies Record<ReleaseLeaseEndCause, true>);

describe('G17 smoke invariant for a release decided by a lease (N-6)', () => {
  it('accepts a lease release requested and collected inside a live lease of a lease grant on a lease secret', () => {
    expect(collectedReleasesWithoutOwnerAct([leased], chain(leaseHistory()))).toEqual([]);
  });

  it.each(leaseEndCauses)('lists a lease release requested after the lease ended with cause %s', (cause) => {
    const ended = event('2026-11-20T08:07:00.000Z', 'release.lease_ended', grantSubject, { profileId, credentialId, leaseUntil: '2026-11-20T09:05:00.000Z', cause });
    expect(collectedReleasesWithoutOwnerAct([leased], chain([...leaseHistory(), ended]))).toEqual([leaseReleaseId]);
  });

  it('accepts a lease release whose lease ended after the request, or whose earlier lease ended before a new one opened', () => {
    const endedAfter = event('2026-11-20T08:10:30.000Z', 'release.lease_ended', grantSubject, { profileId, credentialId, leaseUntil: '2026-11-20T09:05:00.000Z', cause: 'owner_ended' });
    expect(collectedReleasesWithoutOwnerAct([leased], chain([...leaseHistory(), endedAfter]))).toEqual([]);
    const [mode, grant, opened] = leaseHistory();
    if (mode === undefined || grant === undefined || opened === undefined) throw new Error('lease history');
    const endedBefore = event('2026-11-20T08:04:00.000Z', 'release.lease_ended', grantSubject, { profileId, credentialId, leaseUntil: '2026-11-20T08:30:00.000Z', cause: 'owner_ended' });
    const reopened = event('2026-11-20T08:06:00.000Z', 'release.lease_opened', grantSubject, { profileId, credentialId, releaseId, leaseUntil: '2026-11-20T09:06:00.000Z', leaseConfigVersion: 1 });
    expect(collectedReleasesWithoutOwnerAct([leased], chain([mode, grant, endedBefore, reopened]))).toEqual([]);
  });

  it('lists a lease release after its grant was changed to approval', () => {
    const toApproval = event('2026-11-20T08:06:00.000Z', 'release.grant_added', grantSubject, {
      profileId,
      credentialId,
      mode: 'approval',
      leaseSeconds: null,
      releasesPerDay: 5,
      previous: { mode: 'lease', leaseSeconds: 3600, releasesPerDay: 5 },
    });
    expect(collectedReleasesWithoutOwnerAct([leased], chain([...leaseHistory(), toApproval]))).toEqual([leaseReleaseId]);
  });

  it.each([
    ['before the request', '2026-11-20T08:06:00.000Z'],
    ['between the request and the collect', '2026-11-20T08:10:30.000Z'],
  ])('lists a lease release whose secret was lowered to approval %s', (_when, at) => {
    const lowered = event(at, 'secret.release_mode_changed', { secretId }, { secretId, before: 'lease', after: 'approval' });
    expect(collectedReleasesWithoutOwnerAct([leased], chain([...leaseHistory(), lowered]))).toEqual([leaseReleaseId]);
  });

  it('lists a lease release whose lease was opened for another configVersion', () => {
    const [mode, grant] = leaseHistory();
    if (mode === undefined || grant === undefined) throw new Error('lease history');
    const otherVersion = event('2026-11-20T08:05:00.000Z', 'release.lease_opened', grantSubject, { profileId, credentialId, releaseId, leaseUntil: '2026-11-20T09:05:00.000Z', leaseConfigVersion: 2 });
    expect(collectedReleasesWithoutOwnerAct([leased], chain([mode, grant, otherVersion]))).toEqual([leaseReleaseId]);
  });

  it('lists a lease release with no lease opened at all', () => {
    const [mode, grant] = leaseHistory();
    if (mode === undefined || grant === undefined) throw new Error('lease history');
    expect(collectedReleasesWithoutOwnerAct([leased], chain([mode, grant]))).toEqual([leaseReleaseId]);
  });
});
