import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { once } from 'node:events';
import { createConnection, createServer } from 'node:net';

import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import type { v7FleetInstalledRole as roleSchemas } from '#core/contract/v7-fleet-installed-role.ts';
import type { v7FleetRosterHistorySchema } from '#core/contract/v7-fleet-roster.ts';
import { parseV7Wire, v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { v7Digest, v7SignedDigest } from '../adapters/crypto/v7-credentials.ts';
import { startV7FleetInstalledRole } from '../adapters/crypto/v7-fleet-installed-role.ts';
import { openV7DataKey } from '../adapters/crypto/v7-hpke.ts';
import { checkV7A1Retirement, checkV7FleetContinuity, inspectV7OvernightLease, verifyV7FleetRc } from '../scripts/v7-fleet-checks/rc.ts';
import { prodKitHash, prodKitRecordHash } from '../scripts/v7-release/prod-kit-render.ts';

const minute = 60_000;
const hour = 60 * minute;
const day = 24 * hour;
const start = 1_798_000_000_000;
const digest = () => createHash('sha256').update(randomUUID()).digest('hex');
const b64Digest = () => Buffer.from(digest(), 'hex').toString('base64url');
const empty = new Uint8Array();
const noQualification = {
  liveFleetCanary: 'not qualified', physicalTpmSe: 'not qualified', systemdLaunchd: 'not qualified', staging1: 'not qualified',
  prod1: 'not qualified', multiDayContinuity: 'not qualified', a1Cutover: 'not qualified',
};

function value<T>(result: Result<T, unknown>) {
  if (!result.ok) throw new Error(JSON.stringify(result.error));
  return result.value;
}

function witness() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return { privateKey, pin: publicKey.export({ type: 'spki', format: 'der' }).toString('base64url') };
}

type Witness = ReturnType<typeof witness>;
type SignedBody = { mode: string };
const signed = <T extends SignedBody>(domain: string, w: Witness, body: T) => ({ body,
  signature: sign(null, v7CanonicalBytes([v7Protocol, domain, body.mode, body]), w.privateKey).toString('base64url'),
});
const chainStart = () => ({ sha256: digest(), sequence: 10, observedAt: start - 1 });

function chainFixture<const K extends string>(domain: string, steps: readonly (readonly [K, number, Record<string, unknown>])[]) {
  const anchors = new Map(steps.map(([kind]) => [kind, witness()]));
  const keys = Object.fromEntries([...anchors].map(([kind, key]) => [kind, key.pin]));
  const head = chainStart();
  const packets = (subject: SignedBody, edit?: { kind: K; report?: Record<string, unknown>; body?: Record<string, unknown>;
    signer?: Witness; domain?: string }) => {
    let previous = head;
    return steps.map(([kind, observedAt, report]) => {
      const changed = edit?.kind === kind ? edit : undefined;
      const signer = changed?.signer ?? anchors.get(kind);
      if (!signer) throw new Error('Missing fixture witness');
      const body = { kind, mode: subject.mode, subjectSha256: prodKitRecordHash(subject), previousSha256: previous.sha256,
        sequence: previous.sequence + 1, observedAt, report: { ...report, ...changed?.report }, ...changed?.body };
      const row = signed(changed?.domain ?? domain, signer, body);
      previous = { sha256: prodKitRecordHash(row), sequence: body.sequence, observedAt: body.observedAt };
      return row;
    });
  };
  return { head, keys, packets };
}

const mkHost = (platform: 'linux-x64' | 'macos-arm64', role: 'outbound-executor' | 'device-requester') => ({
  hostId: digest(), platform, role, roleSha256: digest(), packageSha256: digest(), a1PackageSha256: digest(),
});
const mkCandidate = (caller = mkHost('macos-arm64', 'device-requester'), reporter = mkHost('macos-arm64', 'device-requester'), rosterSha256 = digest()) => ({
  sourceSha: digest().slice(0, 40), renderSha256: digest(), inventorySha256: digest(), planePlatform: 'linux/amd64',
  images: { plane: `sha256:${digest()}`, backup: `sha256:${digest()}` }, rosterSha256,
  fleet: { revision: digest().slice(0, 40), wrapperSha256: digest(), reporterSha256: digest(), schedulerSha256: digest(), jointWitnessSha256: digest() },
  hosts: [caller, reporter, mkHost('linux-x64', 'outbound-executor'), mkHost('linux-x64', 'device-requester'), mkHost('linux-x64', 'device-requester')],
  phase23: { rest: digest(), wss: digest(), reporter: digest(), rollout: digest(), custody: digest(), recovery: digest() },
});

const wakeAt = start + 8 * hour;
const expiry = { signedExpiresAt: start + day, effectiveDeadline: wakeAt + 1, stoppedAt: wakeAt + 1,
  lastConfirmedAt: start + hour, connectivity: 'unknown' };

function rcFixture(candidate = mkCandidate(), admissions = candidate.hosts.map(() => digest()),
  observed = { queuedIo: 0, droppedFrames: 1, expiry }) {
  const subject = { runId: digest(), startedAt: start, mode: 'synthetic', candidate };
  const installed = candidate.hosts.map(({ hostId }, index) => ({ hostId, admissionId: admissions[index],
    separateInstallAndUpdate: true, a1UnchangedByV7: true, v7UnchangedByA1: true, foreignRoleAdmitted: 0 }));
  const checkIns = candidate.hosts.map(({ hostId }) => ({ hostId, approvalId: digest(), effectId: digest(), checkInId: digest(), observedAt: start + 2_500, upstreamPosts: 1 }));
  const factory = chainFixture('fleet-rc-v1', [
    ['rollout', start + 1_000, { candidate, hosts: installed }],
    ['cycle', start + 3_000, { jointWitnessSha256: candidate.fleet.jointWitnessSha256, preflightId: digest(), verificationId: digest(),
      subscriptionId: digest(), eventId: digest(), fallbackId: digest(), elapsedMs: 2_000, fallbackPasses: 1, fallbackSelectors: 3,
      fallbackElapsedMs: 1_200, checkIns, deniedEffects: 0, a1Fallback: 0 }],
    ['overnight', wakeAt + 1, { awakeCallerId: candidate.hosts[0]?.hostId, reporterHostId: candidate.hosts[1]?.hostId,
      sleepAt: start + minute, wakeAt, callerAt: start + hour, reporterAfterWakeAt: wakeAt, reporterWhileAsleep: 0, renewalId: digest(),
      stoppedSessionId: digest(), ...observed, a1Fallback: 0, withheldStopped: true, missedStopped: true, revokedStopped: true }],
    ['planeRecovery', wakeAt + 2, { archiveId: digest(), offNodeReadBackId: digest(), restoreId: digest(), reopenId: digest(),
      sourceNodeUnavailable: true, isolatedVolume: true, inventoryMatches: true, ciphertextOnly: true, resumedJobs: 0 }],
    ['customerRecovery', wakeAt + 3, { kitId: digest(), currentCheckpointId: digest(), restoreId: digest(), admissionId: digest(),
      independentlyCurrent: true, oldWriterFenced: true, pendingInvalidated: true, missingKitRefused: true, staleCheckpointRefused: true, planeOnlyRefused: true }],
    ['phase23', wakeAt + 4, candidate.phase23],
  ]);
  const pins = { subject, head: factory.head, keys: factory.keys, now: wakeAt + 60 };
  return { ...factory, installed, checkIns, pins, wire: v7CanonicalBytes(factory.packets(subject)) };
}

type EditRc = NonNullable<Parameters<ReturnType<typeof rcFixture>['packets']>[1]>;

describe('fleet RC signed evidence', () => {
  it('validates synthetic and separately signed live labels without qualifying either', () => {
    const f = rcFixture();
    const accepted = value(verifyV7FleetRc(f.wire, f.pins));
    expect(accepted).toMatchObject({ mode: 'synthetic', qualification: noQualification, nextHead: { sequence: f.head.sequence + 6 } });
    expect(verifyV7FleetRc(f.wire, { ...f.pins, head: accepted.nextHead }).ok).toBe(false);
    const subject = { ...f.pins.subject, mode: 'live' };
    expect(verifyV7FleetRc(f.wire, { ...f.pins, subject }).ok).toBe(false);
    expect(value(verifyV7FleetRc(v7CanonicalBytes(f.packets(subject)), { ...f.pins, subject })).qualification).toEqual(noQualification);
  });

  it('rejects missing, duplicated, reordered, loose, oversized, malformed or noncanonical packets', () => {
    const f = rcFixture();
    const packets = f.packets(f.pins.subject);
    for (const bad of [empty, new Uint8Array(65_537), Buffer.concat([f.wire, Buffer.from(' ')]),
      v7CanonicalBytes(packets.slice(1)), v7CanonicalBytes(packets.toReversed()), v7CanonicalBytes([...packets.slice(0, -1), packets[0]]),
      v7CanonicalBytes(packets.map((row, i) => i === 0 ? { ...row, unsigned: true } : row)),
      v7CanonicalBytes([{ body: { unknown: true } }])]) {
      expect(verifyV7FleetRc(bad, f.pins)).toEqual(err('invalid-packet'));
    }
    expect(verifyV7FleetRc(f.wire, { ...f.pins, keys: { ...f.keys, cycle: f.keys.rollout } })).toEqual(err('invalid-packet'));
    expect(verifyV7FleetRc(f.wire, { ...f.pins, keys: { ...f.keys, cycle: Buffer.alloc(44).toString('base64url') } }).ok).toBe(false);
  });

  it('rejects unpinned forward builds, foreign runs, mode swaps, and incorrect heads, sequences, clocks and signatures', () => {
    const f = rcFixture();
    const { subject, now } = f.pins;
    const attacks: EditRc[] = [
      { kind: 'rollout', report: { candidate: { ...subject.candidate, sourceSha: digest().slice(0, 40) } } },
      { kind: 'rollout', body: { mode: 'live' } }, { kind: 'rollout', body: { subjectSha256: digest() } },
      { kind: 'rollout', body: { previousSha256: digest() } }, { kind: 'rollout', body: { sequence: f.head.sequence + 2 } },
      { kind: 'cycle', body: { observedAt: start + 10 } }, { kind: 'rollout', body: { observedAt: start - 1 } },
      { kind: 'phase23', body: { observedAt: now + 1 } }, { kind: 'cycle', signer: witness() },
      { kind: 'cycle', domain: 'other-domain' },
    ];
    for (const edit of attacks) expect(verifyV7FleetRc(v7CanonicalBytes(f.packets(subject, edit)), f.pins).ok, JSON.stringify(edit)).toBe(false);
    expect(verifyV7FleetRc(f.wire, { ...f.pins, now: now + 6 * minute })).toEqual(err('stale-chain'));
    expect(verifyV7FleetRc(f.wire, { ...f.pins, now: now + 2 * day })).toEqual(err('invalid-window'));
    expect(verifyV7FleetRc(f.wire, { ...f.pins, subject: { ...subject, runId: digest() } })).toEqual(err('invalid-chain'));
    const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    expect(verifyV7FleetRc(f.wire, { ...f.pins, keys: { ...f.keys, cycle: ec.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url') } }).ok).toBe(false);
    const paddedDer = Buffer.concat([Buffer.from(f.keys.cycle ?? '', 'base64url').subarray(0, 43), Buffer.from([0])]);
    expect(verifyV7FleetRc(f.wire, { ...f.pins, keys: { ...f.keys, cycle: paddedDer.toString('base64url') } }).ok).toBe(false);
  });

  it('checks independent outcomes for all hosts, both recoveries and the Phase 23 delta, not receipts', () => {
    const f = rcFixture();
    const [caller, reporter] = f.pins.subject.candidate.hosts;
    const replaceCheckIn = (patch: Record<string, unknown>) => f.checkIns.map((row, index) => index === 0 ? { ...row, ...patch } : row);
    const attacks: EditRc[] = [
      { kind: 'phase23', report: { rest: digest() } }, { kind: 'cycle', report: { jointWitnessSha256: digest() } },
      { kind: 'rollout', report: { hosts: f.installed.toReversed() } }, { kind: 'cycle', report: { checkIns: f.checkIns.toReversed() } },
      { kind: 'cycle', report: { fallbackElapsedMs: 2_001 } }, { kind: 'cycle', report: { elapsedMs: 50_001 } },
      { kind: 'cycle', report: { checkIns: replaceCheckIn({ observedAt: start + 999 }) } },
      { kind: 'cycle', report: { checkIns: replaceCheckIn({ observedAt: start + 3_001 }) } },
      { kind: 'cycle', report: { checkIns: replaceCheckIn({ observedAt: start + 1_000 }), elapsedMs: 1_500 } },
      { kind: 'cycle', report: { checkIns: replaceCheckIn({ upstreamPosts: 0 }) } },
      { kind: 'cycle', report: { checkIns: replaceCheckIn({ checkInId: f.checkIns[0]?.effectId }) } },
      { kind: 'overnight', report: { awakeCallerId: digest() } }, { kind: 'overnight', report: { reporterHostId: digest() } },
      { kind: 'overnight', report: { awakeCallerId: reporter?.hostId } }, { kind: 'overnight', report: { reporterHostId: caller?.hostId, awakeCallerId: caller?.hostId } },
      { kind: 'overnight', report: { sleepAt: start + 2_999 } }, { kind: 'overnight', report: { callerAt: start } },
      { kind: 'overnight', report: { callerAt: start + 8 * hour } }, { kind: 'overnight', report: { reporterAfterWakeAt: start + 8 * hour - 1 } },
      { kind: 'overnight', report: { reporterAfterWakeAt: start + 9 * hour } }, { kind: 'overnight', report: { reporterWhileAsleep: 1 } },
      { kind: 'overnight', report: { expiry: { ...expiry, lastConfirmedAt: wakeAt } } },
      { kind: 'overnight', report: { expiry: { ...expiry, effectiveDeadline: start + hour } } },
      { kind: 'overnight', report: { expiry: { ...expiry, stoppedAt: wakeAt + 2 } } },
      { kind: 'overnight', report: { expiry: { ...expiry, signedExpiresAt: wakeAt + 1 } } },
      { kind: 'overnight', report: { expiry: { ...expiry, effectiveDeadline: wakeAt + 2, stoppedAt: wakeAt + 2 } } },
      { kind: 'planeRecovery', report: { ciphertextOnly: false } }, { kind: 'customerRecovery', report: { staleCheckpointRefused: false } },
      { kind: 'cycle', report: { checkIns: f.checkIns.slice(1) } },
    ];
    for (const edit of attacks) expect(verifyV7FleetRc(v7CanonicalBytes(f.packets(f.pins.subject, edit)), f.pins).ok, edit.kind).toBe(false);
  });
});

function leaseFixture() {
  const w = witness();
  const head = { sha256: digest(), limits: { roster: start + 2 * day, credential: start + 2 * day, session: start + 2 * day }, revoked: false };
  const body = { mode: 'synthetic', subjectSha256: digest(), headSha256: head.sha256, grantId: digest(), issuedAt: start, expiresAt: start + day };
  const pins = { mode: body.mode, subjectSha256: body.subjectSha256, grantId: body.grantId, ownerKey: w.pin, now: start,
    issueHead: { ...head, confirmedAt: start }, currentHead: head, lastConfirmed: { status: 'active', at: start }, connectivity: 'unknown' };
  const lease = (edit: Partial<typeof body> = {}, key = w) => v7CanonicalBytes(signed('fleet-owner-lease-v1', key, { ...body, ...edit }));
  return { lease, pins, head, body };
}

describe('bounded overnight lease', () => {
  it('retains the signed expiry, status timestamp and connectivity separately and never extends an old grant', () => {
    const f = leaseFixture();
    const { pins, lease, head } = f;
    const old = lease();
    expect(value(inspectV7OvernightLease(old, pins))).toMatchObject({ status: 'active', signedExpiresAt: start + day,
      deadline: start + day, renewBy: start + 18 * hour, migratedClient: 'v7-only', a1Fallback: false });
    const issuedAt = start + 18 * hour;
    const grantId = digest();
    const renewed = lease({ issuedAt, expiresAt: issuedAt + day, grantId });
    const renewedPins = { ...pins, grantId, now: issuedAt + 1, issueHead: { ...pins.issueHead, confirmedAt: issuedAt } };
    expect(value(inspectV7OvernightLease(renewed, renewedPins)).status).toBe('active');
    expect(inspectV7OvernightLease(old, renewedPins).ok).toBe(false);
    expect(inspectV7OvernightLease(renewed, pins).ok).toBe(false);
    const shortened = start + 6 * hour;
    for (const limit of ['roster', 'credential', 'session'] as const) {
      const limited = { ...head, limits: { ...head.limits, [limit]: shortened } };
      const scoped = { ...pins, issueHead: { ...limited, confirmedAt: start }, currentHead: head };
      expect(value(inspectV7OvernightLease(old, scoped)).renewBy).toBe(start + 4.5 * hour);
      expect(value(inspectV7OvernightLease(old, { ...pins, currentHead: limited, now: shortened - 1 })).status).toBe('active');
      expect(value(inspectV7OvernightLease(old, { ...pins, currentHead: limited, now: shortened }))).toMatchObject({
        status: 'expired', deadline: shortened, signedExpiresAt: start + day, lastConfirmed: pins.lastConfirmed,
        connectivity: 'unknown', migratedClient: 'pause', a1Fallback: false,
      });
    }
    expect(value(inspectV7OvernightLease(old, { ...pins, now: start + day })).status).toBe('expired');
    expect(value(inspectV7OvernightLease(old, { ...pins, currentHead: { ...head, revoked: true } })).status).toBe('revoked');
    expect(value(inspectV7OvernightLease(old, { ...pins, currentHead: { ...head, sha256: digest() }, lastConfirmed: null })).status).toBe('head-changed');
  });

  it('rejects uncapped, rewound, misbound and foreign renewals against independent pins', () => {
    const { lease, pins, head } = leaseFixture();
    for (const wire of [empty, lease({ mode: 'live' }), lease({ subjectSha256: digest() }), lease({ grantId: digest() }),
      lease({ headSha256: digest() }), lease({ issuedAt: start - 1 }), lease({ expiresAt: start + day + 1 }),
      lease({ issuedAt: start + 1 }), lease({ expiresAt: start }), lease({}, witness())]) {
      expect(inspectV7OvernightLease(wire, pins)).toEqual(err('invalid-lease'));
    }
    for (const bad of [null, { ...pins, issueHead: { ...head, confirmedAt: start - minute - 1 } },
      { ...pins, issueHead: { ...pins.issueHead, revoked: true } }, { ...pins, lastConfirmed: { status: 'active', at: start + 1 } }]) {
      expect(inspectV7OvernightLease(lease(), bad)).toEqual(err('invalid-lease'));
    }
  });
});

function retirementFixture(needsContinuity = false, rehearsal = { archiveSha256: digest(), restoreId: digest(),
  rehearsalId: digest(), a1Requests: 0, exercisedMigratedClients: 2 }) {
  const subject = { mode: 'synthetic', startedAt: start, runId: digest(), rcHeadSha256: digest(), cohortSha256: digest(),
    inventorySha256: digest(), archiveSha256: rehearsal.archiveSha256, isolatedEnvironmentId: digest(), expectedMigratedClients: 2, needsContinuity };
  const observed = start + day;
  const counts = { inventorySha256: subject.inventorySha256, observationId: digest(), windowStartedAt: start,
    legacyCallers: 0, jobs: 0, requests: 0, aliases: 0, workloads: 0 };
  const archive = { archiveSha256: subject.archiveSha256, isolatedEnvironmentId: subject.isolatedEnvironmentId,
    offlineReadBackId: digest(), restoreId: rehearsal.restoreId, independentlyVerified: true, stopped: true, historicalExposureLabel: true, v7Imports: 0 };
  const stopped = { observationId: digest(), v7Stopped: true, exercisedMigratedClients: rehearsal.exercisedMigratedClients, a1Requests: rehearsal.a1Requests };
  const factory = chainFixture('fleet-a1-retirement-v1', [
    ['inventory', observed, counts], ['archiveRestore', observed + 1, archive],
    ['revocationRehearsal', observed + 2, { isolatedEnvironmentId: subject.isolatedEnvironmentId, rehearsalId: rehearsal.rehearsalId,
      syntheticValueAndSessions: true, legacyRightsRefused: true, liveChanges: 0 }], ['stoppedV7', observed + 3, stopped],
  ]);
  const pins = { subject, head: factory.head, keys: factory.keys, now: observed + 4, continuity: null };
  const continuing = { mode: subject.mode, startedAt: start, runId: digest(), rcHeadSha256: subject.rcHeadSha256, cohortSha256: subject.cohortSha256 };
  const continuity = chainFixture('fleet-continuity-v1', [['continuity', observed + 1, { startedAt: start - day, completedAt: observed,
    evidenceId: digest(), renewalAuthorityId: digest(), checkpointId: digest(), oldGrantStopId: digest(), scopedOwnerControlled: true,
    staleHeadRefused: true, withheldStopped: true, revokedStopped: true, leaseCeilingMs: day, stopBoundMs: minute, measuredOldGrantStopMs: minute,
    measuredOldGrantDeadlineMs: minute, renewals: 2 }]]);
  const availability = chainFixture('fleet-continuity-v1', [['availability', observed + 1,
    { decisionId: digest(), pauseOnExpiry: true, validUntil: observed + day }]]);
  const continuityKeys = { ...continuity.keys, ...availability.keys };
  return { ...factory, pins, counts, archive, continuing, continuity, availability, continuityKeys, wire: v7CanonicalBytes(factory.packets(subject)) };
}

describe('multi-day continuity and read-only A1 retirement', () => {
  it('rehearses a stopped archive restore and revocation without mutating the source or retrying A1', () => {
    const stoppedArchive = z.strictObject({ running: z.literal(false), classification: z.literal('historical-exposure'), rights: z.array(z.uuid()).length(3) });
    const legacy = { running: false, classification: 'historical-exposure', rights: [randomUUID(), randomUUID(), randomUUID()] };
    const bytes = v7CanonicalBytes(legacy);
    const archiveSha256 = prodKitHash(bytes);
    const offline = Uint8Array.from(bytes);
    expect(prodKitHash(offline)).toBe(archiveSha256);
    const restored = value(parseV7Wire(stoppedArchive, offline));
    const restoreId = prodKitRecordHash(restored);
    const [credential, session, caller] = restored.rights;
    const isolatedRights = new Set(restored.rights);
    expect([credential, session, caller].every(id => id !== undefined && isolatedRights.delete(id))).toBe(true);
    expect(isolatedRights.size).toBe(0);
    const legacyTraffic = { requests: 0 };
    const leases = [leaseFixture(), leaseFixture()];
    const decisions = leases.map(f => value(inspectV7OvernightLease(f.lease(), { ...f.pins, now: start + day })));
    for (const decision of decisions) if (decision.a1Fallback) legacyTraffic.requests++;
    expect(decisions.map(decision => decision.migratedClient)).toEqual(['pause', 'pause']);
    const f = retirementFixture(false, { archiveSha256, restoreId, rehearsalId: prodKitRecordHash([caller, session, credential]),
      a1Requests: legacyTraffic.requests, exercisedMigratedClients: decisions.length });
    expect(value(checkV7A1Retirement(f.wire, f.pins, empty)).status).toBe('evidence-complete');
    expect(prodKitHash(v7CanonicalBytes(legacy))).toBe(archiveSha256);
    expect(legacyTraffic.requests).toBe(0);
  });

  it('keeps an independently audited multi-day observation separate from an explicit availability exception', () => {
    const f = retirementFixture(true);
    const expected = { subject: f.continuing, head: f.continuity.head, keys: f.continuityKeys, now: f.pins.now };
    const audit = v7CanonicalBytes(f.continuity.packets(f.continuing));
    const availPins = { ...expected, head: f.availability.head };
    const decision = v7CanonicalBytes(f.availability.packets(f.continuing));
    expect(value(checkV7FleetContinuity(audit, expected))).toMatchObject({ gate: 'audit-evidence', qualification: noQualification });
    expect(value(checkV7FleetContinuity(decision, availPins))).toMatchObject({ gate: 'bounded-availability-evidence', qualification: noQualification });
    expect(value(checkV7A1Retirement(f.wire, { ...f.pins, continuity: expected }, audit)).status).toBe('evidence-complete');
    expect(value(checkV7A1Retirement(f.wire, { ...f.pins, continuity: availPins }, decision)).status).toBe('evidence-complete');
    const retain = err('retain-unmigrated-cohort');
    expect(checkV7FleetContinuity(audit, null)).toEqual(retain);
    expect(checkV7FleetContinuity(empty, expected)).toEqual(retain);
    expect(checkV7FleetContinuity(audit, availPins)).toEqual(retain);
    expect(checkV7FleetContinuity(decision, expected)).toEqual(retain);
    const patches = [{ completedAt: f.pins.now + 1 }, { completedAt: start - 1 }, { startedAt: start },
      { measuredOldGrantStopMs: minute + 1 }, { measuredOldGrantDeadlineMs: minute - 1 }, { scopedOwnerControlled: false }, { leaseCeilingMs: day + 1 }];
    for (const report of patches) expect(checkV7FleetContinuity(v7CanonicalBytes(f.continuity.packets(f.continuing, { kind: 'continuity', report })), expected)).toEqual(retain);
    const expired = f.availability.packets(f.continuing, { kind: 'availability', report: { validUntil: f.pins.now } });
    expect(checkV7FleetContinuity(v7CanonicalBytes(expired), availPins)).toEqual(retain);
    for (const continuity of [null, { ...expected, now: expected.now - 1 }, { ...expected, subject: { ...f.continuing, mode: 'live' } },
      { ...expected, subject: { ...f.continuing, cohortSha256: digest() } }, { ...expected, subject: { ...f.continuing, rcHeadSha256: digest() } },
      { ...expected, keys: { ...expected.keys, availability: f.keys.inventory } }, expected]) {
      expect(checkV7A1Retirement(f.wire, { ...f.pins, continuity }, empty)).toEqual(err({ status: 'no-go',
        reason: 'retain-unmigrated-cohort', qualification: noQualification }));
    }
  });

  it('returns typed no-go for each missing or invalid read-only witness', () => {
    const f = retirementFixture();
    const { subject } = f.pins;
    const packets = f.packets(subject);
    const noGo = err({ status: 'no-go', reason: 'invalid-retirement-evidence', qualification: noQualification });
    expect(value(checkV7A1Retirement(f.wire, f.pins, empty))).toEqual({ status: 'evidence-complete', mode: 'synthetic',
      nextHead: { sha256: prodKitRecordHash(packets.at(-1)), sequence: f.head.sequence + 4, observedAt: f.pins.now - 1 }, qualification: noQualification });
    for (const index of packets.keys()) {
      expect(checkV7A1Retirement(v7CanonicalBytes(packets.filter((_, n) => n !== index)), f.pins, empty)).toEqual(noGo);
      expect(checkV7A1Retirement(v7CanonicalBytes(packets.map((row, n) => n === index ? { ...row, signature: Buffer.alloc(64).toString('base64url') } : row)),
        f.pins, empty)).toEqual(noGo);
    }
    const check = (edit: NonNullable<Parameters<typeof f.packets>[1]>) => {
      expect(checkV7A1Retirement(v7CanonicalBytes(f.packets(subject, edit)), f.pins, empty), JSON.stringify(edit)).toEqual(noGo);
    };
    for (const field of ['legacyCallers', 'jobs', 'requests', 'aliases', 'workloads']) check({ kind: 'inventory', report: { [field]: 1 } });
    for (const report of [{ inventorySha256: digest() }, { windowStartedAt: start - 1 }, { windowStartedAt: start + 1 }]) check({ kind: 'inventory', report });
    for (const report of [{ archiveSha256: digest() }, { isolatedEnvironmentId: digest() }, { stopped: false }, { v7Imports: 1 },
      { historicalExposureLabel: false }, { independentlyVerified: false }, { offlineReadBackId: f.counts.observationId }]) check({ kind: 'archiveRestore', report });
    for (const report of [{ isolatedEnvironmentId: digest() }, { liveChanges: 1 }, { legacyRightsRefused: false }]) check({ kind: 'revocationRehearsal', report });
    for (const report of [{ a1Requests: 1 }, { v7Stopped: false }, { exercisedMigratedClients: 0 }, { exercisedMigratedClients: 1 }]) check({ kind: 'stoppedV7', report });
    const stale = f.packets(subject, { kind: 'inventory', body: { observedAt: start + day } });
    expect(checkV7A1Retirement(v7CanonicalBytes(stale), { ...f.pins, now: start + day + 5 * minute + 1 }, empty)).toEqual(noGo);
    expect(checkV7A1Retirement(f.wire, { ...f.pins, keys: {} }, empty)).toEqual(noGo);
  });
});

function seatKey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const der = publicKey.export({ type: 'spki', format: 'der' });
  return { key: privateKey, publicKey, spki: der.toString('base64url'), kid: createHash('sha256').update(der).digest('base64url') };
}

type SeatKey = ReturnType<typeof seatKey>;
type RolePins = z.infer<typeof roleSchemas.pins>;
type Seat = z.infer<typeof roleSchemas.certificate>['body'];
type History = z.infer<typeof v7FleetRosterHistorySchema>;
const ecdsa = ({ key }: SeatKey, bytes: Uint8Array) => sign('sha256', bytes, { key, dsaEncoding: 'ieee-p1363' });
const ids = () => ({ storage: b64Digest(), update: b64Digest(), control: b64Digest() });

function installedSeats() {
  const tenant = randomUUID();
  const issuer = seatKey();
  const publisher = seatKey();
  const owner = seatKey();
  const observer = seatKey();
  const device = () => {
    const signing = seatKey();
    const recipient = seatKey();
    return { signing, recipient, enrollment: { id: randomUUID(), credential: randomUUID(), signing: signing.spki,
      audience: recipient.spki, namespace: randomUUID(), assurance: 'hardware-required' as const } };
  };
  const seats = [device(), device()] as const;
  const signRole = <K extends string, B>(key: SeatKey, kind: K, body: B) => ({ format: 7 as const, kind, body,
    signature: ecdsa(key, v7CanonicalBytes([v7Protocol, kind, tenant, body])).toString('base64url') });
  const issuance: History['issued']['body']['issuance'] = { scope: { tenant, installation: randomUUID(), pool: randomUUID() }, owner: owner.spki,
    executor: { id: randomUUID(), signing: seatKey().spki, recipient: seatKey().spki, writer: seatKey().spki, epoch: 1 },
    issuedAt: start - minute, expiresAt: start + 2 * day, devices: [seats[0].enrollment, seats[1].enrollment] };
  const anchor = v7Digest('fleet-roster-issuance', issuance);
  const possession = (index: 0 | 1) => signRole(seats[index].signing, 'fleet-device-enrollment', { anchor, device: issuance.devices[index] }).signature;
  const issued = signRole(owner, 'fleet-roster', { version: 1, revision: 1, previous: null, issuance, possession: [possession(0), possession(1)],
    grants: [b64Digest(), b64Digest()] });
  const roster = v7SignedDigest(issued);
  const makeSeat = (index: 0 | 1) => {
    const { signing, recipient, enrollment } = seats[index];
    const role = 'device-requester';
    const platform = 'macos-arm64';
    const installation = enrollment.namespace;
    const binding = { platform, deviceId: randomUUID(), uid: 1201 + index, accessGroup: 'example.ztab-fleet' } as const;
    const identity = { tenant, installation, principal: enrollment.id, role, binding, custody: ids() } as const;
    const artifact: RolePins['artifact'] = { platform, abi: 'ztab-v7-fleet-role-1', digest: b64Digest(), counter: 1 };
    const reserve = (uid: number) => ({ uid, principal: randomUUID(), installation: randomUUID(), custody: ids(), keyFingerprints: [b64Digest()] });
    const pins: RolePins = { identity, artifact, issuer: issuer.spki, publisher: publisher.spki, rosterOwner: owner.spki, rosterWitness: observer.spki,
      reserved: { a1: reserve(2001), attended: reserve(2002), recovery: reserve(2003), peer: reserve(2004) } };
    const handle = (key: SeatKey) => ({ id: `${randomUUID()}.${key.kid}`, kid: key.kid, spki: key.spki });
    const body: Seat = { identity, artifact, roster, issuer: issuer.kid, epoch: 1, floor: 'hardware-required', issuedAt: start - minute, expiresAt: start + day,
      signing: { ...handle(signing), purpose: 'agent-signing' }, recipient: { ...handle(recipient), purpose: 'agent-reply' } };
    const certificate = v7CanonicalBytes(signRole(issuer, 'fleet-role-certificate', body));
    const release = v7CanonicalBytes(signRole(publisher, 'fleet-role-release', { tenant, installation, role, artifact }));
    const installer = { installation, state: 'accepted', approved: { ...artifact }, running: { ...artifact } };
    const clock = { now: start };
    const sources: Parameters<typeof startV7FleetInstalledRole>[2] = {
      native: { platform, keys: { async perform(request) {
        if (request.operation === 'create') return err('operation_refused');
        const [key, pin] = request.id === body.signing.id ? [signing, body.signing] : [recipient, body.recipient];
        if (request.id !== pin.id) return err('lost_handle');
        if (request.operation === 'describe') return ok({ id: pin.id, kid: pin.kid, spki: pin.spki, binding: request.binding,
          provenance: 'secure-enclave', scope: { tenantId: tenant, purpose: pin.purpose, floor: body.floor } });
        if (request.operation === 'sign') return ok(ecdsa(key, request.bytes));
        const { enc, wrappedKey, aad, info } = request.input;
        const clear = await openV7DataKey(key, info, aad,
          { enc: Buffer.from(enc).toString('base64url'), wrappedKey: Buffer.from(wrappedKey).toString('base64url') });
        return clear ? ok(clear) : err('operation_refused');
      } } },
      readHost: () => ({ identity, now: clock.now }), readInstaller: () => installer,
      observeRoster: nonce => Promise.resolve({ history: v7CanonicalBytes({ issued }), current: v7CanonicalBytes(signRole(observer, 'fleet-role-current',
        { tenant, installation, nonce, head: roster, epoch: 1, issuedAt: clock.now, expiresAt: clock.now + 1_000 })) }),
    };
    const host = { ...mkHost(platform, role), packageSha256: Buffer.from(artifact.digest, 'base64url').toString('hex'), roleSha256: prodKitRecordHash(body) };
    const update = () => {
      const artifactPin = { ...artifact, digest: b64Digest(), counter: artifact.counter + 1 };
      installer.approved = { ...artifactPin };
      installer.running = { ...artifactPin };
      const updatedBody = { ...body, artifact: artifactPin };
      const nextCertificate = v7CanonicalBytes(signRole(issuer, 'fleet-role-certificate', updatedBody));
      const nextRelease = v7CanonicalBytes(signRole(publisher, 'fleet-role-release', { tenant, installation, role, artifact: artifactPin }));
      const updatedHost = { ...host, packageSha256: Buffer.from(artifactPin.digest, 'base64url').toString('hex'), roleSha256: prodKitRecordHash(updatedBody) };
      return { host: updatedHost, start: () => startV7FleetInstalledRole({ ...pins, artifact: artifactPin },
        { certificate: nextCertificate, release: nextRelease }, sources) };
    };
    return { host, installer, role, clock, deviceId: enrollment.id, release, certificate, update, start: (enrollmentOverride = { certificate, release }) =>
      startV7FleetInstalledRole(pins, enrollmentOverride, sources) };
  };
  return { awake: makeSeat(0), reporter: makeSeat(1), rosterSha256: Buffer.from(roster, 'base64url').toString('hex') };
}

it('rehearses separate fixture installations, an awake caller, reporter wake, and zero I/O after lease loss', async () => {
  const { awake, reporter, rosterSha256 } = installedSeats();
  const originalA1 = new Map([[awake.host.hostId, awake.host.a1PackageSha256], [reporter.host.hostId, reporter.host.a1PackageSha256]]);
  expect((await awake.start()).ok).toBe(true);
  const stats = value(await reporter.start());
  expect((await awake.start({ certificate: reporter.certificate, release: reporter.release })).ok).toBe(false);
  const originalV7 = awake.installer.running.digest;
  originalA1.set(awake.host.hostId, digest());
  expect(awake.installer.running.digest).toBe(originalV7);
  const updatedA1 = originalA1.get(awake.host.hostId);
  awake.installer.running.digest = b64Digest();
  expect((await awake.start()).ok).toBe(false);
  expect((await reporter.start()).ok).toBe(true);
  expect(originalA1.get(awake.host.hostId)).toBe(updatedA1);
  const updated = awake.update();
  const caller = value(await updated.start());
  expect(updated.host.packageSha256).not.toBe(awake.host.packageSha256);
  expect((await awake.start()).ok).toBe(false);
  expect(originalA1.get(awake.host.hostId)).toBe(updatedA1);
  const currentHost = { ...updated.host, a1PackageSha256: updatedA1 ?? '' };

  awake.clock.now = start + hour;
  const awakeProof = value(await caller.attest({ device: awake.deviceId, commitment: b64Digest(), role: awake.role }));
  reporter.clock.now = start + 8 * hour;
  const wakeProof = value(await stats.attest({ device: reporter.deviceId, commitment: b64Digest(), role: reporter.role }));
  expect(awakeProof.signature).not.toBe(wakeProof.signature);
  expect((await caller.attest({ device: reporter.deviceId, commitment: b64Digest(), role: awake.role })).ok).toBe(false);

  const lease = leaseFixture();
  let received = '';
  const server = createServer(socket => { socket.on('data', data => { received += data.toString('utf8'); }); });
  server.listen(0, '127.0.0.1');
  try {
    await once(server, 'listening');
    const address = server.address();
    if (address === null || typeof address === 'string') throw new Error('Expected fixture port');
    const socket = createConnection({ port: address.port, host: '127.0.0.1' });
    await once(socket, 'connect');
    try {
      const frames = ['first', 'pending'];
      const local = { ...lease.pins, lastConfirmed: { status: 'active', at: start + hour },
        currentHead: { ...lease.head, limits: { ...lease.head.limits, session: wakeAt + 1 } } };
      const deliver = (now: number) => {
        const status = value(inspectV7OvernightLease(lease.lease(), { ...local, now }));
        if (status.migratedClient === 'pause') {
          const dropped = frames.splice(0, frames.length).length;
          socket.end();
          return { dropped, status };
        }
        const frame = frames.shift();
        if (frame !== undefined) socket.write(frame);
        return { dropped: 0, status };
      };
      const closed = once(socket, 'close');
      expect(deliver(start + hour)).toMatchObject({ dropped: 0, status: { status: 'active' } });
      const { dropped, status } = deliver(wakeAt + 1);
      await closed;
      expect(received).toBe('first');
      expect(dropped).toBe(1);
      expect(status).toMatchObject({ status: 'expired', migratedClient: 'pause', a1Fallback: false });
      const candidate = mkCandidate(currentHost, reporter.host, rosterSha256);
      const f = rcFixture(candidate, [prodKitRecordHash(awakeProof), prodKitRecordHash(wakeProof), digest(), digest(), digest()], {
        queuedIo: received === 'first' ? 0 : 1, droppedFrames: dropped, expiry: { signedExpiresAt: status.signedExpiresAt,
          effectiveDeadline: status.deadline, stoppedAt: wakeAt + 1, lastConfirmedAt: status.lastConfirmed?.at ?? 0, connectivity: status.connectivity },
      });
      expect(value(verifyV7FleetRc(f.wire, f.pins)).qualification).toEqual(noQualification);
    } finally {
      socket.destroy();
    }
  } finally {
    await new Promise<void>((resolve, reject) => server.close(error => { if (error) reject(error); else resolve(); }));
  }
});
