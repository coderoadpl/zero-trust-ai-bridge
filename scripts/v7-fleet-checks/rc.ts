import { createPublicKey, verify } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';

import { z } from 'zod';

import { parseV7Wire, v7Base64url, v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { prodKitImageId, prodKitRecordHash, prodKitSha256 as sha } from '../v7-release/prod-kit-render.ts';

const minute = 60_000;
const day = 24 * 60 * minute;
const time = z.int().positive().max(253_402_300_799_999);
const revision = z.string().regex(/^[a-f0-9]{40}$/u);
const mode = z.enum(['synthetic', 'live']);
const publicPin = v7Base64url(44);
const yes = z.literal(true);
const zero = z.literal(0);
const one = z.literal(1);
const distinct = (ids: readonly string[]) => new Set(ids).size === ids.length;
const hosts = <T>(schema: z.ZodType<T>) => z.array(schema).length(5);
const notQualified = Object.freeze({
  liveFleetCanary: 'not qualified', physicalTpmSe: 'not qualified', systemdLaunchd: 'not qualified',
  staging1: 'not qualified', prod1: 'not qualified', multiDayContinuity: 'not qualified', a1Cutover: 'not qualified',
} as const);

const hostPin = z.strictObject({ hostId: sha, platform: z.enum(['linux-x64', 'macos-arm64']),
  role: z.enum(['outbound-executor', 'device-requester']), roleSha256: sha, packageSha256: sha, a1PackageSha256: sha,
}).refine(host => host.packageSha256 !== host.a1PackageSha256);
const phase23 = z.strictObject({ rest: sha, wss: sha, reporter: sha, rollout: sha, custody: sha, recovery: sha })
  .refine(ids => distinct(Object.values(ids)));
const candidate = z.strictObject({
  sourceSha: revision, renderSha256: sha, inventorySha256: sha, planePlatform: z.literal('linux/amd64'),
  images: z.strictObject({ plane: prodKitImageId, backup: prodKitImageId }), rosterSha256: sha,
  fleet: z.strictObject({ revision, wrapperSha256: sha, reporterSha256: sha, schedulerSha256: sha, jointWitnessSha256: sha }),
  hosts: hosts(hostPin).refine(rows => distinct(rows.map(host => host.hostId))), phase23,
});
const subject = z.strictObject({ runId: sha, startedAt: time, mode, candidate });
const head = z.strictObject({ sha256: sha, sequence: z.int().nonnegative(), observedAt: time });
const chainPinFields = { head, now: time };
const fleetKeys = z.strictObject({ rollout: publicPin, cycle: publicPin, overnight: publicPin,
  planeRecovery: publicPin, customerRecovery: publicPin, phase23: publicPin }).refine(keys => distinct(Object.values(keys)));
const fleetPins = z.strictObject({ ...chainPinFields, subject, keys: fleetKeys });

const rollout = z.strictObject({ candidate, hosts: hosts(z.strictObject({ hostId: sha, admissionId: sha,
  separateInstallAndUpdate: yes, a1UnchangedByV7: yes, v7UnchangedByA1: yes, foreignRoleAdmitted: zero,
})) });
const cycle = z.strictObject({ jointWitnessSha256: sha, preflightId: sha, verificationId: sha, subscriptionId: sha,
  eventId: sha, fallbackId: sha, elapsedMs: z.int().positive().max(50_000), fallbackPasses: one,
  fallbackSelectors: z.int().min(2).max(3), fallbackElapsedMs: z.int().positive().max(10_000),
  checkIns: hosts(z.strictObject({ hostId: sha, approvalId: sha, effectId: sha, checkInId: sha, observedAt: time, upstreamPosts: one })),
  deniedEffects: zero, a1Fallback: zero,
});
const overnight = z.strictObject({ awakeCallerId: sha, reporterHostId: sha, sleepAt: time, wakeAt: time, callerAt: time,
  reporterAfterWakeAt: time, reporterWhileAsleep: zero, renewalId: sha, stoppedSessionId: sha, droppedFrames: z.int().positive(),
  queuedIo: zero, a1Fallback: zero, withheldStopped: yes, missedStopped: yes, revokedStopped: yes,
  expiry: z.strictObject({ signedExpiresAt: time, effectiveDeadline: time, stoppedAt: time,
    lastConfirmedAt: time, connectivity: z.literal('unknown') }),
});
const confirmsEarliestStop = (expiry: z.infer<typeof overnight>['expiry'], observedAt: number, callerAt: number) =>
  expiry.lastConfirmedAt === callerAt && callerAt < expiry.effectiveDeadline && expiry.stoppedAt === expiry.effectiveDeadline
  && expiry.effectiveDeadline < expiry.signedExpiresAt && expiry.stoppedAt <= observedAt;
const planeRecovery = z.strictObject({ archiveId: sha, offNodeReadBackId: sha, restoreId: sha, reopenId: sha,
  sourceNodeUnavailable: yes, isolatedVolume: yes, inventoryMatches: yes, ciphertextOnly: yes, resumedJobs: zero,
});
const customerRecovery = z.strictObject({ kitId: sha, currentCheckpointId: sha, restoreId: sha, admissionId: sha,
  independentlyCurrent: yes, oldWriterFenced: yes, pendingInvalidated: yes, missingKitRefused: yes, staleCheckpointRefused: yes, planeOnlyRefused: yes,
});
const packet = <const K extends string, T>(kind: K, report: z.ZodType<T>) => z.strictObject({
  body: z.strictObject({ kind: z.literal(kind), mode, subjectSha256: sha, previousSha256: sha,
    sequence: z.int().positive(), observedAt: time, report }), signature: v7Base64url(64),
});
const fleetChain = z.tuple([packet('rollout', rollout), packet('cycle', cycle), packet('overnight', overnight),
  packet('planeRecovery', planeRecovery), packet('customerRecovery', customerRecovery), packet('phase23', phase23)]);

type Signed = { body: { kind: string; mode: z.infer<typeof mode>; subjectSha256: string; previousSha256: string;
  sequence: number; observedAt: number }; signature: string };
type ChainPins = { head: z.infer<typeof head>; now: number };

const authentic = (body: { mode: z.infer<typeof mode> }, signature: string, pin: string, domain: string) => {
  const der = Buffer.from(pin, 'base64url');
  try {
    const key = createPublicKey({ key: der, type: 'spki', format: 'der' });
    return key.asymmetricKeyType === 'ed25519' && key.export({ type: 'spki', format: 'der' }).equals(der)
      && verify(null, v7CanonicalBytes([v7Protocol, domain, body.mode, body]), key, Buffer.from(signature, 'base64url'));
  } catch {
    return false;
  }
};

function checkChain<K extends string>(rows: readonly (Signed & { body: { kind: K } })[], domain: string,
  subjectPin: { mode: z.infer<typeof mode>; startedAt: number }, pins: ChainPins & { keys: Record<K, string> }) {
  if (pins.now - subjectPin.startedAt > 2 * day || pins.head.observedAt > subjectPin.startedAt) return err('invalid-window');
  const subjectSha256 = prodKitRecordHash(subjectPin);
  let previous = pins.head;
  for (const row of rows) {
    const { body, signature } = row;
    if (body.mode !== subjectPin.mode || body.subjectSha256 !== subjectSha256 || body.previousSha256 !== previous.sha256
      || body.sequence !== previous.sequence + 1 || body.observedAt < previous.observedAt
      || body.observedAt < subjectPin.startedAt || body.observedAt > pins.now || !authentic(body, signature, pins.keys[body.kind], domain)) {
      return err('invalid-chain');
    }
    previous = { sha256: prodKitRecordHash(row), sequence: body.sequence, observedAt: body.observedAt };
  }
  return pins.now - previous.observedAt <= 5 * minute ? ok(previous) : err('stale-chain');
}

const sameHosts = (expected: readonly { hostId: string }[], observed: readonly { hostId: string }[]) =>
  isDeepStrictEqual(expected.map(host => host.hostId), observed.map(host => host.hostId));

export function verifyV7FleetRc(wire: Uint8Array, rawPins: unknown) {
  const pins = fleetPins.safeParse(rawPins);
  const parsed = parseV7Wire(fleetChain, wire);
  if (!pins.success || !parsed.ok) return err('invalid-packet');
  const { subject: exact } = pins.data;
  const chain = checkChain(parsed.value, 'fleet-rc-v1', exact, pins.data);
  if (!chain.ok) return chain;
  const [{ body: installed }, { body: scheduled }, { body: night }, { body: plane }, { body: customer }, { body: delta }] = parsed.value;
  const { candidate: expected } = exact;
  const { checkIns, fallbackElapsedMs, elapsedMs, jointWitnessSha256, preflightId, verificationId, subscriptionId, eventId, fallbackId } = scheduled.report;
  const { sleepAt, wakeAt, callerAt, reporterAfterWakeAt, awakeCallerId, reporterHostId, renewalId, stoppedSessionId } = night.report;
  if (!isDeepStrictEqual(installed.report.candidate, expected) || !isDeepStrictEqual(delta.report, expected.phase23)
    || jointWitnessSha256 !== expected.fleet.jointWitnessSha256 || !sameHosts(expected.hosts, installed.report.hosts)
    || !sameHosts(expected.hosts, checkIns) || fallbackElapsedMs > elapsedMs
    || !checkIns.every(row => row.observedAt >= scheduled.observedAt - elapsedMs && row.observedAt >= installed.observedAt && row.observedAt <= scheduled.observedAt)
    || !expected.hosts.some(host => host.hostId === awakeCallerId && host.role === 'device-requester')
    || !expected.hosts.some(host => host.hostId === reporterHostId && host.platform === 'macos-arm64' && host.role === 'device-requester')
    || awakeCallerId === reporterHostId || !(scheduled.observedAt <= sleepAt && sleepAt <= callerAt && callerAt < wakeAt
      && wakeAt <= reporterAfterWakeAt && reporterAfterWakeAt <= night.observedAt && wakeAt - sleepAt <= day)
    || !confirmsEarliestStop(night.report.expiry, night.observedAt, callerAt)
    || !distinct([preflightId, verificationId, subscriptionId, eventId, fallbackId, renewalId, stoppedSessionId,
      ...installed.report.hosts.map(row => row.admissionId), ...checkIns.flatMap(row => [row.approvalId, row.effectId, row.checkInId]),
      plane.report.archiveId, plane.report.offNodeReadBackId, plane.report.restoreId, plane.report.reopenId,
      customer.report.kitId, customer.report.currentCheckpointId, customer.report.restoreId, customer.report.admissionId,
      ...Object.values(expected.phase23)])) return err('invalid-outcomes');
  return ok({ mode: exact.mode, nextHead: chain.value, qualification: notQualified });
}

const leaseLimits = z.strictObject({ roster: time, credential: time, session: time });
const leaseBody = z.strictObject({ mode, subjectSha256: sha, headSha256: sha, grantId: sha, issuedAt: time, expiresAt: time });
const leaseWire = z.strictObject({ body: leaseBody, signature: v7Base64url(64) });
const leasePins = z.strictObject({ mode, subjectSha256: sha, ownerKey: publicPin, grantId: sha, now: time,
  issueHead: z.strictObject({ sha256: sha, confirmedAt: time, limits: leaseLimits, revoked: z.boolean() }),
  currentHead: z.strictObject({ sha256: sha, limits: leaseLimits, revoked: z.boolean() }),
  lastConfirmed: z.strictObject({ status: z.enum(['active', 'paused']), at: time }).nullable(),
  connectivity: z.enum(['reachable', 'unknown']),
});

export function inspectV7OvernightLease(wire: Uint8Array, rawPins: unknown) {
  const pins = leasePins.safeParse(rawPins);
  const parsed = parseV7Wire(leaseWire, wire);
  if (!pins.success || !parsed.ok) return err('invalid-lease');
  const { body, signature } = parsed.value;
  const { now, issueHead, currentHead, lastConfirmed, connectivity } = pins.data;
  const deadline = Math.min(body.expiresAt, ...Object.values(issueHead.limits), ...Object.values(currentHead.limits));
  const issuedDeadline = Math.min(body.expiresAt, ...Object.values(issueHead.limits));
  if (body.mode !== pins.data.mode || body.subjectSha256 !== pins.data.subjectSha256 || body.grantId !== pins.data.grantId
    || body.headSha256 !== issueHead.sha256 || issueHead.revoked || body.issuedAt < issueHead.confirmedAt
    || body.issuedAt - issueHead.confirmedAt > minute || body.issuedAt > now || body.expiresAt - body.issuedAt > day
    || issuedDeadline <= body.issuedAt || (lastConfirmed !== null && lastConfirmed.at > now)
    || !authentic(body, signature, pins.data.ownerKey, 'fleet-owner-lease-v1')) return err('invalid-lease');
  const status = currentHead.revoked ? 'revoked' : currentHead.sha256 !== body.headSha256 ? 'head-changed'
    : now >= deadline ? 'expired' : 'active';
  return ok({ status, signedExpiresAt: body.expiresAt, deadline,
    renewBy: body.issuedAt + Math.floor(0.75 * Math.max(0, deadline - body.issuedAt)), lastConfirmed, connectivity,
    migratedClient: status === 'active' ? 'v7-only' : 'pause', a1Fallback: false });
}

const cohort = z.strictObject({ runId: sha, rcHeadSha256: sha, cohortSha256: sha, startedAt: time, mode });
const auditReport = z.strictObject({ startedAt: time, completedAt: time, evidenceId: sha, renewalAuthorityId: sha,
  checkpointId: sha, oldGrantStopId: sha, scopedOwnerControlled: yes, staleHeadRefused: yes, withheldStopped: yes, revokedStopped: yes,
  leaseCeilingMs: z.int().positive().max(day), stopBoundMs: z.int().positive().max(day), measuredOldGrantStopMs: z.int().nonnegative().max(day),
  measuredOldGrantDeadlineMs: z.int().nonnegative().max(day), renewals: z.int().min(2).max(100),
});
const availability = z.strictObject({ decisionId: sha, pauseOnExpiry: yes, validUntil: time });
const continuityChain = z.tuple([packet('continuity', auditReport)]);
const availabilityChain = z.tuple([packet('availability', availability)]);
const cohortKeys = z.strictObject({ continuity: publicPin, availability: publicPin }).refine(keys => distinct(Object.values(keys)));
const continuityPins = z.strictObject({ ...chainPinFields, subject: cohort, keys: cohortKeys });

type ContinuityEvidence = { gate: 'audit-evidence' | 'bounded-availability-evidence'; mode: z.infer<typeof mode>;
  nextHead: z.infer<typeof head>; qualification: typeof notQualified };

export function checkV7FleetContinuity(wire: Uint8Array, rawPins: unknown): Result<ContinuityEvidence, 'retain-unmigrated-cohort'> {
  const pins = continuityPins.safeParse(rawPins);
  const retain = err('retain-unmigrated-cohort' as const);
  if (!pins.success) return retain;
  const exact = pins.data.subject;
  const audited = parseV7Wire(continuityChain, wire);
  if (audited.ok) {
    const [witness] = audited.value;
    const report = witness.body.report;
    const chain = checkChain(audited.value, 'fleet-continuity-v1', exact, pins.data);
    if (!chain.ok || report.completedAt > witness.body.observedAt || report.completedAt < exact.startedAt
      || report.completedAt - report.startedAt < 2 * day || report.measuredOldGrantStopMs > report.stopBoundMs
      || report.measuredOldGrantStopMs > report.measuredOldGrantDeadlineMs
      || !distinct([report.evidenceId, report.renewalAuthorityId, report.checkpointId, report.oldGrantStopId])) return retain;
    return ok({ gate: 'audit-evidence' as const, mode: exact.mode, nextHead: chain.value, qualification: notQualified });
  }
  const approved = parseV7Wire(availabilityChain, wire);
  if (!approved.ok) return retain;
  const chain = checkChain(approved.value, 'fleet-continuity-v1', exact, pins.data);
  if (!chain.ok || approved.value[0].body.report.validUntil <= pins.data.now) return retain;
  return ok({ gate: 'bounded-availability-evidence' as const, mode: exact.mode, nextHead: chain.value, qualification: notQualified });
}

const clientCount = z.int().positive().max(1000);
const retirementSubject = cohort.extend({ inventorySha256: sha, archiveSha256: sha, isolatedEnvironmentId: sha,
  expectedMigratedClients: clientCount, needsContinuity: z.boolean(),
});
const retirementKeys = z.strictObject({ inventory: publicPin, archiveRestore: publicPin, revocationRehearsal: publicPin, stoppedV7: publicPin })
  .refine(keys => distinct(Object.values(keys)));
const retirementPins = z.strictObject({ ...chainPinFields, subject: retirementSubject, keys: retirementKeys,
  continuity: continuityPins.nullable(),
});
const inventory = z.strictObject({ inventorySha256: sha, observationId: sha, windowStartedAt: time,
  legacyCallers: zero, jobs: zero, requests: zero, aliases: zero, workloads: zero,
});
const restore = z.strictObject({ archiveSha256: sha, isolatedEnvironmentId: sha, offlineReadBackId: sha, restoreId: sha,
  independentlyVerified: yes, stopped: yes, historicalExposureLabel: yes, v7Imports: zero,
});
const revocation = z.strictObject({ isolatedEnvironmentId: sha, rehearsalId: sha, syntheticValueAndSessions: yes,
  legacyRightsRefused: yes, liveChanges: zero,
});
const stopped = z.strictObject({ observationId: sha, v7Stopped: yes, exercisedMigratedClients: clientCount, a1Requests: zero });
const retirementChain = z.tuple([packet('inventory', inventory), packet('archiveRestore', restore),
  packet('revocationRehearsal', revocation), packet('stoppedV7', stopped)]);

export function checkV7A1Retirement(wire: Uint8Array, rawPins: unknown, continuityWire: Uint8Array) {
  const pins = retirementPins.safeParse(rawPins);
  const parsed = parseV7Wire(retirementChain, wire);
  const noGo = err({ status: 'no-go' as const, reason: 'invalid-retirement-evidence' as const, qualification: notQualified });
  if (!pins.success || !parsed.ok) return noGo;
  const { subject: exact, continuity, keys, now } = pins.data;
  const chain = checkChain(parsed.value, 'fleet-a1-retirement-v1', exact, pins.data);
  if (!chain.ok) return noGo;
  const [{ body: counts }, { body: restored }, { body: rehearsed }, { body: stoppedV7 }] = parsed.value;
  if (counts.report.inventorySha256 !== exact.inventorySha256 || counts.report.windowStartedAt < exact.startedAt
    || counts.observedAt - counts.report.windowStartedAt < day || now - counts.observedAt > 5 * minute
    || restored.report.archiveSha256 !== exact.archiveSha256 || restored.report.isolatedEnvironmentId !== exact.isolatedEnvironmentId
    || rehearsed.report.isolatedEnvironmentId !== exact.isolatedEnvironmentId || stoppedV7.report.exercisedMigratedClients !== exact.expectedMigratedClients
    || !distinct([counts.report.observationId, restored.report.offlineReadBackId, restored.report.restoreId, rehearsed.report.rehearsalId,
      stoppedV7.report.observationId])) return noGo;
  if (exact.needsContinuity) {
    if (!continuity || continuity.now !== now || continuationMismatch(exact, continuity.subject)
      || !distinct([...Object.values(keys), ...Object.values(continuity.keys)])
      || !checkV7FleetContinuity(continuityWire, continuity).ok) {
      return err({ status: 'no-go' as const, reason: 'retain-unmigrated-cohort' as const, qualification: notQualified });
    }
  }
  return ok({ status: 'evidence-complete' as const, mode: exact.mode, nextHead: chain.value, qualification: notQualified });
}

const continuationMismatch = (exact: z.infer<typeof cohort>, audit: z.infer<typeof cohort>) =>
  audit.mode !== exact.mode || audit.cohortSha256 !== exact.cohortSha256 || audit.rcHeadSha256 !== exact.rcHeadSha256;
