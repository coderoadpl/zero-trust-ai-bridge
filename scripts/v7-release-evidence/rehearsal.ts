import { createPublicKey, verify } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';

import { z } from 'zod';

import { parseV7Canonical, v7Base64url, v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import { uuidSchema } from '#core/domain/primitives.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { prodKitImageId, prodKitHash, prodKitRecordHash, prodKitSha256 } from '../v7-release/prod-kit-render.ts';

const limit = 16 * 1024;
const windowMs = 8 * 60 * 60_000;
const sha = prodKitSha256;
const revision = z.string().regex(/^[0-9a-f]{40}$/u);
const time = z.int().positive().max(253_402_300_799_999);
const duration = z.int().positive().max(windowMs);
const yes = z.literal(true);
const zero = z.literal(0);
const one = z.literal(1);
const distinct = (values: readonly string[]) => new Set(values).size === values.length;
const images = z.strictObject({ plane: prodKitImageId, prepareData: prodKitImageId, backup: prodKitImageId });
const render = z.strictObject({ revision, renderSha256: sha, inventorySha256: sha });
const store = render.extend({ hostId: sha, namespaceId: sha, storeId: uuidSchema, tenantId: uuidSchema });
const candidate = z.strictObject({
  sourceSha: revision, platform: z.literal('linux/amd64'), images, synthetic: store, empty: store, staging: render,
  tools: z.strictObject({ kit: sha, renderer: sha, evidenceHarness: sha, builder: sha }),
  roles: z.strictObject({ signer: sha, executor: sha, requester: sha }),
}).refine(value => value.images.plane === value.images.prepareData && value.images.backup !== value.images.plane
  && (['hostId', 'namespaceId', 'storeId', 'tenantId', 'renderSha256', 'inventorySha256'] as const)
    .every(field => value.synthetic[field] !== value.empty[field]));
const procedures = z.strictObject({ staging: z.literal('S1-S6'), ownerKit: z.literal('Z17R'), rehearsal: z.literal('Z17D'), phase: z.literal(23) });
const gates = z.strictObject({ check: sha, smoke: sha, smokeV7: sha, postgres: sha.nullable(), maliciousPlane: sha,
  reviewClaude: sha, reviewCrossFamily: sha, adjudication: sha });
const subject = z.strictObject({ runId: uuidSchema, startedAt: time, candidate, procedures, gates });
const publicPin = v7Base64url(44);
const plan = z.strictObject({ subject, trust: z.strictObject({ local: publicPin, haOwner: publicPin, staging: publicPin.nullable(), hardware: publicPin.nullable() }) })
  .refine(({ trust }) => distinct(Object.values(trust).filter(value => value !== null)) && (!trust.hardware || trust.staging !== null));

const readBack = z.strictObject({
  sourceSha: revision, sourceRevision: revision, appliedRevision: revision, renderSha256: sha, inventorySha256: sha,
  imageIds: images, immutableInventory: yes, ready: yes, tls13: yes, plainHttpApi: zero,
  principalRights: z.strictObject({ evidenceId: sha, sourceReadOnly: yes, namespacedReconcileOnly: yes, backupArchiveOnly: yes,
    secrets: zero, exec: zero, rbacWrite: zero, crossNamespaceWrite: zero, retainedPvcDelete: zero, workloadApiTokens: zero }),
});
const storeReadBack = readBack.extend(store.pick({ hostId: true, namespaceId: true, storeId: true, tenantId: true }).shape);
const capacity = z.strictObject({ peakWithBackupMiB: z.int().positive().max(640), requestsMiB: z.int().positive().max(768),
  availableRamMiB: z.int().min(4096), freeBytes: z.int().min(40_000_000_000) });
const surface = z.strictObject({
  inventory: z.strictObject({ routes: sha, entrypoint: sha, env: sha, assets: sha, mounts: sha, imports: sha, sbom: sha }),
  egress: z.strictObject({ evidenceId: sha, public: zero, private: zero, node: zero, metadata: zero, ipv6: zero, backupStorageOnly: yes }),
  disclosure: z.strictObject({ request: zero, response: zero, rows: zero, queue: zero, files: zero, errors: zero, logs: zero, traces: zero, restored: zero }),
  refusal: z.strictObject({ legacyClient: yes, legacyConfig: yes, legacyStore: yes, a1Fallback: zero }),
});
const cleanup = z.strictObject({ route: sha, workload: sha, observer: sha, admissions: sha, buffersDisposed: yes });
const effects = z.strictObject({
  intendedPeerId: sha, mismatchedPeerId: sha, authenticatedGets: one, signedProjectedReceipts: one,
  denied: z.strictObject({ invalidBinding: zero, wrongPeer: zero, authorityLoss: zero, expired: zero, revoked: zero, replay: zero, uncertainRestart: zero,
    executorOffline: zero }),
}).refine(value => value.intendedPeerId !== value.mismatchedPeerId);
const planeRecovery = z.strictObject({
  archiveId: sha, offNodeReadBackId: sha, checkpointId: sha, restoreStatusId: sha, reopenStatusId: sha, sourceNodeUnavailable: yes, independentRestoreAccess: yes,
  freshIsolatedVolume: yes, inventoryMatches: yes, ciphertextOnly: yes, resumableJobs: zero, supersededPromotionRefused: yes,
  readyHostColdRestoreMs: duration.lt(30 * 60_000), totalServiceRecoveryMs: duration,
}).refine(value => value.readyHostColdRestoreMs <= value.totalServiceRecoveryMs
  && distinct([value.archiveId, value.offNodeReadBackId, value.checkpointId, value.restoreStatusId, value.reopenStatusId]));
const customerRecovery = z.strictObject({
  kitId: sha, archiveId: sha, checkpointId: sha, installAdmissionsId: sha, restoreStatusId: sha,
  independentlyCurrent: yes, freshIndependentPins: yes, oldWriterFenced: yes, pendingInvalidated: yes,
  missingKitRefused: yes, missingCheckpointRefused: yes, planeOnlyRefused: yes, elapsedMs: duration,
}).refine(value => distinct([value.kitId, value.archiveId, value.checkpointId, value.installAdmissionsId, value.restoreStatusId]));
const reports = {
  synthetic: z.strictObject({ platform: storeReadBack, preflightId: sha, promotionStatusId: sha, surface, capacity }),
  planeRecovery,
  customerRecovery,
  empty: z.strictObject({ platform: storeReadBack, promotionStatusId: sha,
    receipts: z.tuple([z.strictObject({ kind: z.literal('release'), id: sha }),
      z.strictObject({ kind: z.literal('authority'), id: sha, envelopes: zero, jobs: zero, providers: zero }),
      z.strictObject({ kind: z.literal('backup'), id: sha, offNodeVerified: yes })]),
  }).refine(value => distinct([value.promotionStatusId, ...value.receipts.map(receipt => receipt.id)])),
  haInterlock: z.strictObject({ emptyWitnessSha256: sha, exactReadId: sha, decisionId: sha, peerId: sha, expiresAt: time, profile: z.literal('ha.rest.status.v1'),
    method: z.literal('GET'), path: z.literal('/api/'), projection: z.literal('http-status'), calls: one, mode: z.literal('attended') }),
  firstRead: z.strictObject({ approvalId: sha, exactReadId: sha, decisionId: sha, receiptId: sha, statusId: sha,
    profile: z.literal('ha.rest.status.v1'), mode: z.literal('attended'), effects,
  }).refine(value => distinct([value.approvalId, value.receiptId, value.statusId])),
  rollback: z.discriminatedUnion('action', [
    z.strictObject({ action: z.literal('compatible-forward'), approvalId: sha, statusId: sha, previousSequence: z.int().positive(),
      sequence: z.int().positive(), compatible: yes, isolatedStoreVerified: yes, imageId: prodKitImageId, resumedJobs: zero }),
    z.strictObject({ action: z.literal('halt'), approvalId: sha, statusId: sha, ingressClosed: yes, reconciliationSuspended: yes, resumedJobs: zero }),
  ]).refine(value => value.approvalId !== value.statusId && (value.action === 'halt' || value.sequence > value.previousSequence)),
  cleanup,
  staging: z.strictObject({
    operatorApprovalId: sha, externalTlsPathId: sha, isolatedTerminator: yes, capturesBothDirections: yes, invalidCertRefused: yes,
    s2BuildPinId: sha, s3PlatformId: sha, s4EnrollmentId: sha, s5WireId: sha, s6RestoreId: sha,
    platform: readBack, surface, effects, cleanup,
  }).refine(value => distinct([value.operatorApprovalId, value.externalTlsPathId, value.s2BuildPinId, value.s3PlatformId,
    value.s4EnrollmentId, value.s5WireId, value.s6RestoreId])),
  hardware: z.strictObject({
    disposableSystemId: sha, stagingWitnessSha256: sha, installedWitnessId: sha, capacity, platform: storeReadBack,
    planeRecovery, customerRecovery, effects, cleanup,
  }),
};
const localSteps = ['synthetic', 'planeRecovery', 'customerRecovery', 'empty', 'haInterlock', 'firstRead', 'rollback', 'cleanup'] as const;
type Step = typeof localSteps[number] | 'staging' | 'hardware';
type Subject = z.infer<typeof subject>;
const packet = <K extends Step>(kind: K, scope: 'synthetic/preflight' | 'staged' | 'actual hardware') => z.strictObject({
  kind: z.literal(kind), scope: z.literal(scope), subjectSha256: sha, previousSha256: sha, observedAt: time, report: reports[kind],
});
const scopeFor = (kind: Step) => kind === 'hardware' ? 'actual hardware' : kind === 'staging' ? 'staged' : 'synthetic/preflight';
const manifestSchema = z.strictObject({
  format: z.literal(1), subject, completedAt: time,
  synthetic: z.strictObject({ scope: z.literal('synthetic/preflight'), observations: z.tuple([
    packet('synthetic', 'synthetic/preflight'), packet('planeRecovery', 'synthetic/preflight'), packet('customerRecovery', 'synthetic/preflight'),
    packet('empty', 'synthetic/preflight'), packet('haInterlock', 'synthetic/preflight'), packet('firstRead', 'synthetic/preflight'), packet('rollback', 'synthetic/preflight'),
    packet('cleanup', 'synthetic/preflight'),
  ]) }),
  staging: z.union([z.literal('not qualified'), packet('staging', 'staged')]),
  hardware: z.union([z.literal('not qualified'), packet('hardware', 'actual hardware')]),
});
const signedPacket = (kind: Step) => z.strictObject({ body: packet(kind, scopeFor(kind)), signature: v7Base64url(64) });
const samePlatform = (value: z.infer<typeof readBack>, expected: z.infer<typeof render>, exact: Subject['candidate']) =>
  value.sourceSha === exact.sourceSha && value.sourceRevision === expected.revision && value.appliedRevision === expected.revision
  && value.renderSha256 === expected.renderSha256 && value.inventorySha256 === expected.inventorySha256 && isDeepStrictEqual(value.imageIds, exact.images);
const sameStore = (value: z.infer<typeof storeReadBack>, expected: z.infer<typeof store>, exact: Subject['candidate']) =>
  samePlatform(value, expected, exact) && (['hostId', 'namespaceId', 'storeId', 'tenantId'] as const).every(field => value[field] === expected[field]);
const checkReport = (kind: Step, report: unknown, exact: Subject['candidate'], previousSha256: string, interlock: unknown, now: number) => {
  switch (kind) {
    case 'synthetic': return sameStore(reports.synthetic.parse(report).platform, exact.synthetic, exact);
    case 'empty': return sameStore(reports.empty.parse(report).platform, exact.empty, exact);
    case 'haInterlock': {
      const approval = reports.haInterlock.parse(report);
      return approval.emptyWitnessSha256 === previousSha256 && now < approval.expiresAt && approval.expiresAt - now <= 60_000;
    }
    case 'firstRead': {
      const approval = reports.haInterlock.parse(interlock);
      const read = reports.firstRead.parse(report);
      return read.approvalId === previousSha256 && read.exactReadId === approval.exactReadId && read.decisionId === approval.decisionId
        && read.effects.intendedPeerId === approval.peerId && now < approval.expiresAt;
    }
    case 'staging': return samePlatform(reports.staging.parse(report).platform, exact.staging, exact);
    case 'hardware': {
      const witnessed = reports.hardware.parse(report);
      return witnessed.stagingWitnessSha256 === previousSha256 && sameStore(witnessed.platform, exact.synthetic, exact);
    }
    case 'rollback': {
      const result = reports.rollback.parse(report);
      return result.action === 'halt' || result.imageId === exact.images.plane;
    }
    default: return true;
  }
};
const authenticate = (wire: Uint8Array, kind: Step, pin: string) => {
  const parsed = parseV7Canonical(signedPacket(kind), wire, limit);
  if (!parsed.ok) throw new Error('Invalid rehearsal observation');
  const { body, signature } = parsed.value;
  const der = Buffer.from(pin, 'base64url');
  const key = createPublicKey({ key: der, type: 'spki', format: 'der' });
  if (key.asymmetricKeyType !== 'ed25519' || !key.export({ type: 'spki', format: 'der' }).equals(der)
    || !verify(null, v7CanonicalBytes([v7Protocol, 'exact-rehearsal-observation-v1', body]), key, Buffer.from(signature, 'base64url'))) {
    throw new Error('Unauthenticated rehearsal observation');
  }
  return body;
};

type Challenge = Readonly<{ subjectSha256: string; previousSha256: string }>;
type Observe = (challenge: Challenge) => Promise<Uint8Array>;
type Interlock = Readonly<z.infer<typeof reports.haInterlock>>;
type RehearsalPorts = Readonly<Record<Exclude<(typeof localSteps)[number], 'firstRead'>, Observe> & {
  now: () => number;
  contain: () => Promise<boolean>;
  firstRead: (challenge: Challenge, approval: Interlock) => Promise<Uint8Array>;
  staging?: Observe;
  hardware?: Observe;
}>;
const confirmContainment = async (ports: RehearsalPorts) => {
  try { return yes.safeParse(await ports.contain()).success ? 'confirmed' : 'unconfirmed'; }
  catch { return 'unconfirmed'; }
};
type Failure = { step: Step | 'preflight' | 'manifest'; containment: 'not needed' | 'confirmed' | 'unconfirmed' };
const ordered = (value: z.infer<typeof manifestSchema>) => [...value.synthetic.observations,
  ...value.staging === 'not qualified' ? [] : [value.staging], ...value.hardware === 'not qualified' ? [] : [value.hardware]];
const validManifest = (value: z.infer<typeof manifestSchema>, now: number) => {
  const { subject: exact, completedAt } = value;
  if (completedAt < exact.startedAt || completedAt > now || now - exact.startedAt > windowMs
    || (value.hardware !== 'not qualified' && value.staging === 'not qualified')) return false;
  const subjectSha256 = prodKitRecordHash(exact);
  let previousSha256 = subjectSha256;
  let at = exact.startedAt;
  let interlock: unknown;
  for (const body of ordered(value)) {
    if (body.subjectSha256 !== subjectSha256 || body.previousSha256 !== previousSha256 || body.observedAt < at || body.observedAt > completedAt
      || !checkReport(body.kind, body.report, exact.candidate, previousSha256, interlock, body.observedAt)) return false;
    if (body.kind === 'haInterlock') interlock = body.report;
    previousSha256 = prodKitRecordHash(body);
    at = body.observedAt;
  }
  return true;
};

export const verifyV7RehearsalManifest = (wire: Uint8Array, expected: unknown): Result<z.infer<typeof manifestSchema>, 'invalid evidence'> => {
  try {
    const pins = z.strictObject({ subject, manifestSha256: sha, now: time }).parse(expected);
    const parsed = parseV7Canonical(manifestSchema, wire, limit);
    if (!parsed.ok || prodKitHash(wire) !== pins.manifestSha256 || !isDeepStrictEqual(parsed.value.subject, pins.subject)
      || !validManifest(parsed.value, pins.now)) return err('invalid evidence');
    return ok(parsed.value);
  } catch {
    return err('invalid evidence');
  }
};

export const runV7ExactRehearsal = async (input: unknown, ports: RehearsalPorts): Promise<Result<{
  manifest: Uint8Array; manifestSha256: string;
}, Failure>> => {
  let current: Failure['step'] = 'preflight';
  try {
    const { subject: exact, trust } = plan.parse(input);
    const started = time.parse(ports.now());
    if (started < exact.startedAt || started - exact.startedAt > windowMs || Boolean(ports.staging) !== Boolean(trust.staging)
      || Boolean(ports.hardware) !== Boolean(trust.hardware)) return err({ step: current, containment: 'not needed' });
    const subjectSha256 = prodKitRecordHash(exact);
    const local = [];
    let staged: ReturnType<typeof authenticate> | 'not qualified' = 'not qualified';
    let hardware: ReturnType<typeof authenticate> | 'not qualified' = 'not qualified';
    let previousSha256 = subjectSha256;
    let at = exact.startedAt;
    let clock = started;
    let interlock: Interlock | undefined;
    const observe = async (kind: Step, read: (challenge: Challenge, before: number) => Promise<Uint8Array>, pin: string) => {
      current = kind;
      const before = time.parse(ports.now());
      if (before < clock || before - exact.startedAt > windowMs) throw new Error('Rehearsal clock refused');
      const challenge = Object.freeze({ subjectSha256, previousSha256 });
      const body = authenticate(await read(challenge, before), kind, pin);
      const now = time.parse(ports.now());
      if (now < before || now - exact.startedAt > windowMs || body.subjectSha256 !== subjectSha256 || body.previousSha256 !== previousSha256
        || body.observedAt < at || body.observedAt > now || !checkReport(kind, body.report, exact.candidate, previousSha256, interlock, now)) {
        throw new Error('Rehearsal observation does not match');
      }
      if (kind === 'haInterlock') interlock = Object.freeze(reports.haInterlock.parse(body.report));
      at = body.observedAt;
      clock = now;
      previousSha256 = prodKitRecordHash(body);
      return body;
    };
    for (const kind of localSteps) {
      if (kind === 'firstRead') {
        const approval = interlock;
        local.push(await observe(kind, (challenge, before) => {
          if (!approval || before >= approval.expiresAt) throw new Error('Rehearsal interlock expired');
          return ports.firstRead(challenge, approval);
        }, trust.local));
      } else {
        local.push(await observe(kind, ports[kind], kind === 'haInterlock' ? trust.haOwner : trust.local));
      }
    }
    if (ports.staging && trust.staging) staged = await observe('staging', ports.staging, trust.staging);
    if (ports.hardware && trust.hardware) hardware = await observe('hardware', ports.hardware, trust.hardware);
    current = 'manifest';
    const manifest = v7CanonicalBytes(manifestSchema.parse({ format: 1, subject: exact, completedAt: clock,
      synthetic: { scope: 'synthetic/preflight', observations: local }, staging: staged, hardware }));
    const manifestSha256 = prodKitHash(manifest);
    if (!verifyV7RehearsalManifest(manifest, { subject: exact, manifestSha256, now: clock }).ok) throw new Error('Invalid rehearsal manifest');
    return ok({ manifest, manifestSha256 });
  } catch {
    if (current === 'preflight') return err({ step: current, containment: 'not needed' });
    return err({ step: current, containment: await confirmContainment(ports) });
  }
};
