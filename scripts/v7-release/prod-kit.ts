import { createHash, createPublicKey, verify } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';

import { z } from 'zod';

import { v7ObjectIdSchema, v7ObjectLimits } from '#core/contract/v7-relay.ts';
import { v7CompiledHaRead, v7HaFixturePeerIdentitySchema, v7StatusProjectionSchema } from '#core/contract/v7-scoped-read.ts';
import { parseV7Wire, v7Base64url, v7CanonicalBytes, v7MaxWireBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import { uuidSchema } from '#core/domain/primitives.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { verifyV7OffNodeCopy } from '../v7-off-node-reopen.ts';
import { v7ExportEvidence, v7OffNodeLocator } from '../v7-off-node-repository.ts';
import type { verifyAndInstallV7Release } from './installer.ts';
import { prodKitHash, prodKitImageId, prodKitRecordHash, prodKitRenderInput, prodKitSha256, prodKitTarget, verifyV7ProdKitRender } from './prod-kit-render.ts';

export const prodKitCommand = z.enum([
  'preflight', 'bootstrap', 'promote-synthetic', 'drill-plane', 'drill-custody', 'promote-empty', 'enroll-first-provider', 'rollback', 'status',
]);
const messages = {
  preflight: 'PREFLIGHT OK', bootstrap: 'BOOTSTRAP OK', 'promote-synthetic': 'PROMOTION OK', 'drill-plane': 'PLANE DRILL OK',
  'drill-custody': 'CUSTODY DRILL OK', 'promote-empty': 'REAL PLANE EMPTY OK', 'enroll-first-provider': 'FIRST READ OK',
  rollback: 'ROLLBACK OK', status: 'STATUS OK',
} as const;
const gitSha = z.string().regex(/^[\da-f]{40}$/u);
const time = z.int().positive().max(253_402_300_799_999);
const hour = 3_600_000;
const phase = z.enum(['synthetic', 'empty']);
const spki = v7Base64url(91);
const wirePin = v7Base64url(1, v7MaxWireBytes);
const renderPins = z.strictObject({
  renderSha256: prodKitSha256, inventorySha256: prodKitSha256, bootstrapSha256: prodKitSha256, templateSha256: prodKitSha256,
  rendererSha256: prodKitSha256,
});
const z14Receipt = z.strictObject({ state: z.literal('accepted'), counter: z.int().positive(), packageSha256: prodKitSha256, manifestSha256: prodKitSha256 });
type Z14Outcome = Awaited<ReturnType<typeof verifyAndInstallV7Release>>;
const installerReceipt = (value: Z14Outcome) => z14Receipt.parse(value);
const roleReceipt = z.strictObject({ receipt: z14Receipt, runningSha256: prodKitSha256, checkpointSha256: prodKitSha256 });
const roles = z.strictObject({
  signer: roleReceipt, executor: roleReceipt,
  requester: z.strictObject({ profile: z.literal('attended-requester'), artifactSha256: prodKitSha256, admissionSha256: prodKitSha256 }),
});
const git = z.strictObject({
  repository: z.literal('ssh://git@git.example.invalid/owner/ztab-v7-promotions'), path: z.literal('./approved/v7'),
  hostKeySha256: prodKitSha256, principal: z.literal('ztab-v7-rehearsal-git-reader'),
});
const capability = z.strictObject({
  gitReadOnly: z.literal(true), restrictedPsa: z.literal(true), cniPolicy: z.literal(true), nodeMetadataBlocked: z.literal(true),
  inventoryAdmission: z.literal(true), workloadApiToken: z.literal(false), secretAccess: z.literal(false), podExec: z.literal(false),
  rbacWrite: z.literal(false), clusterWrite: z.literal(false), retainedPvcDelete: z.literal(false), prune: z.literal(false),
  backupPrincipal: z.literal('ztab-v7-off-node-shipper'), storageCidr: z.literal('192.0.2.17/32'), archiveOnlyMount: z.literal(true),
  legacy: z.literal(false), google: z.literal(false), fleet: z.literal(false),
});
const coordinates = z.strictObject({
  sourceSha: gitSha, promotionSha: gitSha, ...renderPins.pick({ renderSha256: true, inventorySha256: true }).shape,
  plane: prodKitRenderInput.shape.plane, backup: prodKitRenderInput.shape.backup,
});
const manifest = z.strictObject({
  publisher: z.literal('ztab-v7-rehearsal-publisher'), scope: z.literal('REHEARSAL'), platform: z.literal('linux/amd64'),
  kitSha256: prodKitSha256, phase, sequence: z.int().positive(), predecessor: prodKitSha256,
  coordinates, render: renderPins, input: prodKitRenderInput, git, roles,
  evidence: z.strictObject({ plane: uuidSchema, custody: uuidSchema, empty: uuidSchema, backup: uuidSchema, ha: uuidSchema, status: uuidSchema }),
});
const approval = z.strictObject({
  command: prodKitCommand, manifestSha256: prodKitSha256, currentSha256: prodKitSha256, notBefore: time, expiresAt: time,
});
const genesis = z.strictObject({ state: z.literal('genesis'), target: prodKitTarget, phase, sequence: z.literal(0) });
const tracked = {
  target: prodKitTarget, phase, sequence: z.int().positive(), manifestSha256: prodKitSha256,
  predecessor: prodKitSha256, coordinates,
};
const pending = z.strictObject({ state: z.literal('pending'), ...tracked });
const accepted = z.strictObject({ state: z.literal('accepted'), ...tracked });
const journal = z.discriminatedUnion('state', [genesis, pending, accepted]);
const kitPins = z.strictObject({
  scope: z.literal('REHEARSAL'), target: prodKitTarget, phase, publisherSpki: spki, ownerSpki: spki, journalSpki: spki,
  haOwnerSpki: spki, executorSpki: spki, kitSha256: prodKitSha256, manifestSha256: prodKitSha256,
  approvalSha256: prodKitSha256, render: renderPins, git, roles, haPeer: v7HaFixturePeerIdentitySchema, evidenceSha256: prodKitSha256.nullable(),
});
const pkg = z.strictObject({ manifest: wirePin, approval: wirePin });
const copies = z.strictObject({ latest: wirePin, ownerCopy: wirePin });
const transition = z.strictObject({ pending: wirePin, accepted: wirePin });
const imageIds = z.strictObject({ plane: prodKitImageId, 'prepare-data': prodKitImageId, backup: prodKitImageId });
const https = z.strictObject({ host: prodKitTarget.shape.host, tls: z.literal('TLSv1.3'), verified: z.literal(true), httpApiForwarded: z.literal(false),
  status: z.literal(200), format: z.literal(7),
});
const staged = {
  target: prodKitTarget, ready: z.literal(true), sourceRevision: gitSha, appliedRevision: gitSha, renderSha256: prodKitSha256,
  inventorySha256: prodKitSha256, imageIds, https,
};
const live = z.discriminatedUnion('state', [
  z.strictObject({ state: z.literal('unused'), target: prodKitTarget }),
  z.strictObject({ state: z.literal('suspended'), target: prodKitTarget, bootstrapSha256: prodKitSha256, freshVolume: z.literal(true) }),
  z.strictObject({ state: z.literal('ready'), ...staged }),
  z.strictObject({ state: z.literal('contained'), target: prodKitTarget, ingressClosed: z.literal(true), reconciliationSuspended: z.literal(true) }),
]);
const seat = z.strictObject({
  scope: z.literal('REHEARSAL'), target: prodKitTarget, git, capability,
  capacity: z.strictObject({ ramAvailableMiB: z.int().nonnegative(), diskFreeBytes: z.int().nonnegative(),
    appWorkingSetMiB: z.int().nonnegative(), appRequestsMiB: z.int().positive() }),
  roles,
});
const provenance = z.strictObject({
  platform: manifest.shape.platform, coordinates, git, sourceSignatureVerified: z.literal(true), artifactAttestationsVerified: z.literal(true),
});
const snapshotInventory = z.array(z.strictObject({
  id: v7ObjectIdSchema, bytes: z.int().positive().max(v7ObjectLimits.objectBytes), sha256: prodKitSha256,
})).max(v7ObjectLimits.count).refine(items => new Set(items.map(item => item.id)).size === items.length);
const snapshot = z.strictObject({
  evidence: v7ExportEvidence, locator: v7OffNodeLocator, inventory: snapshotInventory,
  archiveSignerSpki: spki, baseline: coordinates,
});
const proofScope = { target: prodKitTarget, coordinates, evidenceId: uuidSchema, observedAt: time };
const planeProof = z.strictObject({ ...proofScope, kind: z.literal('plane'), snapshot, signedSupersededRefused: z.literal(true),
  noReplay: z.literal(true), readyHostRestoreMs: z.int().positive().lt(30 * 60_000), serviceRecoveryMs: z.int().positive(),
}).refine(value => value.readyHostRestoreMs <= value.serviceRecoveryMs);
const custodyProof = z.strictObject({ ...proofScope, kind: z.literal('custody'), roles, isolatedRecovery: z.literal(true),
  rejectedUnpinnedUpdate: z.literal(true), rejectedCloudOnly: z.literal(true), oldExecutorFenced: z.literal(true),
  pendingInvalidated: z.literal(true), expiryObserved: z.literal(true),
});
const syntheticProof = z.strictObject({ head: copies, planeDrillSha256: prodKitSha256, custodyDrillSha256: prodKitSha256 });
const emptyAuthority = z.strictObject({ ...proofScope, roles, envelopes: z.literal(0), jobs: z.literal(0), fresh: z.literal(true), providers: z.literal(0) });
const emptyProof = z.strictObject({ ...proofScope, kind: z.literal('empty'),
  synthetic: syntheticProof,
  release: z.strictObject({ ...proofScope, imageIds, tlsVersion: z.literal('TLSv1.3') }),
  authority: emptyAuthority,
  backup: z.strictObject({ ...proofScope, snapshot }),
});
const localRead = z.strictObject({ ...proofScope, command: z.literal('enroll-first-provider'), readId: uuidSchema,
  peer: v7HaFixturePeerIdentitySchema, profile: z.literal('ha.rest.status.v1'), selector: z.strictObject({
    operation: z.literal(v7CompiledHaRead.operation), method: z.literal(v7CompiledHaRead.method), path: z.literal(v7CompiledHaRead.path),
    projection: z.literal(v7CompiledHaRead.projection), calls: z.literal(1), mode: z.literal('attended'),
  }), expiresAt: time,
});
const readReceipt = z.strictObject({ readSha256: prodKitSha256, completedAt: time, result: v7StatusProjectionSchema });
const haProof = z.strictObject({ ...proofScope, kind: z.literal('ha'), currentEmptySha256: prodKitSha256, empty: emptyProof,
  exactRead: wirePin, receipt: wirePin, peer: v7HaFixturePeerIdentitySchema,
});
const executorStatus = z.strictObject({ ...proofScope, leaseDeadline: time, executorCheckpointSha256: prodKitSha256 });
const statusProof = z.strictObject({ ...proofScope, kind: z.literal('status'), snapshot, restoreAt: time,
  restoreInventorySha256: prodKitSha256, executorStatus: wirePin,
});
const rollbackProof = z.strictObject({ ...proofScope, kind: z.literal('rollback'), baseline: wirePin, lastAccepted: wirePin,
  storeFormatCompatible: z.boolean(), snapshot, strategy: z.enum(['compatible-forward', 'fresh-volume']),
});
const evidence = z.discriminatedUnion('kind', [planeProof, custodyProof, emptyProof, haProof, statusProof, rollbackProof]);
const restored = z.strictObject({
  context: v7ExportEvidence.unwrap().shape.context, archiveSha256: prodKitSha256, inventory: snapshotInventory,
  freshVolume: z.literal(true), ingressDisabled: z.literal(true), jobs: z.literal(0),
});

const signed = <T>(kind: string, schema: z.ZodType<T>) => z.strictObject({
  format: z.literal(7), kind: z.literal(kind), body: schema, signature: v7Base64url(64),
});
const decode = (value: string) => Buffer.from(value, 'base64url');
const equal = isDeepStrictEqual;
const stop = () => { throw new Error('Unconfirmed owner kit rehearsal'); };
const refuse = () => { throw new Refusal(); };
class Refusal extends Error {}

const authenticate = <T>(kind: string, schema: z.ZodType<T>, encoded: string, keyPin: string): T => {
  const parsed = parseV7Wire(signed(kind, schema), decode(encoded));
  if (!parsed.ok) throw new Refusal();
  const { body, signature } = parsed.value;
  const der = decode(keyPin);
  const key = createPublicKey({ key: der, type: 'spki', format: 'der' });
  if (key.export({ format: 'jwk' }).crv !== 'P-256' || !key.export({ format: 'der', type: 'spki' }).equals(der)
    || !verify('sha256', v7CanonicalBytes([v7Protocol, kind, body]), { key, dsaEncoding: 'ieee-p1363' }, decode(signature))) throw new Refusal();
  return body;
};

type Manifest = z.infer<typeof manifest>;
type Snapshot = z.infer<typeof snapshot>;
type Target = z.infer<typeof prodKitTarget>;
type Journal = z.infer<typeof journal>;
type Tracked = z.infer<typeof pending> | z.infer<typeof accepted>;
type Command = z.infer<typeof prodKitCommand>;
type Evidence = z.infer<typeof evidence>;
type Pins = z.infer<typeof kitPins>;
type Live = z.infer<typeof live>;
type Failure = 'refused' | 'stopped';
type Success = { mode: 'REHEARSAL'; status: (typeof messages)[Command]; sequence: number };
type Outcome = Result<Success, Failure>;
type Guard = {
  readAuthenticatedLatest: () => Promise<unknown>;
  readOffNodeOwnerCopy: () => Promise<unknown>;
  compareAndWriteDurably: (expected: string, next: string) => Promise<boolean>;
};
export type V7ProdKitPorts = {
  now: () => number;
  withExclusive: (target: Target, run: (guard: Guard) => Promise<Outcome>) => Promise<Outcome>;
  observeSeat: () => Promise<unknown>;
  checkoutExact: (revision: string) => Promise<Uint8Array>;
  observeProvenance: () => Promise<unknown>;
  observeWorkload: () => Promise<unknown>;
  readTransition: () => Promise<unknown>;
  readEvidence: () => Promise<unknown>;
  readSyntheticPrerequisites: () => Promise<unknown>;
  observeEmptyAuthority: () => Promise<unknown>;
  bootstrapSuspended: (bootstrapSha256: string) => Promise<void>;
  reconcileExact: (request: { target: Target; coordinates: Manifest['coordinates']; bytes: Uint8Array }) => Promise<void>;
  contain: () => Promise<void>;
  verifySnapshot: (snapshot: Snapshot) => Promise<unknown>;
  restoreIsolated: (snapshot: Snapshot) => Promise<unknown>;
  activateRestored: (request: { target: Target; coordinates: Manifest['coordinates']; bytes: Uint8Array }) => Promise<void>;
};

export const composeV7ProdKitBackup = (dependencies: {
  readCapability: unknown; recipientPin: string; outerKey: Parameters<typeof verifyV7OffNodeCopy>[0]['outerKey']; now: () => number;
  importIsolated: (archive: Uint8Array, input: {
    context: Snapshot['evidence']['context']; archiveSignerSpki: string; archiveSha256: string; inventory: Snapshot['inventory'];
  }) => Promise<unknown>;
}): Pick<V7ProdKitPorts, 'verifySnapshot' | 'restoreIsolated'> => {
  const retrieve = async (input: Snapshot) => {
    const expected = snapshot.parse(input);
    const { archive, receipt } = await verifyV7OffNodeCopy({
      ownerEvidence: expected.evidence, ownerLocator: expected.locator, now: dependencies.now(),
      readCapability: dependencies.readCapability, recipientPin: dependencies.recipientPin, outerKey: dependencies.outerKey,
    }, () => Promise.resolve());
    return { archive, receipt, expected };
  };
  return {
    verifySnapshot: async input => (await retrieve(input)).receipt,
    restoreIsolated: async input => {
      const { archive, expected: { evidence: { context, archiveSha256 }, archiveSignerSpki, inventory } } = await retrieve(input);
      return dependencies.importIsolated(archive, { context, archiveSha256, archiveSignerSpki, inventory });
    },
  };
};

const bindCandidate = (pins: Pins, command: Command, raw: unknown, now: number) => {
  const bytes = pkg.parse(raw);
  if (prodKitHash(decode(bytes.manifest)) !== pins.manifestSha256 || prodKitHash(decode(bytes.approval)) !== pins.approvalSha256) throw new Refusal();
  const kit = authenticate('prod-kit', manifest, bytes.manifest, pins.publisherSpki);
  const pin = authenticate('prod-kit-approval', approval, bytes.approval, pins.ownerSpki);
  if (new Set([pins.publisherSpki, pins.ownerSpki, pins.journalSpki, pins.haOwnerSpki, pins.executorSpki]).size !== 5
    || pin.command !== command || pin.manifestSha256 !== pins.manifestSha256 || pin.notBefore > now || now >= pin.expiresAt
    || pin.expiresAt - pin.notBefore > hour || !equal(kit.input.target, pins.target) || kit.phase !== pins.phase
    || kit.kitSha256 !== pins.kitSha256 || !equal(kit.git, pins.git) || !equal(kit.roles, pins.roles)
    || !equal(kit.render, pins.render) || kit.coordinates.renderSha256 !== kit.render.renderSha256
    || kit.coordinates.inventorySha256 !== kit.render.inventorySha256 || kit.coordinates.plane !== kit.input.plane
    || kit.coordinates.backup !== kit.input.backup) throw new Refusal();
  return { kit, pin };
};
const readRecord = (value: unknown, pins: Pins) => {
  const encoded = wirePin.parse(value);
  return { encoded, sha256: prodKitHash(decode(encoded)), body: authenticate('prod-kit-journal', journal, encoded, pins.journalSpki) };
};
const currentRecord = async (guard: Guard, pins: Pins) => {
  try {
    const latest = await guard.readAuthenticatedLatest();
    const ownerCopy = await guard.readOffNodeOwnerCopy();
    if (!equal(latest, ownerCopy)) return stop();
    const record = readRecord(latest, pins);
    if (!equal(record.body.target, pins.target) || record.body.phase !== pins.phase) return stop();
    return record;
  } catch { return stop(); }
};
const candidateRecord = (kit: Manifest, pins: Pins, state: Tracked['state']): Tracked => ({
  state, target: pins.target, phase: kit.phase, sequence: kit.sequence, manifestSha256: pins.manifestSha256,
  predecessor: kit.predecessor, coordinates: kit.coordinates,
});
const isAccepted = (record: Journal, kit: Manifest, pins: Pins) => equal(record, candidateRecord(kit, pins, 'accepted'));
const isNext = (current: Awaited<ReturnType<typeof currentRecord>>, kit: Manifest) =>
  current.body.sequence + 1 === kit.sequence && current.sha256 === kit.predecessor;
const matchingLive = (observation: Live, target: Target, release: Manifest['coordinates']) => observation.state === 'ready'
  && equal(observation.target, target) && observation.sourceRevision === release.promotionSha && observation.appliedRevision === release.promotionSha
  && observation.renderSha256 === release.renderSha256 && observation.inventorySha256 === release.inventorySha256
  && observation.imageIds.plane === release.plane.split('@')[1] && observation.imageIds['prepare-data'] === observation.imageIds.plane
  && observation.imageIds.backup === release.backup.split('@')[1] && observation.https.host === target.host;
const observeWorkload = async (ports: V7ProdKitPorts, target: Target) => {
  const observation = live.parse(await ports.observeWorkload());
  if (!equal(observation.target, target)) return refuse();
  return observation;
};
const readProof = async (ports: V7ProdKitPorts, pins: Pins, kit: Manifest, kind: Evidence['kind'], now: number) => {
  const raw = await ports.readEvidence();
  if (!(raw instanceof Uint8Array)) return refuse();
  if (raw.byteLength > v7MaxWireBytes || prodKitHash(raw) !== pins.evidenceSha256) return refuse();
  const parsed = parseV7Wire(evidence, raw);
  if (!parsed.ok) return refuse();
  const proof = parsed.value;
  const id = kind === 'rollback' ? kit.evidence.backup : kit.evidence[kind];
  if (proof.kind !== kind || proof.evidenceId !== id || !equal(proof.target, pins.target) || !equal(proof.coordinates, kit.coordinates)
    || proof.observedAt > now || now - proof.observedAt > hour) return refuse();
  return proof;
};
const checkScope = (inner: Pick<z.infer<typeof emptyProof>, 'target' | 'coordinates' | 'evidenceId' | 'observedAt'>,
  kit: Manifest, now: number, evidenceId: string) =>
  equal(inner.target, kit.input.target) && equal(inner.coordinates, kit.coordinates) && inner.evidenceId === evidenceId
  && inner.observedAt <= now && now - inner.observedAt <= hour;
const checkSnapshot = (backup: Snapshot, kit: Manifest, now: number, baseline: Manifest['coordinates']) => {
  const { target, signerSpki } = kit.input;
  const { evidence: { context, namespace, archivedAt }, locator } = backup;
  if (namespace !== target.namespace || context.origin !== `https://${target.host}` || context.tenantId !== target.tenantId
    || context.signerKid !== createHash('sha256').update(decode(signerSpki)).digest('base64url') || context.sourceSha !== baseline.sourceSha
    || !equal(backup.baseline, baseline) || new URL(locator.repository.origin).hostname !== 'storage.example.invalid' || archivedAt > now
    || now - archivedAt > 8 * hour || locator.object !== `${backup.evidence.snapshotId}-${backup.evidence.archiveSha256}`) return refuse();
};
const observeSnapshot = async (ports: V7ProdKitPorts, backup: Snapshot, now: number) => {
  const exact = z.strictObject({ locator: v7OffNodeLocator, evidence: v7ExportEvidence, verifiedAt: time }).parse(await ports.verifySnapshot(backup));
  if (!equal(exact.locator, backup.locator) || !equal(exact.evidence, backup.evidence) || exact.verifiedAt < now
    || exact.verifiedAt > time.parse(ports.now()) || exact.verifiedAt - backup.evidence.archivedAt > 8 * hour) return stop();
};
const checkEmpty = async (proof: z.infer<typeof emptyProof>, kit: Manifest, pins: Pins, ports: V7ProdKitPorts, now: number) => {
  const independent = syntheticProof.parse(await ports.readSyntheticPrerequisites());
  if (!equal(independent, proof.synthetic)) return refuse();
  const latest = independent.head;
  const synthetic = readRecord(latest.latest, pins);
  if (latest.latest !== latest.ownerCopy || synthetic.body.state !== 'accepted' || synthetic.body.phase !== 'synthetic'
    || (['host', 'namespace', 'tenantId', 'storeId'] as const).some(key => synthetic.body.target[key] === pins.target[key])
    || proof.synthetic.planeDrillSha256 === proof.synthetic.custodyDrillSha256
    || !checkScope(proof.release, kit, now, kit.evidence.empty) || !checkScope(proof.authority, kit, now, kit.evidence.empty)
    || !checkScope(proof.backup, kit, now, kit.evidence.backup) || !equal(proof.authority.roles, pins.roles)
    || proof.backup.snapshot.inventory.length !== 0 || !equal(proof.release.imageIds, expectedImages(kit))) return refuse();
  checkSnapshot(proof.backup.snapshot, kit, now, kit.coordinates);
  await observeSnapshot(ports, proof.backup.snapshot, now);
};
const confirmEmptyAuthority = async (ports: V7ProdKitPorts, expected: z.infer<typeof emptyAuthority>) => {
  if (!equal(emptyAuthority.parse(await ports.observeEmptyAuthority()), expected)) return stop();
};
const expectedImages = (kit: Manifest) => ({
  plane: kit.input.plane.split('@')[1], 'prepare-data': kit.input.plane.split('@')[1], backup: kit.input.backup.split('@')[1],
});
const checkRestored = async (ports: V7ProdKitPorts, backup: Snapshot) => {
  const actual = restored.parse(await ports.restoreIsolated(backup));
  if (!equal(actual.context, backup.evidence.context) || actual.archiveSha256 !== backup.evidence.archiveSha256
    || !equal(actual.inventory, backup.inventory)) return stop();
};
const checkHa = async (proof: z.infer<typeof haProof>, kit: Manifest, pins: Pins, ports: V7ProdKitPorts, now: number) => {
  if (prodKitRecordHash(proof.empty) !== proof.currentEmptySha256 || !checkScope(proof.empty, kit, now, kit.evidence.empty)) return refuse();
  const read = authenticate('prod-kit-local-ha-read', localRead, proof.exactRead, pins.haOwnerSpki);
  const receipt = authenticate('prod-kit-ha-receipt', readReceipt, proof.receipt, pins.executorSpki);
  if (!checkScope(read, kit, now, kit.evidence.ha) || !equal(read.peer, proof.peer) || !equal(proof.peer, pins.haPeer) || read.expiresAt - read.observedAt > 60_000
    || now >= read.expiresAt || receipt.completedAt < read.observedAt || receipt.completedAt > now
    || receipt.readSha256 !== prodKitHash(decode(proof.exactRead))) return refuse();
  await checkEmpty(proof.empty, kit, pins, ports, now);
  await confirmEmptyAuthority(ports, proof.empty.authority);
};
const reread = async (guard: Guard, pins: Pins, expected: string) => {
  if ((await currentRecord(guard, pins)).encoded !== expected) return stop();
};
const persist = async (guard: Guard, pins: Pins, expected: string, next: string) => {
  if (!await guard.compareAndWriteDurably(expected, next)) return stop();
  await reread(guard, pins, next);
};
const checkedTransition = async (ports: V7ProdKitPorts, kit: Manifest, pins: Pins) => {
  const next = transition.parse(await ports.readTransition());
  if (!equal(readRecord(next.pending, pins).body, candidateRecord(kit, pins, 'pending'))
    || !equal(readRecord(next.accepted, pins).body, candidateRecord(kit, pins, 'accepted'))) return refuse();
  return next;
};

const promote = async (guard: Guard, current: Awaited<ReturnType<typeof currentRecord>>, observed: Live,
  kit: Manifest, pins: Pins, ports: V7ProdKitPorts, bytes: Uint8Array, empty: z.infer<typeof emptyProof> | undefined, now: number, expiresAt: number) => {
  if (current.body.state === 'genesis' ? observed.state !== 'suspended' || observed.bootstrapSha256 !== pins.render.bootstrapSha256
    : current.body.state !== 'accepted' || !matchingLive(observed, pins.target, current.body.coordinates)) return stop();
  const next = await checkedTransition(ports, kit, pins);
  await reread(guard, pins, current.encoded);
  confirmClock(ports, now, expiresAt);
  await persist(guard, pins, current.encoded, next.pending);
  try {
    confirmClock(ports, now, expiresAt);
    await ports.reconcileExact({ target: pins.target, coordinates: kit.coordinates, bytes: Buffer.from(bytes) });
    const applied = await observeWorkload(ports, pins.target);
    if (!matchingLive(applied, pins.target, kit.coordinates)) return stop();
    if (empty) {
      await confirmEmptyAuthority(ports, empty.authority);
      await observeSnapshot(ports, empty.backup.snapshot, now);
    }
    await reread(guard, pins, next.pending);
    await persist(guard, pins, next.pending, next.accepted);
  } catch {
    await ports.contain();
    return stop();
  }
};
const rollback = async (guard: Guard, current: Awaited<ReturnType<typeof currentRecord>>, kit: Manifest, pins: Pins,
  ports: V7ProdKitPorts, bytes: Uint8Array, now: number, expiresAt: number) => {
  const proof = await readProof(ports, pins, kit, 'rollback', now);
  if (proof.kind !== 'rollback' || current.body.state === 'genesis') return refuse();
  const baseline = readRecord(proof.baseline, pins).body;
  const last = readRecord(proof.lastAccepted, pins);
  if (baseline.state !== 'accepted' || last.body.state !== 'accepted' || !equal(baseline.target, pins.target)
    || !equal(last.body.target, pins.target) || baseline.phase !== kit.phase || last.body.phase !== kit.phase
    || baseline.sequence > last.body.sequence || (baseline.sequence === last.body.sequence && proof.baseline !== proof.lastAccepted)
    || (current.body.state === 'accepted' && last.encoded !== current.encoded)
    || (current.body.state === 'pending' && (last.sha256 !== current.body.predecessor || last.body.sequence + 1 !== current.body.sequence
      || proof.strategy !== 'fresh-volume'))
    || (proof.strategy === 'compatible-forward' && !proof.storeFormatCompatible)
    || kit.coordinates.plane !== baseline.coordinates.plane || kit.coordinates.backup !== baseline.coordinates.backup
    || kit.coordinates.sourceSha !== baseline.coordinates.sourceSha) return refuse();
  checkSnapshot(proof.snapshot, kit, now, baseline.coordinates);
  await observeSnapshot(ports, proof.snapshot, now);
  const next = await checkedTransition(ports, kit, pins);
  await reread(guard, pins, current.encoded);
  confirmClock(ports, now, expiresAt);
  await ports.contain();
  if ((await observeWorkload(ports, pins.target)).state !== 'contained') return stop();
  await persist(guard, pins, current.encoded, next.pending);
  const request = { target: pins.target, coordinates: kit.coordinates, bytes: Buffer.from(bytes) };
  try {
    if (proof.strategy === 'fresh-volume') {
      await checkRestored(ports, proof.snapshot);
      if ((await observeWorkload(ports, pins.target)).state !== 'contained') return stop();
      await reread(guard, pins, next.pending);
      confirmClock(ports, now, expiresAt);
      await ports.activateRestored(request);
    } else {
      confirmClock(ports, now, expiresAt);
      await ports.reconcileExact(request);
    }
    if (!matchingLive(await observeWorkload(ports, pins.target), pins.target, kit.coordinates)) return stop();
    await reread(guard, pins, next.pending);
    await persist(guard, pins, next.pending, next.accepted);
  } catch {
    await ports.contain();
    return stop();
  }
};

const checkReadyCommand = async (command: Command, kit: Manifest, pins: Pins, ports: V7ProdKitPorts, now: number) => {
  if (command === 'drill-plane') {
    const proof = await readProof(ports, pins, kit, 'plane', now);
    if (proof.kind !== 'plane' || kit.phase !== 'synthetic') return refuse();
    checkSnapshot(proof.snapshot, kit, now, kit.coordinates);
    await observeSnapshot(ports, proof.snapshot, now);
    await checkRestored(ports, proof.snapshot);
  } else if (command === 'drill-custody') {
    const proof = await readProof(ports, pins, kit, 'custody', now);
    if (proof.kind !== 'custody' || kit.phase !== 'synthetic' || !equal(proof.roles, pins.roles)) return refuse();
  } else if (command === 'enroll-first-provider') {
    const proof = await readProof(ports, pins, kit, 'ha', now);
    if (proof.kind !== 'ha' || kit.phase !== 'empty') return refuse();
    await checkHa(proof, kit, pins, ports, now);
  } else if (command === 'status') {
    const proof = await readProof(ports, pins, kit, 'status', now);
    if (proof.kind !== 'status' || proof.restoreAt > now || now - proof.restoreAt > 90 * 24 * hour
      || proof.restoreInventorySha256 !== prodKitRecordHash(proof.snapshot.inventory)) return stop();
    const executor = authenticate('prod-kit-executor-status', executorStatus, proof.executorStatus, pins.executorSpki);
    if (!checkScope(executor, kit, now, kit.evidence.status) || executor.leaseDeadline <= now
      || executor.leaseDeadline - executor.observedAt > 24 * hour
      || executor.executorCheckpointSha256 !== pins.roles.executor.checkpointSha256) return stop();
    checkSnapshot(proof.snapshot, kit, now, kit.coordinates);
    await observeSnapshot(ports, proof.snapshot, now);
  }
};

const confirmClock = (ports: V7ProdKitPorts, floor: number, expiresAt: number) => {
  const checked = time.parse(ports.now());
  if (checked < floor || checked >= expiresAt) return refuse();
};

export const runV7ProdKit = async (input: { command: unknown; pins: unknown; approved: unknown; localKitSha256: string }, ports: V7ProdKitPorts): Promise<Outcome> => {
  try {
    const command = prodKitCommand.parse(input.command);
    const pins = kitPins.parse(input.pins);
    if (pins.kitSha256 !== input.localKitSha256) return err('refused');
    const now = time.parse(ports.now());
    const { kit, pin } = bindCandidate(pins, command, input.approved, now);
    return await ports.withExclusive(pins.target, async guard => {
      const current = await currentRecord(guard, pins);
      if (current.sha256 !== pin.currentSha256) return err('refused');
      if (current.body.state === 'pending' && command !== 'rollback') return err('stopped');
      const candidate = isAccepted(current.body, kit, pins);
      const next = isNext(current, kit);
      if (!candidate && !next) return err('refused');
      const modeOk = command === 'promote-synthetic' ? kit.phase === 'synthetic' : command !== 'promote-empty' || kit.phase === 'empty';
      if (!modeOk) return err('refused');
      const observedSeat = seat.parse(await ports.observeSeat());
      if (!equal(observedSeat.target, pins.target) || !equal(observedSeat.git, pins.git) || !equal(observedSeat.roles, pins.roles)
        || !equal(installerReceipt(observedSeat.roles.signer.receipt), pins.roles.signer.receipt)
        || !equal(installerReceipt(observedSeat.roles.executor.receipt), pins.roles.executor.receipt)) return err('refused');
      const observed = await observeWorkload(ports, pins.target);
      const checkedOut = await ports.checkoutExact(kit.coordinates.promotionSha);
      if (checkedOut.byteLength > v7MaxWireBytes) return err('refused');
      const bytes = Buffer.from(checkedOut);
      const render = verifyV7ProdKitRender(kit.input, bytes, pins.render);
      const limits = observedSeat.capacity;
      if (limits.appRequestsMiB !== render.requestsMiB || limits.appRequestsMiB > 768 || limits.appWorkingSetMiB > 640
        || limits.ramAvailableMiB < 4096 || limits.diskFreeBytes < 40_000_000_000) return err('stopped');
      const attested = provenance.parse(await ports.observeProvenance());
      if (!equal(attested.coordinates, kit.coordinates) || !equal(attested.git, pins.git)) return err('refused');
      await reread(guard, pins, current.encoded);
      confirmClock(ports, now, pin.expiresAt);
      if (command === 'preflight') {
        if (current.body.state === 'genesis'
          ? observed.state !== 'unused' && (observed.state !== 'suspended' || observed.bootstrapSha256 !== pins.render.bootstrapSha256)
          : !matchingLive(observed, pins.target, current.body.coordinates)) return err('stopped');
      } else if (command === 'bootstrap') {
        if (!next || current.body.state !== 'genesis' || observed.state !== 'unused') return err('refused');
        if (kit.phase === 'empty') {
          const proof = await readProof(ports, pins, kit, 'empty', now);
          if (proof.kind !== 'empty') return err('refused');
          await checkEmpty(proof, kit, pins, ports, now);
          await reread(guard, pins, current.encoded);
        }
        confirmClock(ports, now, pin.expiresAt);
        await ports.bootstrapSuspended(render.bootstrapSha256);
        const readBack = await observeWorkload(ports, pins.target);
        if (readBack.state !== 'suspended' || readBack.bootstrapSha256 !== render.bootstrapSha256) return err('stopped');
      } else if (command === 'promote-synthetic' || command === 'promote-empty') {
        if (candidate && command === 'promote-synthetic' && matchingLive(observed, pins.target, kit.coordinates)) {
          return ok({ mode: 'REHEARSAL', status: messages[command], sequence: kit.sequence });
        }
        if (!next || (command === 'promote-empty' && current.body.state !== 'genesis')) return err('refused');
        const proof = command === 'promote-empty' ? await readProof(ports, pins, kit, 'empty', now) : undefined;
        if (proof && proof.kind !== 'empty') return err('refused');
        if (proof) await checkEmpty(proof, kit, pins, ports, now);
        await promote(guard, current, observed, kit, pins, ports, bytes, proof, now, pin.expiresAt);
      } else if (command === 'rollback') {
        if (!next) return err('refused');
        await rollback(guard, current, kit, pins, ports, bytes, now, pin.expiresAt);
      } else {
        if (!candidate || !matchingLive(observed, pins.target, kit.coordinates)) return err('stopped');
        await checkReadyCommand(command, kit, pins, ports, now);
        if (!matchingLive(await observeWorkload(ports, pins.target), pins.target, kit.coordinates)) return err('stopped');
        await reread(guard, pins, current.encoded);
        confirmClock(ports, now, pin.expiresAt);
      }
      return ok({ mode: 'REHEARSAL', status: messages[command], sequence: kit.sequence });
    });
  } catch (error) {
    return err(error instanceof Refusal || error instanceof z.ZodError ? 'refused' : 'stopped');
  }
};

export const v7ProdKitFileLimit = v7MaxWireBytes;