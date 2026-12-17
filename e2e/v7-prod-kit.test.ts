import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign, X509Certificate, type KeyObject } from 'node:crypto';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parseAllDocuments } from 'yaml';
import { z } from 'zod';

import { exportV7CiphertextBackup } from '#adapters/v7-store/ciphertext-backup.ts';
import { openV7ObjectStore } from '#adapters/v7-store/database.ts';
import { restoreV7OffNodeArchive } from '#adapters/v7-store/off-node-restore.ts';
import { v7CompiledHaRead, v7FixtureAddress, v7HaFixturePeerName } from '#core/contract/v7-scoped-read.ts';
import { v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';

import { sealV7OffNodeArchive } from '../scripts/v7-off-node-repository.ts';
import { verifyAndInstallV7Release, type V7InstallerPorts } from '../scripts/v7-release/installer.ts';
import { localV7RehearsalKitSha256 } from '../scripts/v7-release/prod-kit-main.ts';
import { renderV7ProdKit, verifyV7ProdKitRender, prodKitHash, prodKitRecordHash } from '../scripts/v7-release/prod-kit-render.ts';
import { composeV7ProdKitBackup, prodKitCommand, runV7ProdKit, type V7ProdKitPorts } from '../scripts/v7-release/prod-kit.ts';
import { selfSignedCertificate } from './self-signed-certificate.ts';

const now = Date.parse('2026-12-11T12:00:00Z');
const key = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const publisher = key();
const owner = key();
const journal = key();
const haOwner = key();
const executor = key();
const other = key();
const archiveSigner = key();
const der = (k: KeyObject) => k.export({ format: 'der', type: 'spki' });
const spki = (k: KeyObject) => der(k).toString('base64url');
const keyId = (k: KeyObject) => createHash('sha256').update(der(k)).digest('base64url');
const signBytes = (bytes: Uint8Array, key: KeyObject) => sign('sha256', bytes, { key, dsaEncoding: 'ieee-p1363' });
const signed = (kind: string, body: unknown, key: KeyObject) => Buffer.from(v7CanonicalBytes({
  format: 7, kind, body, signature: signBytes(v7CanonicalBytes([v7Protocol, kind, body]), key).toString('base64url'),
})).toString('base64url');
const wireHash = (wire: string) => prodKitHash(Buffer.from(wire, 'base64url'));
const signedJournal = (body: unknown, key = journal.privateKey) => signed('prod-kit-journal', body, key);
const digest = (character: string) => character.repeat(64);
const nonce = () => randomBytes(32).toString('base64url');
const haPeer = { name: v7HaFixturePeerName, address: v7FixtureAddress, port: 49148, spki: nonce(), caSha256: nonce() };
const localKitSha256 = localV7RehearsalKitSha256();
const git = { repository: 'ssh://git@git.example.invalid/owner/ztab-v7-promotions', path: './approved/v7',
  hostKeySha256: digest('1'), principal: 'ztab-v7-rehearsal-git-reader' };
const capability = {
  gitReadOnly: true, restrictedPsa: true, cniPolicy: true, nodeMetadataBlocked: true, inventoryAdmission: true, workloadApiToken: false,
  secretAccess: false, podExec: false, rbacWrite: false, clusterWrite: false, retainedPvcDelete: false, prune: false,
  backupPrincipal: 'ztab-v7-off-node-shipper', storageCidr: '192.0.2.17/32', archiveOnlyMount: true, legacy: false, google: false, fleet: false,
};
const role = (role: string) => ({
  receipt: { state: 'accepted', counter: 1, packageSha256: prodKitHash(`${role}-package`), manifestSha256: prodKitHash(`${role}-manifest`) },
  runningSha256: prodKitHash(`${role}-running`), checkpointSha256: prodKitHash(`${role}-checkpoint`),
});
const roles = { signer: role('signer'), executor: role('executor'), requester: {
  profile: 'attended-requester', artifactSha256: digest('2'), admissionSha256: digest('3'),
} };
const targetFor = (name: string) => ({
  host: `${name}.example.invalid`, namespace: `ztab-v7-rehearsal-${name}`, tenantId: randomUUID(), storeId: randomUUID(),
  hostKeySha256: digest('4'), caSha256: digest('5'), principal: 'ztab-v7-rehearsal-owner' as const,
});
const inputFor = (target: ReturnType<typeof targetFor>, planeDigest = digest('6')) => ({
  target, plane: `registry.example.invalid/ztab/plane@sha256:${planeDigest}`, backup: `registry.example.invalid/ztab/backup@sha256:${digest('7')}`,
  signerSpki: spki(owner.publicKey), transport: {
    READER_SHA256: nonce(), WRITER_SHA256: nonce(), MAIL_AGENT_SHA256: nonce(), MAIL_OWNER_SHA256: nonce(), MAIL_EXECUTOR_SHA256: nonce(),
  },
});
const witness = (head: string) => ({ latest: head, ownerCopy: head });
const draft = (input = inputFor(targetFor('synthetic')), phase: 'synthetic' | 'empty' = 'synthetic', sequence = 1,
  predecessor = signedJournal({ state: 'genesis', target: input.target, phase, sequence: 0 }), sourceSha = 'a'.repeat(40), kitRoles = roles) => {
  const rendered = renderV7ProdKit(input);
  const { renderSha256, inventorySha256, bootstrapSha256, templateSha256, rendererSha256 } = rendered;
  const render = { renderSha256, inventorySha256, bootstrapSha256, templateSha256, rendererSha256 };
  const coordinates = { promotionSha: prodKitHash(`revision-${sequence}`).slice(0, 40), sourceSha, renderSha256, inventorySha256,
    plane: input.plane, backup: input.backup };
  const evidence = { plane: randomUUID(), custody: randomUUID(), empty: randomUUID(), backup: randomUUID(), ha: randomUUID(), status: randomUUID() };
  const body = { publisher: 'ztab-v7-rehearsal-publisher', scope: 'REHEARSAL', platform: 'linux/amd64', kitSha256: localKitSha256,
    sequence, phase, predecessor: wireHash(predecessor), coordinates, render, input, git, roles: kitRoles, evidence };
  const manifest = signed('prod-kit', body, publisher.privateKey);
  const manifestSha256 = wireHash(manifest);
  const tracked = { target: input.target, phase, sequence, predecessor: body.predecessor, coordinates, manifestSha256 };
  const transition = { pending: signedJournal({ ...tracked, state: 'pending' }), accepted: signedJournal({ ...tracked, state: 'accepted' }) };
  const scope = (evidenceId: string) => ({ target: input.target, coordinates, evidenceId, observedAt: now - 1000 });
  const approve = (command: string, options: { current?: string; evidence?: unknown; signer?: KeyObject } = {}) => {
    const approval = signed('prod-kit-approval', { command, manifestSha256, currentSha256: wireHash(options.current ?? predecessor),
      notBefore: now - 1000, expiresAt: now + 60_000 }, options.signer ?? owner.privateKey);
    const pins = { scope: 'REHEARSAL', target: input.target, phase, publisherSpki: spki(publisher.publicKey),
      ownerSpki: spki(owner.publicKey), journalSpki: spki(journal.publicKey), haOwnerSpki: spki(haOwner.publicKey), executorSpki: spki(executor.publicKey),
      kitSha256: localKitSha256, manifestSha256, approvalSha256: wireHash(approval), render, git, roles: kitRoles, haPeer,
      evidenceSha256: options.evidence === undefined ? null : prodKitRecordHash(options.evidence) };
    return { command, approved: { manifest, approval }, pins, localKitSha256 };
  };
  const ready = {
    state: 'ready', target: input.target, ready: true, sourceRevision: coordinates.promotionSha, appliedRevision: coordinates.promotionSha,
    renderSha256, inventorySha256, imageIds: rendered.imageIds,
    https: { host: input.target.host, tls: 'TLSv1.3', verified: true, httpApiForwarded: false, format: 7, status: 200 },
  };
  const seat = { scope: 'REHEARSAL', target: input.target, git, capability, roles: kitRoles,
    capacity: { ramAvailableMiB: 4096, diskFreeBytes: 40_000_000_000, appWorkingSetMiB: 640, appRequestsMiB: 480 } };
  const provenance = { platform: 'linux/amd64', coordinates, git, sourceSignatureVerified: true, artifactAttestationsVerified: true };
  const snapshotId = randomUUID();
  const snapshotEvidence = {
    namespace: input.target.namespace, context: { origin: `https://${input.target.host}`, tenantId: input.target.tenantId,
      signerKid: keyId(owner.publicKey), sourceSha }, snapshotId, archiveSha256: digest('8'), archiveBytes: 42, archivedAt: now - 2000,
  };
  const snapshot = {
    evidence: snapshotEvidence,
    locator: { repository: { origin: 'https://storage.example.invalid', prefix: '/backups' }, object: `${snapshotId}-${snapshotEvidence.archiveSha256}`,
      version: digest('9'), bytes: 42 },
    inventory: [], archiveSignerSpki: spki(archiveSigner.publicKey), baseline: coordinates,
  };
  const proofClock = { verifiedAt: now, locator: snapshot.locator, evidence: snapshot.evidence };
  const restored = { context: snapshot.evidence.context, archiveSha256: snapshot.evidence.archiveSha256, inventory: snapshot.inventory,
    freshVolume: true, ingressDisabled: true, jobs: 0 };
  return { input, rendered, render, coordinates, predecessor, transition, ready, seat, provenance, scope, evidence, approve, snapshot, proofClock,
    restored, unused: { state: 'unused', target: input.target }, suspended: { state: 'suspended', target: input.target, freshVolume: true, bootstrapSha256 } };
};
type Draft = ReturnType<typeof draft>;

const fixtureUnobserved = (): unknown => null;
const rig = (kit: Draft, head = kit.predecessor, initialLive: unknown = kit.unused) => {
  const changes: string[] = [];
  const state = { latest: head, copy: head, workload: initialLive, evidence: Buffer.alloc(0), after: kit.ready,
    wrongAck: false, loseCopy: false, snapshot: kit.proofClock, restored: kit.restored, synthetic: fixtureUnobserved(), authority: fixtureUnobserved() };
  const reconcile: V7ProdKitPorts['reconcileExact'] = request => {
    expect(state.latest).toBe(kit.transition.pending);
    expect(state.copy).toBe(kit.transition.pending);
    expect(prodKitHash(request.bytes)).toBe(kit.render.renderSha256);
    changes.push('apply');
    state.workload = state.after;
    return Promise.resolve();
  };
  const ports: V7ProdKitPorts = {
    now: () => now, observeSeat: () => Promise.resolve(kit.seat), observeProvenance: () => Promise.resolve(kit.provenance),
    observeWorkload: () => Promise.resolve(state.workload), checkoutExact: revision => {
      expect(revision).toBe(kit.coordinates.promotionSha);
      return Promise.resolve(Buffer.from(kit.rendered.yaml));
    },
    withExclusive: (_target, run) => run({
      readAuthenticatedLatest: () => Promise.resolve(state.latest), readOffNodeOwnerCopy: () => Promise.resolve(state.copy),
      compareAndWriteDurably: (old, next) => {
        expect(state.latest).toBe(old);
        expect(state.copy).toBe(old);
        changes.push(next === kit.transition.pending ? 'durable-pending' : 'durable-accepted');
        state.latest = next;
        if (!state.loseCopy) state.copy = next;
        return Promise.resolve(!state.wrongAck);
      },
    }),
    readTransition: () => Promise.resolve(kit.transition), readEvidence: () => Promise.resolve(state.evidence),
    readSyntheticPrerequisites: () => Promise.resolve(state.synthetic), observeEmptyAuthority: () => Promise.resolve(state.authority),
    bootstrapSuspended: hash => {
      expect(hash).toBe(kit.render.bootstrapSha256);
      changes.push('bootstrap');
      state.workload = kit.suspended;
      return Promise.resolve();
    },
    reconcileExact: reconcile, contain: () => {
      changes.push('contain');
      state.workload = { state: 'contained', target: kit.input.target, ingressClosed: true, reconciliationSuspended: true };
      return Promise.resolve();
    },
    verifySnapshot: () => Promise.resolve(state.snapshot),
    restoreIsolated: () => { changes.push('isolate'); return Promise.resolve(state.restored); },
    activateRestored: reconcile,
  };
  const run = (command: string, evidence?: unknown) => {
    state.evidence = Buffer.from(v7CanonicalBytes(evidence ?? null));
    return runV7ProdKit(kit.approve(command, { current: state.latest, evidence }), ports);
  };
  return { state, changes, ports, run };
};
const emptyEvidence = (kit: Draft, synthetic: string) => ({
  ...kit.scope(kit.evidence.empty), kind: 'empty',
  synthetic: { head: witness(synthetic), planeDrillSha256: digest('a'), custodyDrillSha256: digest('b') },
  release: { ...kit.scope(kit.evidence.empty), imageIds: kit.rendered.imageIds, tlsVersion: 'TLSv1.3' },
  authority: { ...kit.scope(kit.evidence.empty), envelopes: 0, jobs: 0, fresh: true, providers: 0, roles },
  backup: { ...kit.scope(kit.evidence.backup), snapshot: kit.snapshot },
});
const planeEvidence = (kit: Draft, snapshot = kit.snapshot) => ({
  ...kit.scope(kit.evidence.plane), kind: 'plane', snapshot, signedSupersededRefused: true, noReplay: true,
  readyHostRestoreMs: 1200, serviceRecoveryMs: 3400,
});
const custodyEvidence = (kit: Draft) => ({ ...kit.scope(kit.evidence.custody), kind: 'custody', roles, isolatedRecovery: true,
  rejectedUnpinnedUpdate: true, rejectedCloudOnly: true, oldExecutorFenced: true, pendingInvalidated: true, expiryObserved: true,
});
const statusEvidence = (kit: Draft, leaseDeadline = now + 1000, signer = executor.privateKey) => ({
  ...kit.scope(kit.evidence.status), kind: 'status', snapshot: kit.snapshot, restoreAt: now - 1000,
  restoreInventorySha256: prodKitRecordHash(kit.snapshot.inventory),
  executorStatus: signed('prod-kit-executor-status', { ...kit.scope(kit.evidence.status), leaseDeadline,
    executorCheckpointSha256: kit.seat.roles.executor.checkpointSha256 }, signer),
});
const okStatus = (status: string, sequence = 1) => ({ ok: true, value: { mode: 'REHEARSAL', status, sequence } });
const stopped = { ok: false, error: 'stopped' };
const refused = { ok: false, error: 'refused' };

const docs = (yaml: string) => parseAllDocuments(yaml).map(doc => {
  expect(doc.errors).toEqual([]);
  return z.json().parse(doc.toJS());
});
const withTree = async (test: (directory: string) => Promise<void>) => {
  const directory = await mkdtemp(join(tmpdir(), 'v7-prod-kit-'));
  try { await test(directory); } finally { await rm(directory, { recursive: true, force: true }); }
};

const installRole = async (stagingRoot: string, roleName: 'signer' | 'executor') => {
  const target = { os: 'linux', arch: 'x64', profile: 'pilot', abi: 'node24-v7', role: roleName } as const;
  const installationId = `ztab-kit-${roleName}`;
  const nativeSignerSha256 = prodKitHash('fixture-native-signer');
  const authority = { custodySha256: digest('b'), authoritySha256: digest('c') };
  const unused = { state: 'unused', ...authority } as const;
  const node = prodKitHash('fixture node');
  const executables = roleName === 'signer' ? { node, 'ztab-v7-owner.mjs': digest('d') }
    : { node, 'ztab-v7-device.mjs': digest('e'), 'ztab-v7-executor-step.mjs': digest('f') };
  const version = '2.0.0';
  const image = { state: 'running', target, version, executables, ...authority };
  const artifact = v7CanonicalBytes({ role: roleName, executables });
  const packageSha256 = prodKitHash(artifact);
  const body = { target, version, executables, counter: 1, packageBytes: artifact.byteLength, packageSha256, sourceSha: 'a'.repeat(40) };
  const envelope = (kind: string, identity: unknown, body: unknown, key: KeyObject) => v7CanonicalBytes({
    format: 7, kind, body, signature: signBytes(v7CanonicalBytes([v7Protocol, kind, identity, body]), key).toString('base64url'),
  });
  const manifest = envelope('native-release', target, body, publisher.privateKey);
  const approval = envelope('native-release-approval', installationId, {
    installationId, target, counter: 1, packageSha256, manifestSha256: prodKitHash(manifest),
  }, owner.privateKey);
  let current: unknown = { phase: 'unused', counter: 0, installationId, target, installation: unused };
  let running: unknown = unused;
  const port: V7InstallerPorts = {
    checkpoint: { withExclusive: (_id, run) => run({ readAuthenticatedLatest: () => Promise.resolve(witnessRecord()),
      compareAndWriteDurably: (prior, next) => {
        expect(prior).toEqual(current);
        current = next;
        return Promise.resolve(true);
      },
    }) },
    platform: {
      verifyNativePackage: (_target, checked) => {
        expect(prodKitHash(checked.readBytes())).toBe(packageSha256);
        return Promise.resolve({ target, version, packageId: `ztab-v7-${roleName}`, packageSha256, nativeSignerSha256, verification: 'linux-detached' });
      },
      observeInstallation: () => Promise.resolve(running),
      activateVerifiedPackage: () => { running = image; return Promise.resolve(); },
    },
  };
  const witnessRecord = () => ({ latest: current, ownerCopy: current });
  const receipt = await verifyAndInstallV7Release({ installationId, target, publisherSpki: spki(publisher.publicKey),
    ownerSpki: spki(owner.publicKey), nativeSignerSha256, stagingRoot }, { manifest, approval, package: artifact }, port);
  if (receipt.state !== 'accepted') throw new Error('Z14 fixture installation not accepted');
  return { receipt, runningSha256: prodKitRecordHash(running), checkpointSha256: prodKitRecordHash(current) };
};

describe('Z17R signed owner kit', () => {
  it('binds independently pinned live observations to actual Z14 signer and executor receipts', () => withTree(async directory => {
    const signerReceipt = await installRole(directory, 'signer');
    const executorReceipt = await installRole(directory, 'executor');
    const installed = { signer: signerReceipt, executor: executorReceipt, requester: roles.requester };
    const kit = draft(undefined, 'synthetic', 1, undefined, undefined, installed);
    const sandbox = rig(kit);
    expect(await sandbox.run('preflight')).toEqual(okStatus('PREFLIGHT OK'));
    expect(await runV7ProdKit(kit.approve('bootstrap'), { ...sandbox.ports,
      observeSeat: () => Promise.resolve({ ...kit.seat, roles: { ...installed, signer: executorReceipt } }),
    })).toEqual(refused);
    expect(await runV7ProdKit(kit.approve('bootstrap'), { ...sandbox.ports,
      observeSeat: () => Promise.resolve({ ...kit.seat, roles: { ...installed, signer: { ...signerReceipt, runningSha256: digest('f') } } }),
    })).toEqual(refused);
    expect(sandbox.changes).toEqual([]);
  }));

  it('renders deterministic positive inventories and refuses broadened or differently pinned inputs', () => {
    const kit = draft();
    expect(docs(kit.rendered.offlineTemplateYaml)).toHaveLength(kit.rendered.inventory.length);
    expect(kit.rendered.inventory.map(item => item.kind)).toEqual(['Service', 'PersistentVolumeClaim', 'Deployment', 'Ingress',
      'NetworkPolicy', 'NetworkPolicy', 'NetworkPolicy']);
    expect(kit.rendered.bootstrapYaml).toContain('enforce: restricted');
    expect(kit.rendered.bootstrapYaml).toContain('minVersion: VersionTLS13');
    expect(kit.rendered.bootstrapYaml).not.toContain('kind: Secret');
    expect(kit.rendered.yaml).not.toMatch(/ztab-v7-staging|kind: Secret|valueFrom|hostPath|broker|operator/iu);
    expect(renderV7ProdKit(kit.input)).toEqual(kit.rendered);
    expect(verifyV7ProdKitRender(kit.input, Buffer.from(kit.rendered.yaml), kit.render)).toEqual(kit.rendered);
    const altered = Buffer.from(kit.rendered.yaml.replace('runAsNonRoot: true', 'runAsNonRoot: false'));
    expect(() => verifyV7ProdKitRender(kit.input, altered, { ...kit.render, renderSha256: prodKitHash(altered) })).toThrow();
    expect(() => verifyV7ProdKitRender(kit.input, Buffer.from(kit.rendered.yaml), { ...kit.render, rendererSha256: digest('f') })).toThrow();
    expect(() => renderV7ProdKit({ ...kit.input, plane: 'registry.example.invalid/ztab/plane:latest' })).toThrow();
    expect(() => renderV7ProdKit({ ...kit.input, target: { ...kit.input.target, host: 'prod-1.example.org' } })).toThrow();
  });

  it('admits only separate synthetic, new empty, and signed attended fixture HA evidence', async () => {
    const synthetic = draft();
    const rehearsal = rig(synthetic);
    expect(await rehearsal.run('preflight')).toEqual(okStatus('PREFLIGHT OK'));
    expect(rehearsal.changes).toEqual([]);
    expect(await rehearsal.run('bootstrap')).toEqual(okStatus('BOOTSTRAP OK'));
    expect(await rehearsal.run('promote-synthetic')).toEqual(okStatus('PROMOTION OK'));
    expect(rehearsal.changes).toEqual(['bootstrap', 'durable-pending', 'apply', 'durable-accepted']);
    expect(await rehearsal.run('drill-plane', planeEvidence(synthetic))).toEqual(okStatus('PLANE DRILL OK'));
    expect(await rehearsal.run('drill-custody', custodyEvidence(synthetic))).toEqual(okStatus('CUSTODY DRILL OK'));
    expect(await rehearsal.run('drill-custody', planeEvidence(synthetic))).toEqual(refused);
    expect(await rehearsal.run('status', statusEvidence(synthetic))).toEqual(okStatus('STATUS OK'));
    expect(await rehearsal.run('status', statusEvidence(synthetic, now))).toEqual(stopped);
    expect(await rehearsal.run('status', statusEvidence(synthetic, now + 1000, other.privateKey))).toEqual(refused);

    const empty = draft(inputFor(targetFor('empty')), 'empty');
    const second = rig(empty);
    const proof = emptyEvidence(empty, rehearsal.state.latest);
    second.state.synthetic = proof.synthetic;
    second.state.authority = proof.authority;
    expect(await second.run('bootstrap', proof)).toEqual(okStatus('BOOTSTRAP OK'));
    expect(await second.run('promote-empty', { ...proof, authority: { ...proof.authority, jobs: 1 } })).toEqual(refused);
    expect(second.changes).toEqual(['bootstrap']);
    expect(await second.run('promote-empty', proof)).toEqual(okStatus('REAL PLANE EMPTY OK'));

    const scope = empty.scope(empty.evidence.ha);
    const peer = haPeer;
    const selector = { operation: v7CompiledHaRead.operation, method: v7CompiledHaRead.method, path: v7CompiledHaRead.path,
      projection: v7CompiledHaRead.projection, calls: 1, mode: 'attended' };
    const local = { ...scope, command: 'enroll-first-provider', readId: randomUUID(), peer,
      profile: 'ha.rest.status.v1', selector, expiresAt: now + 1000 };
    const exactRead = signed('prod-kit-local-ha-read', local, haOwner.privateKey);
    const fakeHa = (request: typeof selector) => {
      expect(request).toEqual(selector);
      return { upstreamStatus: 200, available: true };
    };
    const receipt = signed('prod-kit-ha-receipt', { readSha256: wireHash(exactRead), completedAt: now, result: fakeHa(local.selector) }, executor.privateKey);
    const ha = { ...scope, kind: 'ha', currentEmptySha256: prodKitRecordHash(proof), empty: proof, exactRead, receipt, peer };
    const before = [...second.changes];
    expect(await second.run('enroll-first-provider', { ...ha, peer: { ...peer, caSha256: nonce() } })).toEqual(refused);
    expect(await second.run('enroll-first-provider', { ...ha, exactRead: signed('prod-kit-local-ha-read', {
      ...local, selector: { ...selector, method: 'POST' },
    }, haOwner.privateKey) })).toEqual(refused);
    expect(await second.run('enroll-first-provider', { ...ha, receipt: signed('prod-kit-ha-receipt', {
      readSha256: wireHash(exactRead), completedAt: now, result: { raw: 'not-allowed' },
    }, executor.privateKey) })).toEqual(refused);
    expect(await second.run('enroll-first-provider', ha)).toEqual(okStatus('FIRST READ OK'));
    expect(second.changes).toEqual(before);
  });

  it('rejects identity, role, capability and signature substitutions before workload or journal effects', async () => {
    const kit = draft();
    const harness = rig(kit);
    const approved = kit.approve('bootstrap');
    const mutations = [
      { ...kit.seat, target: { ...kit.input.target, host: 'foreign.example.invalid' } },
      { ...kit.seat, target: { ...kit.input.target, caSha256: digest('e') } },
      { ...kit.seat, target: { ...kit.input.target, principal: 'someone-else' } },
      { ...kit.seat, roles: { ...roles, executor: role('foreign') } },
      ...['legacy', 'google', 'fleet', 'podExec', 'secretAccess', 'retainedPvcDelete'].map(field => ({
        ...kit.seat, capability: { ...capability, [field]: true },
      })),
      { ...kit.seat, capacity: { ...kit.seat.capacity, appWorkingSetMiB: 641 } },
      { ...kit.seat, capacity: { ...kit.seat.capacity, ramAvailableMiB: 4095 } },
      { ...kit.seat, capacity: { ...kit.seat.capacity, diskFreeBytes: 39_999_999_999 } },
    ];
    for (const observed of mutations) {
      expect((await runV7ProdKit(approved, { ...harness.ports, observeSeat: () => Promise.resolve(observed) })).ok).toBe(false);
    }
    expect(await runV7ProdKit(kit.approve('bootstrap', { signer: other.privateKey }), harness.ports)).toEqual(refused);
    expect(await runV7ProdKit({ ...approved, approved: { ...approved.approved, manifest: approved.approved.approval } }, harness.ports)).toEqual(refused);
    expect((await runV7ProdKit(approved, { ...harness.ports, checkoutExact: () => Promise.resolve(Buffer.from('apiVersion: v1\nkind: Secret')) })).ok).toBe(false);
    expect((await runV7ProdKit(approved, { ...harness.ports, observeProvenance: () => Promise.resolve({ ...kit.provenance, sourceSignatureVerified: false }) })).ok).toBe(false);
    expect(harness.changes).toEqual([]);
  });

  it('accepts only authenticated current copies after a restart and never reapplies pending or superseded work', async () => {
    const prior = draft();
    const current = draft(prior.input, 'synthetic', 2, prior.transition.accepted);
    const freshVerifier = rig(prior, current.transition.accepted, current.ready);
    expect(await freshVerifier.run('status', statusEvidence(prior))).toEqual(refused);
    expect(freshVerifier.changes).toEqual([]);
    const restarted = rig(current, current.transition.accepted, current.ready);
    expect(await restarted.run('status', statusEvidence(current))).toEqual(okStatus('STATUS OK', 2));
    expect(await restarted.run('promote-synthetic')).toEqual(okStatus('PROMOTION OK', 2));
    expect(restarted.changes).toEqual([]);
    const foreign = signedJournal({ state: 'genesis', target: targetFor('foreign'), phase: 'synthetic', sequence: 0 });
    const unsigned = Buffer.from(v7CanonicalBytes({ format: 7, kind: 'prod-kit-journal', body: {}, signature: 'invalid' })).toString('base64url');
    for (const wrong of [foreign, unsigned, prior.transition.pending]) {
      const blocked = rig(prior, wrong, prior.suspended);
      expect(await blocked.run('promote-synthetic')).toEqual(stopped);
      expect(blocked.changes).toEqual([]);
    }
    const interrupted = rig(prior, prior.predecessor, prior.suspended);
    interrupted.state.loseCopy = true;
    expect(await interrupted.run('promote-synthetic')).toEqual(stopped);
    expect(interrupted.state.latest).toBe(prior.transition.pending);
    expect(interrupted.state.copy).toBe(prior.predecessor);
    expect(await interrupted.run('promote-synthetic')).toEqual(stopped);
    expect(interrupted.changes).toEqual(['durable-pending']);
  });

  it('contains failed Pod read-back and only recovers via separately signed forward rollback and confirmed isolated inventory', async () => {
    const good = draft();
    const broken = draft(inputFor(good.input.target, digest('c')), 'synthetic', 2, good.transition.accepted);
    const failed = rig(broken, good.transition.accepted, good.ready);
    failed.state.after = { ...broken.ready, imageIds: { ...broken.ready.imageIds, plane: `sha256:${digest('f')}` } };
    expect(await failed.run('promote-synthetic')).toEqual(stopped);
    expect(failed.state.latest).toBe(broken.transition.pending);
    expect(failed.changes).toEqual(['durable-pending', 'apply', 'contain']);
    const rollback = draft(good.input, 'synthetic', 3, failed.state.latest);
    const recovery = rig(rollback, failed.state.latest, failed.state.workload);
    recovery.state.snapshot = good.proofClock;
    recovery.state.restored = good.restored;
    const evidence = { ...rollback.scope(rollback.evidence.backup), kind: 'rollback', strategy: 'fresh-volume', storeFormatCompatible: false,
      baseline: good.transition.accepted, lastAccepted: good.transition.accepted, snapshot: good.snapshot };
    expect(await recovery.run('rollback', { ...evidence, baseline: good.transition.pending })).toEqual(refused);
    expect(await recovery.run('rollback', { ...evidence, snapshot: { ...good.snapshot, locator: { ...good.snapshot.locator, version: digest('a') } } })).toEqual(stopped);
    expect(recovery.changes).toEqual([]);
    expect(await recovery.run('rollback', evidence)).toEqual(okStatus('ROLLBACK OK', 3));
    expect(recovery.changes).toEqual(['contain', 'durable-pending', 'isolate', 'apply', 'durable-accepted']);
    expect(recovery.state.copy).toBe(rollback.transition.accepted);
  });

  it('verifies a real encrypted off-node copy and reads back an isolated Z17E store before reporting a drill', () => withTree(async directory => {
    const kit = draft();
    const archivePath = join(directory, 'archive.json');
    const context = kit.snapshot.evidence.context;
    const source = join(directory, 'source');
    await mkdir(source, { mode: 0o700 });
    const db = await openV7ObjectStore(source, [context.origin, context.tenantId, context.signerKid]);
    try {
      await exportV7CiphertextBackup(db, { archivePath, context, archiveSignerSpki: kit.snapshot.archiveSignerSpki,
        objectSignerSpki: kit.input.signerSpki, signArchive: bytes => Promise.resolve(signBytes(bytes, archiveSigner.privateKey)) });
    } finally { await db.close(); }
    const archive = await readFile(archivePath);
    const hostname = 'storage.example.invalid';
    const token = nonce();
    const tls = selfSignedCertificate(hostname);
    const recipient = generateKeyPairSync('x25519');
    let handle: ReturnType<typeof sealV7OffNodeArchive> | undefined;
    let tamper = false;
    const server = createServer(tls, (request, response) => {
      if (!handle || request.headers.authorization !== `Bearer ${token}` || request.method !== 'GET'
        || request.url !== `${handle.locator.repository.prefix}/${handle.locator.object}?version=${handle.locator.version}`) {
        response.writeHead(404).end();
        return;
      }
      const wire = Buffer.from(handle.wire);
      if (tamper) wire.writeUInt8(wire.readUInt8(wire.length - 1) ^ 1, wire.length - 1);
      response.writeHead(200, { 'content-type': 'application/vnd.ztab.v7.off-node-backup', 'content-length': wire.length,
        'x-ztab-version': handle.locator.version }).end(wire);
    });
    await new Promise<void>((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve));
    try {
      const address = server.address();
      if (address === null || typeof address === 'string') throw new Error('Unbound repository fixture');
      const origin = `https://${hostname}:${address.port}`;
      const evidence = { ...kit.snapshot.evidence, archiveSha256: prodKitHash(archive), archiveBytes: archive.byteLength };
      handle = sealV7OffNodeArchive(archive, evidence, { origin, prefix: '/backups' }, spki(recipient.publicKey));
      const snapshot = { ...kit.snapshot, evidence, locator: handle.locator };
      const proof = planeEvidence(kit, snapshot);
      const harness = rig(kit, kit.transition.accepted, kit.ready);
      let restoredCount = 0;
      const ports = composeV7ProdKitBackup({ now: () => now, recipientPin: spki(recipient.publicKey), outerKey: recipient.privateKey,
        readCapability: { token, role: 'read', prefix: '/backups', peer: { format: 7, origin, port: address.port, address: '127.0.0.1',
          spki: keyId(new X509Certificate(tls.cert).publicKey), ca: tls.cert } },
        importIsolated: async (bytes, restoreInput) => {
          const restored = await restoreV7OffNodeArchive(bytes, { ...restoreInput, objectSignerSpki: kit.input.signerSpki, candidateParent: directory });
          const candidate = await openV7ObjectStore(restored.candidateDirectory, [context.origin, context.tenantId, context.signerKid]);
          try {
            const readBack = await candidate.readBackupSnapshot();
            expect(readBack.identity).toEqual([context.origin, context.tenantId, context.signerKid]);
            const inventory = readBack.objects.map(({ id, wire }) => ({ id, bytes: wire.byteLength, sha256: prodKitHash(wire) }));
            expect(inventory).toHaveLength(restored.count);
            restoredCount += 1;
            return { ...kit.restored, inventory, archiveSha256: restored.sha256, context: restored.context };
          } finally { await candidate.close(); }
        },
      });
      const request = kit.approve('drill-plane', { current: kit.transition.accepted, evidence: proof });
      const run = () => runV7ProdKit(request, { ...harness.ports, ...ports, readEvidence: () => Promise.resolve(v7CanonicalBytes(proof)) });
      tamper = true;
      expect(await run()).toEqual(stopped);
      expect(restoredCount).toBe(0);
      tamper = false;
      expect(await run()).toEqual(okStatus('PLANE DRILL OK'));
      expect(restoredCount).toBe(1);
      expect(harness.changes).toEqual([]);
    } finally { await new Promise<void>(resolve => { server.close(() => { resolve(); }); }); }
  }));

  it('runs the actual CLI with private local pins, persisted copies, and bounded 0/2/3 read-back', () => withTree(async cwd => {
    const kit = draft();
    const directory = join(cwd, '.ztab-v7-rehearsal');
    await mkdir(directory, { mode: 0o700 });
    const jsonFile = (name: string, data: unknown) => writeFile(join(directory, name), v7CanonicalBytes(data), { mode: 0o600 });
    const command = async (name: string, current = kit.predecessor) => {
      const approved = kit.approve(name, { current });
      await jsonFile('pins.json', approved.pins);
      await writeFile(join(cwd, 'APPROVED.json'), v7CanonicalBytes(approved.approved), { mode: 0o600 });
    };
    await Promise.all([
      jsonFile('latest.json', kit.predecessor), jsonFile('owner-copy.json', kit.predecessor), jsonFile('live.json', kit.unused),
      jsonFile('observations.json', { mode: 'REHEARSAL', now, seat: kit.seat, provenance: kit.provenance,
        readyAfter: kit.ready, transition: kit.transition, snapshotReadBack: kit.proofClock, restoreReadBack: kit.restored, syntheticPrerequisites: null, emptyAuthority: null }),
      writeFile(join(directory, 'render.yaml'), kit.rendered.yaml, { mode: 0o600 }),
    ]);
    const entry = fileURLToPath(new URL('../scripts/v7-release/prod-kit-main.ts', import.meta.url));
    const tsx = fileURLToPath(new URL('../node_modules/.bin/tsx', import.meta.url));
    const run = (name: string) => {
      const result = spawnSync(tsx, [entry, name, 'APPROVED.json'], { cwd, encoding: 'utf8' });
      expect(result.stderr).toBe('');
      return [result.status, result.stdout.trim()];
    };
    expect(prodKitCommand.options).toHaveLength(9);
    await command('preflight');
    expect(run('preflight')).toEqual([0, 'REHEARSAL PREFLIGHT OK']);
    expect(run('promote-synthetic')).toEqual([2, 'REHEARSAL REFUSED']);
    await command('bootstrap');
    expect(run('bootstrap')).toEqual([0, 'REHEARSAL BOOTSTRAP OK']);
    await command('promote-synthetic');
    expect(run('promote-synthetic')).toEqual([0, 'REHEARSAL PROMOTION OK']);
    expect(await readFile(join(directory, 'latest.json'))).toEqual(Buffer.from(v7CanonicalBytes(kit.transition.accepted)));
    expect(await readFile(join(directory, 'owner-copy.json'))).toEqual(Buffer.from(v7CanonicalBytes(kit.transition.accepted)));
    const files = await readdir(directory);
    expect(files).not.toContain('mutation.lock');
    await jsonFile('latest.json', kit.transition.pending);
    expect(run('promote-synthetic')).toEqual([3, 'REHEARSAL STOPPED']);
    expect(await readdir(directory)).toEqual(files);
  }));
});
