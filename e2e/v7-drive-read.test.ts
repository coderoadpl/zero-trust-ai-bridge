import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { Worker } from 'node:worker_threads';

import { expect, it, vi } from 'vitest';
import { z } from 'zod';

import { v7Digest, v7SignedDigest } from '#adapters/crypto/v7-credentials.ts';
import * as drivePreview from '#adapters/crypto/v7-drive-preview.ts';
import { createV7DriveRead } from '#adapters/crypto/v7-drive-read.ts';
import { createV7DriveSetup } from '#adapters/crypto/v7-drive-setup.ts';
import { createV7AuthorityFence, type V7AuthorityFencePorts } from '#adapters/crypto/v7-fence-restore.ts';
import { openV7DataKey } from '#adapters/crypto/v7-hpke.ts';
import { createV7InstalledConsentStore } from '#adapters/crypto/v7-installed-consent-store.ts';
import { reviewV7InstalledDriveSetup, type V7MacosProvider } from '#adapters/crypto/v7-installed-role.ts';
import { readV7File, replaceV7Bytes, withV7Lock, writeV7BytesExclusive, writeV7File } from '#adapters/crypto/v7-local-store.ts';
import { createV7OAuthCheckpointStore, createV7OAuthWriter } from '#adapters/crypto/v7-oauth-writer.ts';
import {
  v7DriveSetupEffect, v7DriveSetupHead, v7DriveSetupProofBytes,
  type v7DriveSetupReview, v7DriveSetupSlotState,
} from '#core/contract/v7-drive-setup.ts';
import { v7DrivePreviewBinding, v7DrivePreviewEffect, v7DrivePreviewProofBytes, v7DrivePreviewReview,
  v7DrivePreviewSigningBytes, v7DrivePreviewSpend, v7DriveSelection, v7DriveUseGrant } from '#core/contract/v7-drive-preview.ts';
import { parseV7OAuthRecord, v7OAuthMaterialAad, v7OAuthRecipientInfo, v7OAuthSigningBytes, type V7OAuthGenerationAuthority, type V7OAuthHeadRef } from '#core/contract/v7-oauth.ts';
import { v7HpkeSuite } from '#core/contract/v7-record.ts';
import { v7FixturePeerName } from '#core/contract/v7-scoped-read.ts';
import { parseV7Wire, v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import { conflict } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { createV7GoogleRefresh, type V7GoogleRefreshOptions } from '../apps/executor/src/oauth-v7/refresh.ts';
import { runV7InstalledGoogleConsent } from '../apps/owner/src/oauth-v7/installed-consent.ts';
import { createV7FixtureAuthority } from '../scripts/v7-fixture-provider.ts';
import { verifyV7SyntheticDriveRehearsal } from '../scripts/v7-google-evidence/drive/rehearsal.ts';
import { prodKitHash, prodKitRecordHash } from '../scripts/v7-release/prod-kit-render.ts';

const start = 1_744_000_000_000;
const interval = { issuedAt: start - 100, expiresAt: start + 90_000 };
const [ownerRole, agentRole, executorRole] = ['owner-signer-reviewer', 'requester', 'outbound-executor'] as const;
const roleNames = [ownerRole, agentRole, executorRole];
const refreshCanary = 'synthetic-drive-refresh';
const rotatedCanary = 'synthetic-rotated-refresh';
const nextCanary = 'synthetic-next-refresh';
const accessCanary = 'synthetic-drive-access';
const createdId = 'synthetic-created-file';
const unrelatedId = 'synthetic-existing-file';
const callbackCanary = 'synthetic-drive-callback-code';
const nameCanary = 'synthetic-drive-private-name';
const metadata = { id: createdId, mimeType: 'text/plain', trashed: false, version: '314159' };
type PreviewPorts = Parameters<typeof drivePreview.createV7DrivePreview>[1];
const fixedSign = { dsaEncoding: 'ieee-p1363' } as const;
const encode = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
const hash = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('base64url');
const digest = () => encode(randomBytes(32));
const preimage = (kind: string, referent: string, body: unknown) => v7CanonicalBytes([v7Protocol, kind, referent, body]);

function value<T>(result: Result<T, unknown>) {
  if (!result.ok) throw new Error(JSON.stringify(result.error));
  return result.value;
}

function makeKey() {
  const { privateKey: key, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const der = publicKey.export({ type: 'spki', format: 'der' });
  const pin = { spki: encode(der), kid: hash(der) };
  return { key, publicKey, pin, handle: { ...pin, id: `${randomUUID()}.${pin.kid}` } };
}

type Key = ReturnType<typeof makeKey>;
type Role = typeof roleNames[number];
type Draft = z.infer<typeof v7DriveSetupReview>;
type SetupPorts = Parameters<typeof createV7DriveSetup>[1];
type Checkpoint = SetupPorts['checkpoint'];
type ConsentBoundaries = Parameters<typeof createV7InstalledConsentStore>[3];
type Issuance = Parameters<ConsentBoundaries['pin']['compareAndSwap']>[0]['expected'];
type Head = Parameters<V7AuthorityFencePorts['restore']['stageWithoutIngressOrWorkers']>[0]['successor'];
const signBytes = (key: Key, payload: Uint8Array) => sign('sha256', payload, { key: key.key, ...fixedSign });
const signature = (key: Key, payload: Uint8Array) => encode(signBytes(key, payload));
const signed = <T>(key: Key, kind: string, referent: string, body: T) => ({ body, signature: signature(key, preimage(kind, referent, body)) });

function fixtureInstall(state: { now: number }) {
  const root = makeKey();
  const publisher = makeKey();
  const recovery = makeKey();
  const tenant = randomUUID();
  const epoch = 5;
  const resource = { tenantId: tenant, poolId: randomUUID(), secretId: randomUUID(), version: 1, type: 'static', writeEpoch: epoch, suite: v7HpkeSuite } as const;
  const effect = { origin: 'https://owner-ha.example', peer: digest(), method: 'GET', path: '/api/', projection: 'bounded-status' } as const;
  const member = (role: Role, uid: number) => {
    const signing = makeKey();
    const recipient = makeKey();
    const issuer = makeKey();
    const enrollmentRecipient = makeKey();
    const binding = { installationId: randomUUID(), deviceId: randomUUID(), uid, accessGroup: `TEAM.io.ztab.v7.${role}` };
    const artifact = { platform: 'macos-arm64', abi: 'ztab-v7-installed-role-1', sequence: 10, host: digest(), bridge: digest(), module: digest() };
    const seat = { role, principal: randomUUID(), binding, artifact, ...interval, issuer: issuer.pin.kid,
      floors: { signing: 'hardware-required', recipient: 'hardware-required' }, keys: { signing: signing.handle, recipient: recipient.handle } };
    return { seat, signing, recipient, issuer, enrollmentRecipient };
  };
  const members = { [ownerRole]: member(ownerRole, 601), [agentRole]: member(agentRole, 602), [executorRole]: member(executorRole, 603) };
  const manifest = { tenant, epoch, ...interval, resource, effect, publisher: publisher.pin,
    seats: { [ownerRole]: members[ownerRole].seat, [agentRole]: members[agentRole].seat, [executorRole]: members[executorRole].seat },
    issuers: roleNames.map((role) => ({ role, signing: members[role].issuer.pin, enrollmentRecipient: members[role].enrollmentRecipient.pin })),
    recovery: { disconnectedSeat: randomUUID(), recipient: recovery.pin } };
  const native = (binding: typeof members[Role]['seat']['binding'], keys: Key[]): Pick<V7MacosProvider, 'perform'> => ({
    async perform(operation) {
      expect(operation.binding).toEqual(binding);
      expect(operation.scope.tenantId).toBe(tenant);
      if (operation.operation === 'create') return err('operation_refused');
      const key = keys.find(({ handle }) => handle.id === operation.id);
      if (!key) return err('lost_handle');
      if (operation.operation === 'describe') return ok({ ...key.handle, binding, scope: operation.scope, provenance: 'secure-enclave' });
      if (operation.operation === 'sign') return ok(signBytes(key, operation.bytes));
      const { info, aad, enc, wrappedKey } = operation.input;
      const proof = await openV7DataKey(key, info, aad, { enc: encode(enc), wrappedKey: encode(wrappedKey) });
      return proof ? ok(proof) : err('operation_refused');
    },
  });
  function install(role: Role): V7MacosProvider {
    const local = members[role];
    const { principal, binding, artifact, floors } = local.seat;
    const currentManifest = hash(preimage('installed-manifest', tenant, manifest));
    const checkpoint = { tenant, epoch, ...interval, manifest: currentManifest, clockFloor: start - 100 };
    const trust = { tenant, epoch, manifest: currentManifest, root: root.pin, role, installationId: binding.installationId,
      checkpoint: hash(preimage('installed-checkpoint', tenant, checkpoint)), clockFloor: start - 100 };
    const admission = { manifest: signed(root, 'installed-manifest', tenant, manifest),
      certificate: signed(local.issuer, 'installed-certificate', tenant, { ...local.seat, tenant, epoch }),
      release: signed(publisher, 'installed-release', tenant, { role, tenant, principal, binding, artifact, floors }) };
    return {
      ...native(binding, [local.signing, local.recipient]),
      snapshot: () => ({ trust: v7CanonicalBytes(trust), admission: v7CanonicalBytes(admission),
        current: v7CanonicalBytes(signed(root, 'installed-checkpoint', tenant, checkpoint)), observed: { role, binding, artifact }, now: state.now }),
      readProtectedInput: () => { throw new Error('Not a static secret import'); },
      confirmReview: (request, deadline) => { expect(deadline).toBeGreaterThan(state.now); return request.byteLength > 0; },
    };
  }
  return { tenant, epoch, pool: resource.poolId, owner: members[ownerRole], executor: members[executorRole], recovery, install, native };
}

async function newDirectory(root: string, name: string) {
  const path = join(root, name);
  await mkdir(path, { mode: 0o700 });
  return path;
}

async function fixture(directory: string) {
  const state = {
    now: start,
    writerActive: true,
    checkpointAvailable: true,
  };
  const install = fixtureInstall(state);
  const { tenant, epoch, pool, owner, executor, recovery } = install;
  const ownerProvider = install.install(ownerRole);
  const executorProvider = install.install(executorRole);
  const consentKey = makeKey();
  const refreshKey = makeKey();
  const setupKey = makeKey();
  const observer = makeKey();
  const desktop = { kind: 'desktop', clientId: 'dedicated-drive-desktop-fixture', tokenEndpoint: 'https://oauth2.googleapis.com/token' } as const;
  const identity = { issuer: 'https://accounts.google.com', clientId: desktop.clientId, accountSubject: 'synthetic-drive-account', scopes: [v7DriveSetupEffect.scope] } as const;
  const setupDir = await newDirectory(directory, 'executor-setup');
  const retainedDir = await newDirectory(directory, 'retained-owner-setup');
  const slot = v7Digest('drive-setup-slot', [tenant, pool, v7DriveSetupEffect.operation]);
  const retainedName = `${slot}.json`;
  const retainedFile = join(retainedDir, retainedName);
  value(await writeV7File(retainedDir, retainedName, { kind: 'empty' }));
  const checkpoint: Checkpoint = {
    async readCurrent(id, challenge) {
      expect(id).toBe(slot);
      const current = value(await readV7File(retainedFile, v7DriveSetupSlotState));
      const proof = { slot, challenge, state: v7DriveSetupSlotState.parse(current) };
      return v7CanonicalBytes({ ...proof, signature: signature(setupKey, v7DriveSetupProofBytes(proof)) });
    },
    async compareAndSwap({ slot: id, expected, next }) {
      expect(id).toBe(slot);
      const saved = await withV7Lock(retainedDir, (held) => replaceV7Bytes(held, retainedName, v7CanonicalBytes(next), async () => {
        const current = await readV7File(retainedFile, v7DriveSetupSlotState);
        return current.ok && JSON.stringify(current.value) === JSON.stringify(expected) ? ok(true) : err(conflict());
      }));
      return saved.ok;
    },
  };
  const authorityScope = { installation: executor.seat.binding.installationId, rootGeneration: 1, pool };
  const writerPin = { executorId: executor.seat.principal, signingKid: executor.signing.pin.kid, epoch };
  const roles = { executor: executor.recipient.pin.spki, writer: executor.signing.pin.spki };
  const authLock = await newDirectory(directory, 'pool-lock');
  const authDir = await newDirectory(directory, 'authority');
  const authFiles = { local: join(authDir, 'local'), owner: join(authDir, 'owner'), independent: join(authDir, 'independent') };
  const authorityHead: Head = {
    sequence: 1, previous: null, clockFloor: start, roles, scope: authorityScope, epoch, policy: digest(), namespace: digest(),
    retireAfter: start + 60_001, retiredKeys: [], jobs: [], receipts: [], journal: { watermark: 0, spent: 0, digest: digest() }, restore: null,
    lease: { issuedAt: start, expiresAt: start + 60_000, credentialExpiresAt: start + 60_000, certificateExpiresAt: start + 60_000,
      policyExpiresAt: start + 60_000, drainMs: 1, agent: makeKey().pin.spki, grant: digest() },
  };
  const authority = signed(owner.signing, 'authority-head', authorityScope.installation, authorityHead);
  const authorityWire = v7CanonicalBytes({ format: 7, kind: 'authority-head', ...authority,
    writerSignature: signature(executor.signing, preimage('authority-head', authorityScope.installation, authorityHead)) });
  for (const file of Object.values(authFiles)) await writeV7BytesExclusive(file, authorityWire);
  const observeAuthority = async (source: 'owner' | 'independent', nonce: string, key: Key) => ({
    signed: await readFile(authFiles[source]), signature: signature(key, preimage(`authority-observed-${source}`, authorityScope.installation,
      { nonce, scope: authorityScope, checkpoint: v7Digest('authority-head', authorityHead) })),
  });
  const notUsed = () => Promise.reject(new Error('Fixture covers only the current writer'));
  const fence = () => value(createV7AuthorityFence({ scope: authorityScope, localRoles: roles, owner: owner.signing.pin.spki, independent: observer.pin.spki }, {
    withExclusivePoolAuthority: (task) => withV7Lock(authLock, task),
    readLocalCheckpoint: () => readFile(authFiles.local),
    readOwnerAuthenticatedLatest: (nonce) => observeAuthority('owner', nonce, owner.signing),
    readIndependentOwnerCopy: (nonce) => observeAuthority('independent', nonce, observer),
    confirmActiveRoleSeat: () => Promise.resolve(state.writerActive), trustedNow: () => state.now,
    readDurableClockFloor: async () => value(await readV7File(join(authDir, 'clock'), z.number())) ?? 0,
    raiseDurableClockFloor: async (floor) => (await writeV7File(authDir, 'clock', floor)).ok,
    signExactSuccessor: notUsed, compareAndSwapDurableCheckpoints: notUsed, stopRolesDirectly: notUsed,
    runBoundedApprovedEffect: notUsed, readStoredSealedReceipt: notUsed,
    restore: { confirmCleanIsolatedSeat: notUsed, authenticateOfflineMaterials: notUsed, stageWithoutIngressOrWorkers: notUsed, openOnlyAtCheckpoint: notUsed },
  }));
  const counts = { consent: 0, refresh: 0, create: 0 };
  const providerCreate: SetupPorts['create'] = (access, effect) => {
    counts.create += 1;
    expect(Buffer.compare(access, Buffer.from(accessCanary))).toBe(0);
    expect(effect).toEqual(v7DriveSetupEffect);
    return { id: createdId };
  };
  let currentPins: Draft['pins'];
  const readCurrent = () => ({ pins: currentPins, now: state.now });

  async function consent() {
    const approved: V7OAuthGenerationAuthority = { ...identity, scopes: [...identity.scopes], tenantId: tenant, poolId: pool,
      familyId: randomUUID(), generationId: randomUUID(), provider: 'google', tokenEndpoint: desktop.tokenEndpoint,
      audience: digest(), ownerKid: owner.signing.pin.kid, writer: writerPin };
    const ownerDir = await newDirectory(directory, `consent-${approved.generationId}`);
    const writerDir = await newDirectory(directory, `writer-${approved.generationId}`);
    const refreshDir = await newDirectory(directory, `refresh-${approved.generationId}`);
    const kit = makeKey();
    const archive = makeKey();
    const consentPins = { authority: approved, ownerPrincipal: owner.seat.principal, ownerInstallation: owner.seat.binding.installationId,
      owner: owner.signing.pin, executor: executor.recipient.pin, recovery: recovery.pin, independent: consentKey.pin, kit: kit.pin, archive: archive.pin };
    const coordinate = { tenantId: tenant, familyId: approved.familyId, configuration: hash(v7CanonicalBytes(consentPins)) };
    let issuance: Issuance = { kind: 'empty' };
    const makeConsentStore = (dir: string) => value(createV7InstalledConsentStore(dir, consentPins, ownerProvider, {
      pin: {
        readCurrent: (family, challenge) => {
          expect(family).toEqual(coordinate);
          if (!state.checkpointAvailable) return Promise.resolve(undefined);
          const kind = 'oauth-issuance-pin';
          const body = { coordinate, challenge, state: issuance };
          return Promise.resolve(v7CanonicalBytes({ format: 7, kind, body, signature: signature(consentKey, v7CanonicalBytes([v7Protocol, kind, body])) }));
        },
        compareAndSwap: ({ coordinate: actual, expected, next, requireLiveAtCommit }) => {
          expect(actual).toEqual(coordinate);
          expect(expected).toEqual(issuance);
          requireLiveAtCommit();
          issuance = next;
          return Promise.resolve(true);
        },
      },
      confirmIsolatedRestore: () => ({ isolated: true, ingressOff: true, workersOff: true }),
    }));
    const refreshBytes = Buffer.from(refreshCanary);
    const port = 48_221;
    let callback: (request: unknown) => void = () => { throw new Error('Listener was not installed'); };
    let callbackBuffers: { code: Uint8Array; verifier: Uint8Array } | undefined;
    const consentResult = await runV7InstalledGoogleConsent(desktop, approved, {
      listen: (receive) => { callback = receive; return Promise.resolve({ port, close: () => Promise.resolve() }); },
      openBrowser: (url) => {
        const query = new URL(url).searchParams;
        expect(query.get('prompt')).toBe('consent');
        expect(query.get('scope')).toBe(v7DriveSetupEffect.scope);
        expect(query.get('client_id')).toBe(desktop.clientId);
        callback({ method: 'GET', host: `127.0.0.1:${port}`, peer: '127.0.0.1', target: `/oauth/callback?state=${query.get('state')}&code=${callbackCanary}` });
        return Promise.resolve();
      },
      exchange: ({ code, verifier }) => {
        expect(Buffer.from(code).toString('ascii')).toBe(callbackCanary);
        callbackBuffers = { code, verifier };
        counts.consent += 1;
        expect(issuance.kind).toBe('pending');
        return Promise.resolve({ identity, refresh: refreshBytes });
      },
    }, makeConsentStore(ownerDir));
    const head = value(consentResult);
    if (!callbackBuffers) throw new Error('Expected the one-time callback exchange');
    expect(callbackBuffers.code.every((byte) => byte === 0)).toBe(true);
    expect(callbackBuffers.verifier.every((byte) => byte === 0)).toBe(true);
    expect(refreshBytes.every((byte) => byte === 0)).toBe(true);
    const issuanceFile = await readFile(join(ownerDir, 'oauth-issuance.json'));
    expect(issuanceFile.toString()).not.toContain(refreshCanary);
    const saved = value(parseV7Wire(z.strictObject({ coordinate: z.unknown(), issuance: z.unknown(), generation: z.unknown() }), issuanceFile));
    const generation = v7CanonicalBytes(saved.generation);
    const offline = (key: Key, kind: string, body: unknown) => v7CanonicalBytes({ format: 7, kind, body,
      signature: signature(key, v7CanonicalBytes([v7Protocol, kind, body])) });
    const kitWire = offline(kit, 'oauth-issuance-kit', { coordinate, kitId: randomUUID() });
    const archiveWire = offline(archive, 'oauth-issuance-archive', { kit: hash(kitWire), issuance: saved.issuance, generation: saved.generation });
    const restore = async () => {
      const restored = await newDirectory(directory, 'restored-owner');
      const store = makeConsentStore(restored);
      expect(await store.restore(new Uint8Array(), archiveWire)).toMatchObject({ ok: false });
      state.checkpointAvailable = false;
      try { expect(await store.restore(kitWire, archiveWire)).toMatchObject({ ok: false }); }
      finally { state.checkpointAvailable = true; }
      expect(await readdir(restored)).toEqual([]);
      expect(value(await store.restore(kitWire, archiveWire))).toEqual(head);
      const restoredFile = await readFile(join(restored, 'oauth-issuance.json'));
      expect(restoredFile).toEqual(issuanceFile);
      return { kitWire, archiveWire, restoredFile, status: head };
    };
    const record = value(parseV7OAuthRecord(generation));
    if (record.kind !== 'oauth-generation') throw new Error('Expected initial OAuth generation');
    await writeV7BytesExclusive(join(writerDir, 'oauth-material.json'), generation);
    const checkpointDomain = { directory: refreshDir, principal: randomUUID(), storageDomain: randomUUID(),
      binding: { ...executor.seat.binding, uid: 604, deviceId: randomUUID() } };
    const makeRefreshCheckpoint = () => value(createV7OAuthCheckpointStore({ ...checkpointDomain, genesis: head,
      signer: refreshKey.pin.spki, signingHandle: refreshKey.handle.id }, install.native(checkpointDomain.binding, [refreshKey]),
    () => Promise.resolve(true)));
    const initial = { format: 7, kind: 'oauth-checkpoint', body: { head, phase: { kind: 'current' } } } as const;
    value(await makeRefreshCheckpoint().compareAndSwap(null, { ...initial, signature: signature(refreshKey, v7OAuthSigningBytes(initial)) }));
    const writerConfig = { directory: writerDir, binding: executor.seat.binding, principal: executor.seat.principal, storageDomain: randomUUID(), generation,
      owner: owner.signing.pin.spki, signing: executor.signing.pin.spki, executor: executor.recipient.pin.spki, recovery: recovery.pin.spki,
      signingHandle: executor.signing.handle.id, recipientHandle: executor.recipient.handle.id };
    const pins: Draft['pins'] = { tenantId: tenant, poolId: pool, familyId: head.familyId, generationId: head.generationId,
      generationDigest: head.generationDigest, epoch, oauthAudience: approved.audience, config: desktop, accountSubject: approved.accountSubject,
      owner: { installationId: owner.seat.binding.installationId, principal: owner.seat.principal, signingKid: owner.signing.pin.kid, result: owner.recipient.pin },
      executor: { installationId: executor.seat.binding.installationId, principal: executor.seat.principal,
        signingKid: executor.signing.pin.kid, recipientKid: executor.recipient.pin.kid } };
    currentPins = pins;

    const config = { directory: setupDir, generation, owner: owner.signing.pin.spki, independent: setupKey.pin.spki };
    const readOAuthHead: SetupPorts['readOAuthHead'] = async (family) => {
      const current = await makeRefreshCheckpoint().readCurrent(family);
      return current.ok && current.value.body.phase.kind === 'current' ? current.value.body.head : undefined;
    };
    const refresh: PreviewPorts['refresh'] = (head: V7OAuthHeadRef, requireCurrent, confirm, use) => value(createV7OAuthWriter(writerConfig, executorProvider, fence(), makeRefreshCheckpoint())).run(head, (ports) => {
        const exchange: V7GoogleRefreshOptions['exchange'] = async (candidate, binding, canDispatch) => {
          expect(binding).toEqual({ ...identity, audience: approved.audience, tokenEndpoint: desktop.tokenEndpoint });
          const clear = await ports.resolveRefresh(candidate);
          if (!clear) return { kind: 'ambiguous' };
          const sent = await ports.dispatch(candidate, () => {
            requireCurrent();
            if (!canDispatch()) return false;
            expect(Buffer.compare(clear, Buffer.from(candidate.head.revision === 1 ? refreshCanary : candidate.head.revision === 2 ? rotatedCanary : nextCanary))).toBe(0);
            counts.refresh += 1;
            return true;
          });
          if (!sent) return { kind: 'ambiguous' };
          return { kind: 'replacement', refresh: Buffer.from(candidate.head.revision === 1 ? rotatedCanary : nextCanary), access: Buffer.from(accessCanary), validForMs: 20_000 };
        };
        const engine = createV7GoogleRefresh({ ...ports, generation, approved, ownerKey: owner.signing.publicKey, writerKey: executor.signing.publicKey, exchange,
          recipients: { executorKid: executor.recipient.pin.kid, recoveryKid: recovery.pin.kid } });
        if (!engine) throw new Error('Refresh fixture misconfigured');
        return { refresh: engine.refresh, consume: async (next) => { await confirm(); return engine.consume(next); } };
      }, use);
    const ports: SetupPorts = { checkpoint, readCurrent, create: providerCreate, readOAuthHead,
      refresh: (head, requireCurrent, use) => refresh(head, requireCurrent, () => Promise.resolve(), use) };
    const draft: Draft = { pins, effect: v7DriveSetupEffect, nonce: digest(), issuedAt: state.now, expiresAt: state.now + 10_000 };
    const approve = async () => value(await reviewV7InstalledDriveSetup(v7CanonicalBytes(draft), ownerProvider, readCurrent));
    const dispatch = (approval: unknown) => value(createV7DriveSetup(config, ports)).run(approval);
    return { config, pins, head, approve, dispatch, readOAuthHead, refresh, restore, ownerDir, writerDir, refreshDir, consentResult };
  }
  const first = await consent();
  return { ...first, state, install, counts, checkpoint, readCurrent };
}


const loopbackServer = `
const { readFileSync } = require('node:fs');
const { createServer } = require('node:https');
const { parentPort, workerData } = require('node:worker_threads');
const { cert, key, counter, responseFile, token, target } = workerData;
const observations = new Int32Array(counter);
const server = createServer({ cert, key, minVersion: 'TLSv1.3' }, (request, response) => {
  Atomics.add(observations, 0, 1);
  const admitted = request.method === 'GET' && request.url === target && request.headers.authorization === 'Bearer ' + token;
  if (admitted) Atomics.add(observations, 1, 1);
  response.writeHead(admitted ? 200 : 403, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  response.end(admitted ? readFileSync(responseFile) : '{}');
});
server.listen(0, '127.0.0.1', () => parentPort.postMessage(server.address().port));
`;

async function runLoopback<T>(root: string, exercise: (peer: {
  get: PreviewPorts['get']; counts: () => { intended: number; authenticated: number; wrong: number };
  change: (response: unknown) => Promise<void>; switchPeer: () => void; lastTransportStatus: () => number | null | undefined;
}) => Promise<T>) {
  const host = v7FixturePeerName;
  const tlsDir = await newDirectory(root, 'provider');
  const responseFile = join(tlsDir, 'metadata.json');
  const change = (response: unknown) => writeFile(responseFile, v7CanonicalBytes(response), { mode: 0o600 });
  await change(metadata);
  const workers: Worker[] = [];
  const target = `/drive/v3/files/${createdId}?fields=id,mimeType,trashed,version`;
  const authority = await createV7FixtureAuthority(join(tlsDir, 'ca'));
  const launch = async (label: 'intended' | 'other') => {
    const { ca, cert, key, spki } = await authority.leaf(label);
    const counter = new SharedArrayBuffer(Int32Array.BYTES_PER_ELEMENT * 2);
    const token = label === 'intended' ? accessCanary : 'synthetic-wrong-peer-access';
    const worker = new Worker(loopbackServer, { eval: true, workerData: { cert, key, counter, responseFile, token, target } });
    key.fill(0);
    workers.push(worker);
    const port = await new Promise<number>((resolve, reject) => {
      worker.once('message', (message: unknown) => {
        const parsed = z.int().min(1).max(65_535).safeParse(message);
        if (parsed.success) resolve(parsed.data);
        else reject(new Error('Invalid loopback fixture port'));
      });
      worker.once('error', reject);
      worker.once('exit', () => { reject(new Error('Loopback fixture exited')); });
    });
    return { ca, spki, port, counter: new Int32Array(counter) };
  };
  try {
    const intended = await launch('intended');
    const wrong = await launch('other');
    const caFile = join(tlsDir, 'trusted-fixture-cas.pem');
    await writeFile(caFile, intended.ca);
    const pin = Buffer.from(intended.spki, 'base64url').toString('base64');
    let mismatched = false;
    let lastStatus: number | null | undefined;
    const get: PreviewPorts['get'] = (access, effect) => {
      expect(effect).toEqual({ scope: 'https://www.googleapis.com/auth/drive.file', origin: 'https://www.googleapis.com', method: 'GET',
        operation: 'files.get', fields: 'id,mimeType,trashed,version', fileId: createdId });
      const port = mismatched ? wrong.port : intended.port;
      const path = `/drive/v3/files/${effect.fileId}?fields=${effect.fields}`;
      const header = Buffer.concat([Buffer.from('Authorization: Bearer '), access, Buffer.from('\n')]);
      try {
        const reply = spawnSync('curl', ['--disable', '--silent', '--fail', '--noproxy', '*', '--proto', '=https', '--tlsv1.3', '--http1.1',
          '--resolve', `${host}:${port}:127.0.0.1`, '--cacert', caFile, '--pinnedpubkey', `sha256//${pin}`, '--max-time', '2',
          '--max-filesize', '1024', '--request', effect.method, '--header', '@-', `https://${host}:${port}${path}`],
        { input: header, timeout: 3000, maxBuffer: 2048, env: { PATH: process.env.PATH } });
        lastStatus = reply.status;
        return reply.status === 0 ? reply.stdout : undefined;
      } finally {
        header.fill(0);
      }
    };
    return await exercise({ get, change, switchPeer: () => { mismatched = true; }, lastTransportStatus: () => lastStatus, counts: () => ({
      intended: Atomics.load(intended.counter, 0), authenticated: Atomics.load(intended.counter, 1), wrong: Atomics.load(wrong.counter, 0),
    }) });
  } finally {
    await Promise.all(workers.map((worker) => worker.terminate()));
  }
}

const clockDeadline = start + 10_000;
const expectedSuccess = { ok: true, value: { status: 'validated' } };
const refusal = { ok: false, error: { code: 'approval_invalid', message: 'Drive metadata read refused' } };

async function prepareRead(root: string, get: PreviewPorts['get']) {
  const f = await fixture(root);
  const setupDecision = await f.approve();
  value(await f.dispatch(setupDecision));
  const directory = await newDirectory(root, 'preview');
  const independentDir = await newDirectory(root, 'independent-spend');
  const independent = makeKey();
  const { owner, executor, tenant, pool } = f.install;
  const slot = v7Digest('drive-preview-budget', v7Digest('drive-setup-slot', [tenant, pool, v7DriveSetupEffect.operation]));
  const name = `drive-preview-${slot}.json`;
  const readState = async () => value(await readV7File(join(independentDir, name), v7DrivePreviewSpend)) ?? { stage: 'empty' } as const;
  const raw = { directory, setupDecision, generation: f.config.generation, owner: f.config.owner, executor: executor.signing.pin.spki,
    setupIndependent: f.config.independent, budgetIndependent: independent.pin.spki };
  const ports: PreviewPorts = {
    readCurrent: f.readCurrent,
    readSetup: (setupSlot, nonce) => f.checkpoint.readCurrent(setupSlot, nonce),
    ownerSelection: {
      open: ({ info, aad }, sealed) => openV7DataKey(owner.recipient, info, aad, sealed),
      approve: (payload) => Promise.resolve(signature(owner.signing, payload)),
    },
    checkpoint: {
      async readCurrent(actual, challenge) {
        expect(actual).toBe(slot);
        const proof = { slot, challenge, state: await readState() };
        return v7CanonicalBytes({ ...proof, signature: signature(independent, v7DrivePreviewProofBytes(proof)) });
      },
      async compareAndSwap({ slot: actual, expected, next }) {
        expect(actual).toBe(slot);
        return (await withV7Lock(independentDir, (held) => replaceV7Bytes(held, name, v7CanonicalBytes(next), async () =>
          v7Digest('fixture-state', expected) === v7Digest('fixture-state', await readState()) ? ok(true) : err(conflict())))).ok;
      },
    },
    readOAuthHead: f.readOAuthHead,
    refresh: f.refresh,
    get,
    signPreview: (payload) => Promise.resolve(signature(executor.signing, payload)),
  };
  const preview = value(drivePreview.createV7DrivePreview(raw, ports));
  const selection = value(await preview.select({ expiresAt: clockDeadline }));
  const selected = value(parseV7Wire(v7DriveSelection, selection));
  const selectionDigest = v7SignedDigest(selected);
  const signWire = (kind: string, body: unknown) => v7CanonicalBytes({ format: 7, kind, body,
    signature: signature(owner.signing, v7DrivePreviewSigningBytes(kind, tenant, body)) });
  const grantBody = { issuedAt: start, expiresAt: clockDeadline, limit: 1, selection: selectionDigest,
    effect: v7Digest('drive-preview-effect', v7DrivePreviewEffect(selected.body.fileId)) };
  const receipt = value(await preview.run({ mode: 'preview', selection, grant: signWire('drive-preview-grant', grantBody) }));
  if (receipt.kind !== 'owner-preview') throw new Error('Expected owner-only preview');
  const { info, aad } = v7DrivePreviewBinding(owner.recipient.pin.kid, selectionDigest);
  expect(await openV7DataKey(makeKey(), info, aad, receipt.sealed)).toBeUndefined();
  const review = await openV7DataKey(owner.recipient, info, aad, receipt.sealed);
  if (!review) throw new Error('Expected an authenticated owner preview');
  const useBody = { ...grantBody, preview: v7SignedDigest(value(parseV7Wire(v7DrivePreviewReview, review))) };
  const signUse = (patch: Partial<typeof useBody> = {}) => signWire('drive-use-grant', { ...useBody, ...patch });
  const request = { selection, review, grant: signUse() };
  const read = (patch: Partial<PreviewPorts> = {}) => value(createV7DriveRead(raw, { ...ports, ...patch })).read;
  return { f, raw, ports, request, receipt, read, signUse, signWire, selected, readState, independentDir };
}

const artifactScan = (...surfaces: (Uint8Array | string)[]) => {
  const canaries = [refreshCanary, rotatedCanary, nextCanary, accessCanary, callbackCanary, createdId, unrelatedId, nameCanary, metadata.version];
  for (const surface of surfaces) {
    const text = typeof surface === 'string' ? surface : Buffer.from(surface).toString('utf8');
    for (const secret of canaries) {
      expect(text).not.toContain(secret);
      expect(text).not.toContain(encode(Buffer.from(secret)));
      expect(text).not.toContain(Buffer.from(secret).toString('base64'));
    }
    expect(text).not.toMatch(/BEGIN (?:EC |OPENSSH )?PRIVATE KEY/u);
  }
  return { rawPrivateData: 0, usableCustody: 0, captureSha256: prodKitRecordHash(surfaces.map((wire) => prodKitHash(wire))) } as const;
};

const storeBytes = async (directory: string) => {
  const paths = await readdir(directory, { withFileTypes: true });
  const files = paths.filter((p) => p.isFile()).sort((a, b) => a.name.localeCompare(b.name));
  return Promise.all(files.map(({ name }) => readFile(join(directory, name))));
};

async function requireUnusableMaterial(wire: Uint8Array, outsider: Key) {
  const record = value(parseV7OAuthRecord(wire));
  if (record.kind === 'oauth-checkpoint') throw new Error('Expected sealed material');
  for (const { kid, enc, wrappedKey } of record.body.material.recipients) {
    expect(await openV7DataKey(outsider, v7OAuthRecipientInfo(record, kid), v7OAuthMaterialAad(record), { enc, wrappedKey })).toBeUndefined();
  }
  return record;
}

async function withReadDirectory<T>(run: (root: string) => Promise<T>) {
  const root = await mkdtemp(join(tmpdir(), 'v7-drive-read-'));
  try { return await run(root); }
  finally { await rm(root, { recursive: true, force: true }); }
}


const readPacketDomain = 'drive-release-evidence/synthetic/v1';
const witnessSteps = ['consent', 'selection', 'preview-use', 'replacement-refusals', 'isolated-restore'] as const;
type WitnessStep = typeof witnessSteps[number];

const exactSubject = () => ({ domain: readPacketDomain, challenge: prodKitHash(randomBytes(32)), sourceSha: 'f'.repeat(40),
  fixtureSha256: prodKitHash('drive-e2e-fixture'), startedAt: start });

function signedEvidence(report: Record<WitnessStep, unknown>, options: {
  mutate?: (body: { domain: string; kind: WitnessStep; sequence: number; subjectSha256: string;
    previousSha256: string; observedAt: number; report: unknown }) => unknown;
  domain?: string;
  sharedSigner?: boolean;
} = {}) {
  const subject = exactSubject();
  const shared = generateKeyPairSync('ed25519');
  const subjectSha256 = prodKitRecordHash(subject);
  let previousSha256 = subjectSha256;
  const observations = witnessSteps.map((kind, index) => {
    const body = { domain: readPacketDomain, kind, sequence: index + 1, subjectSha256, previousSha256, observedAt: start + index + 1, report: report[kind] };
    const candidate = options.mutate ? options.mutate(body) : body;
    const keys = options.sharedSigner ? shared : generateKeyPairSync('ed25519');
    const signature = encode(sign(null, v7CanonicalBytes([v7Protocol, options.domain ?? readPacketDomain, candidate]), keys.privateKey));
    const wire = v7CanonicalBytes({ body: candidate, signature });
    previousSha256 = prodKitHash(wire);
    return { kind, wire, pin: { packetSha256: previousSha256, signer: encode(keys.publicKey.export({ type: 'spki', format: 'der' })) } };
  });
  const packets = observations.map(({ wire }) => wire);
  const witnesses = Object.fromEntries(observations.map(({ kind, pin }) => [kind, pin]));
  return { packets, expected: { subject, now: start + 10, witnesses } };
}

const refusalCounters = { selectionGets: 0, scopeGets: 0, authorityGets: 0, exhaustedGets: 0, replayGets: 0,
  racingExtraGets: 0, restartGets: 0, changedMetadataGets: 1, changedMetadataSuccesses: 0 } as const;
const restoreFlags = { isolated: true, restoredWithCurrentKit: true, missingKitRefused: true, missingCheckpointRefused: true, resumedEffects: 0 } as const;
const reportLabels = { evidence: 'synthetic', realGoogleOAuthAndNetwork: 'not qualified', actualScopeAndVerification: 'not qualified',
  elapsedTestingExpiry: 'not qualified', existingFileAccess: 'not qualified', ownerRelease: 'not qualified', publicRelease: 'not qualified' };

it('spends one authenticated metadata effect, proves refusals and restore, and validates the witnessed release packet chain', async () => withReadDirectory(async (root) => {
  const first = await runLoopback(await newDirectory(root, 'first'), async (peer) => {
    const work = await newDirectory(root, 'first-seat');
    const env = await prepareRead(work, peer.get);
    const { f, read, request } = env;
    const { tenantId, familyId } = f.head;
    const readHead = async () => v7DriveSetupHead.parse(await f.readOAuthHead({ tenantId, familyId }));
    const before = await readHead();
    expect(before.revision).toBe(f.head.revision + 2);
    expect(peer.counts()).toEqual({ intended: 1, authenticated: 1, wrong: 0 });
    const wrongFile = env.signWire('drive-file-selection', { ...env.selected.body, fileId: unrelatedId });
    const widerScope = env.signWire('drive-file-selection', { ...env.selected.body, scope: 'https://www.googleapis.com/auth/drive' });
    const wrongEffect = env.signUse({ effect: v7Digest('drive-preview-effect', { ...v7DrivePreviewEffect(createdId), fields: 'id,name' }) });
    const wrongPreview = env.signUse({ preview: digest() });
    const wrongGeneration = env.signWire('drive-file-selection', { ...env.selected.body, pins: { ...env.selected.body.pins, generationId: randomUUID() } });
    const attempt = read();
    const budget = await env.readState();
    for (const tampered of [{ ...request, selection: wrongFile }, { ...request, selection: widerScope }, { ...request, grant: wrongEffect },
      { ...request, grant: wrongPreview }, { ...request, selection: wrongGeneration }, { ...request, mode: 'preview' },
      { ...request, review: new Uint8Array(65_537) }]) {
      expect(await attempt(tampered)).toEqual(refusal);
      expect(peer.counts()).toEqual({ intended: 1, authenticated: 1, wrong: 0 });
    }
    f.state.now = clockDeadline;
    expect(await attempt(request)).toEqual(refusal);
    f.state.now = start;
    expect(await env.readState()).toEqual(budget);
    expect(f.counts).toEqual({ consent: 1, refresh: 2, create: 1 });
    expect(peer.counts()).toEqual({ intended: 1, authenticated: 1, wrong: 0 });
    let entered = () => {};
    let release = () => {};
    const reserved = new Promise<void>((resolve) => { entered = resolve; });
    const proceed = new Promise<void>((resolve) => { release = resolve; });
    const winner = read({ refresh: async (...args) => {
      entered();
      await proceed;
      return env.ports.refresh(...args);
    } })(request);
    let racing;
    try {
      expect(await Promise.race([reserved.then(() => 'reserved'), winner.then(() => 'returned')])).toBe('reserved');
      racing = await attempt(request);
      expect(racing).toEqual(refusal);
      expect(peer.counts()).toEqual({ intended: 1, authenticated: 1, wrong: 0 });
    } finally {
      release();
      await winner;
    }
    const result = await winner;
    expect(result).toEqual(expectedSuccess);
    const res = [result, racing];
    expect(peer.counts()).toEqual({ intended: 2, authenticated: 2, wrong: 0 });
    const after = await readHead();
    expect(after).toEqual({ ...before, revision: before.revision + 1, headDigest: after.headDigest });
    expect(after.headDigest).not.toBe(before.headDigest);
    const exhausted = env.signUse({ issuedAt: start + 1 });
    expect(value(parseV7Wire(v7DriveUseGrant, exhausted)).signature).not.toEqual(value(parseV7Wire(v7DriveUseGrant, request.grant)).signature);
    f.state.now = start + 1;
    expect(await attempt({ ...request, grant: exhausted })).toEqual(refusal);
    expect(await attempt(request)).toEqual(refusal);
    expect(await read()(request)).toEqual(refusal);
    expect(await env.readState()).toMatchObject({ stage: 'used' });
    const staleLocal = await newDirectory(work, 'fresh-preview-store');
    expect(await value(createV7DriveRead({ ...env.raw, directory: staleLocal }, env.ports)).read(request)).toEqual(refusal);
    expect(peer.counts()).toEqual({ intended: 2, authenticated: 2, wrong: 0 });
    expect(f.counts).toEqual({ consent: 1, refresh: 3, create: 1 });
    expect(createV7DriveRead({ ...env.raw, owner: makeKey().pin.spki }, env.ports)).toEqual(refusal);
    const restored = await f.restore();
    expect(await readHead()).toEqual(after);
    expect(await read()(request)).toEqual(refusal);
    expect(peer.counts()).toEqual({ intended: 2, authenticated: 2, wrong: 0 });
    const outsider = makeKey();
    const material = await readFile(join(f.writerDir, 'oauth-material.json'));
    const [initialRecord, replacement] = await Promise.all([requireUnusableMaterial(f.config.generation, outsider), requireUnusableMaterial(material, outsider)]);
    expect(initialRecord.kind).toBe('oauth-generation');
    expect(replacement).toMatchObject({ kind: 'oauth-successor', body: { revision: after.revision, priorDigest: before.headDigest, generationId: f.head.generationId } });
    const restoredRecord = value(parseV7Wire(z.strictObject({ coordinate: z.unknown(), issuance: z.unknown(), generation: z.unknown() }), restored.restoredFile));
    await requireUnusableMaterial(v7CanonicalBytes(restoredRecord.generation), outsider);
    return {
      consent: { clientKind: 'desktop', scopes: [v7DriveSetupEffect.scope], generationSha256: prodKitHash(f.config.generation),
        callback: artifactScan(JSON.stringify(f.consentResult), ...await storeBytes(f.ownerDir)) },
      selection: { authenticated: true, setupAndSelectionSha256: prodKitRecordHash([prodKitHash(env.raw.setupDecision), prodKitHash(request.selection)]), outsideSelectionGets: 0 },
      'preview-use': { previewGets: 1, useGets: 1, resultStatus: 'validated', wrongPeerGets: 0,
        result: artifactScan(JSON.stringify([env.receipt, ...res]), ...await storeBytes(env.raw.directory), ...await storeBytes(env.independentDir)) },
      'replacement-refusals': { generationUnchanged: after.generationDigest === before.generationDigest, beforeRevision: before.revision,
        afterRevision: after.revision, refusals: refusalCounters, refresh: artifactScan(material, ...await storeBytes(f.refreshDir)) },
      'isolated-restore': { ...restoreFlags, restore: artifactScan(restored.kitWire, restored.archiveWire, restored.restoredFile, JSON.stringify(restored.status)) },
    };
  });
  for (const variant of ['changed', 'revoked', 'wrong-peer'] as const) {
    await runLoopback(await newDirectory(root, variant), async (peer) => {
      const env = await prepareRead(await newDirectory(root, variant + '-seat'), peer.get);
      if (variant === 'changed') await peer.change({ ...metadata, version: '314160' });
      if (variant === 'revoked') env.f.state.writerActive = false;
      if (variant === 'wrong-peer') peer.switchPeer();
      expect(await env.read()(env.request)).toEqual(refusal);
      if (variant === 'wrong-peer') expect(peer.lastTransportStatus()).toBe(90);
      const terminalGets = variant === 'changed' ? 2 : 1;
      expect(peer.counts()).toEqual({ intended: terminalGets, authenticated: terminalGets, wrong: 0 });
      expect(await env.readState()).toMatchObject({ stage: 'used' });
      expect(await env.read()(env.request)).toEqual(refusal);
      expect(peer.counts()).toEqual({ intended: terminalGets, authenticated: terminalGets, wrong: 0 });
    });
  }
  const { packets, expected } = signedEvidence(first);
  const ledger = new Map<string, string>();
  const acceptOnce = (subject: string, lastPacket: string) => {
    if (ledger.has(subject)) return false;
    ledger.set(subject, lastPacket);
    return true;
  };
  expect(verifyV7SyntheticDriveRehearsal(packets, expected, acceptOnce)).toEqual({ ok: true, value: reportLabels });
  expect(ledger.get(prodKitRecordHash(expected.subject))).toBe(expected.witnesses['isolated-restore']?.packetSha256);
  expect(verifyV7SyntheticDriveRehearsal(packets, expected, acceptOnce)).toMatchObject({ ok: false });
}), 30_000);

it.each([
  ['folder', { ...metadata, mimeType: 'application/vnd.google-apps.folder' }],
  ['shortcut', { ...metadata, mimeType: 'application/vnd.google-apps.shortcut' }],
  ['trash', { ...metadata, trashed: true }],
  ['unbounded fields', { ...metadata, name: nameCanary, content: 'synthetic-content' }],
  ['foreign ID', { ...metadata, id: unrelatedId }],
] as const)('does not project a %s response', async (label, response) => withReadDirectory((root) => runLoopback(root, async (peer) => {
  const env = await prepareRead(await newDirectory(root, label), peer.get);
  await peer.change(response);
  const result = await env.read()(env.request);
  expect(result).toEqual(refusal);
  artifactScan(JSON.stringify(result));
  expect(peer.counts()).toEqual({ intended: 2, authenticated: 2, wrong: 0 });
})), 15_000);

it('refuses any non-validated success from the guard', async () => {
  const mock = vi.spyOn(drivePreview, 'createV7DrivePreview').mockReturnValueOnce(ok({
    select: () => Promise.reject(new Error('Unexpected selection')),
    run: () => Promise.resolve(ok({ kind: 'owner-preview', sealed: { enc: digest(), wrappedKey: digest() } })),
  }));
  try {
    const unused = () => { throw new Error('Unexpected port call'); };
    const ports: PreviewPorts = { readCurrent: unused, readSetup: unused, ownerSelection: { approve: unused, open: unused },
      checkpoint: { readCurrent: unused, compareAndSwap: unused }, readOAuthHead: unused, refresh: unused, get: unused, signPreview: unused };
    const wire = new Uint8Array();
    expect(await value(createV7DriveRead({}, ports)).read({ selection: wire, grant: wire, review: wire })).toEqual(refusal);
  } finally { mock.mockRestore(); }
});


const rawEvidence = () => {
  const scan = artifactScan('synthetic-witness-capture');
  return {
    consent: { clientKind: 'desktop', scopes: [v7DriveSetupEffect.scope], generationSha256: prodKitHash('generation'), callback: scan },
    selection: { authenticated: true, setupAndSelectionSha256: prodKitHash('owner-selection'), outsideSelectionGets: 0 },
    'preview-use': { previewGets: 1, useGets: 1, resultStatus: 'validated', wrongPeerGets: 0, result: scan },
    'replacement-refusals': { generationUnchanged: true, beforeRevision: 3, afterRevision: 4, refusals: refusalCounters, refresh: scan },
    'isolated-restore': { ...restoreFlags, restore: scan },
  };
};

it('rejects altered, swapped, stale, foreign and unpinned evidence before claiming it', () => {
  const exact = signedEvidence(rawEvidence());
  const accept = vi.fn(() => true);
  const [consent, selection, use, replacement, restore] = z.tuple([
    z.instanceof(Uint8Array), z.instanceof(Uint8Array), z.instanceof(Uint8Array), z.instanceof(Uint8Array), z.instanceof(Uint8Array),
  ]).parse(exact.packets);
  const consentPin = z.strictObject({ packetSha256: z.string(), signer: z.string() }).parse(exact.expected.witnesses.consent);
  const repinConsent = (packetSha256: string, signer = consentPin.signer) => ({
    ...exact.expected, witnesses: { ...exact.expected.witnesses, consent: { packetSha256, signer } },
  });
  const noncanonical = Buffer.concat([consent, Buffer.from(' ')]);
  const scope = z.strictObject({ body: z.unknown(), signature: z.string() }).parse(JSON.parse(Buffer.from(consent).toString('utf8')));
  const badSignature = v7CanonicalBytes({ ...scope, signature: encode(Buffer.alloc(64)) });
  const badKey = encode(generateKeyPairSync('x25519').publicKey.export({ type: 'spki', format: 'der' }));
  const malformedKey = encode(Buffer.alloc(44));
  const tampered = [
    { packets: [noncanonical, selection, use, replacement, restore], expected: exact.expected },
    { packets: [noncanonical, selection, use, replacement, restore], expected: repinConsent(prodKitHash(noncanonical)) },
    { packets: [badSignature, selection, use, replacement, restore], expected: repinConsent(prodKitHash(badSignature)) },
    { packets: [selection, consent, use, replacement, restore], expected: repinConsent(prodKitHash(selection)) },
    { packets: [consent, consent, use, replacement, restore], expected: exact.expected },
    { packets: [selection, use, replacement, restore], expected: exact.expected },
    { packets: [new Uint8Array(4097), selection, use, replacement, restore], expected: exact.expected },
    { ...exact, expected: repinConsent(consentPin.packetSha256, badKey) },
    { ...exact, expected: repinConsent(consentPin.packetSha256, malformedKey) },
    { ...exact, expected: { ...exact.expected, now: start + 3_600_001 } },
    { ...exact, expected: { ...exact.expected, now: start - 1 } },
    { ...exact, expected: { ...exact.expected, now: start } },
    { ...exact, expected: { ...exact.expected, subject: exactSubject() } },
    { ...exact, expected: { ...exact.expected, subject: { ...exact.expected.subject, domain: 'drive-release-evidence/live/v1' } } },
    { ...exact, expected: { ...exact.expected, witnesses: {} } },
    signedEvidence(rawEvidence(), { sharedSigner: true }),
    signedEvidence(rawEvidence(), { domain: 'drive-release-evidence/live/v1' }),
    signedEvidence(rawEvidence(), { mutate: (body) => ({ ...body, domain: 'drive-release-evidence/live/v1' }) }),
    signedEvidence(rawEvidence(), { mutate: (body) => ({ ...body, sequence: body.sequence + 1 }) }),
    signedEvidence(rawEvidence(), { mutate: (body) => ({ ...body, previousSha256: prodKitHash('unrelated predecessor') }) }),
    signedEvidence(rawEvidence(), { mutate: (body) => body.kind === 'selection' ? { ...body, observedAt: start } : body }),
    signedEvidence(rawEvidence(), { mutate: (body) => body.kind === 'replacement-refusals'
      ? { ...body, report: { ...rawEvidence()['replacement-refusals'], afterRevision: 3 } } : body }),
    signedEvidence(rawEvidence(), { mutate: (body) => body.kind === 'preview-use'
      ? { ...body, report: { ...rawEvidence()['preview-use'], result: { ...artifactScan('redacted'), rawPrivateData: 1 } } } : body }),
  ];
  for (const { packets, expected } of tampered) {
    expect(verifyV7SyntheticDriveRehearsal(packets, expected, accept)).toEqual({ ok: false, error: 'invalid synthetic Drive evidence' });
  }
  expect(accept).not.toHaveBeenCalled();
  expect(verifyV7SyntheticDriveRehearsal(exact.packets, exact.expected, () => { throw new Error('Receipt unavailable'); })).toMatchObject({ ok: false });
  expect(verifyV7SyntheticDriveRehearsal(exact.packets, exact.expected, accept)).toEqual({ ok: true, value: reportLabels });
  expect(accept).toHaveBeenCalledExactlyOnceWith(prodKitRecordHash(exact.expected.subject), prodKitHash(restore));
});
