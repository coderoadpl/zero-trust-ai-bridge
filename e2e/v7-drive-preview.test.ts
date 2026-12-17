import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import { mkdir, mkdtemp, readFile, readdir, rm, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { expect, it } from 'vitest';
import { z } from 'zod';

import { v7Digest, v7SignedDigest } from '#adapters/crypto/v7-credentials.ts';
import { createV7DrivePreview } from '#adapters/crypto/v7-drive-preview.ts';
import { createV7DriveSetup } from '#adapters/crypto/v7-drive-setup.ts';
import { createV7AuthorityFence, type V7AuthorityFencePorts } from '#adapters/crypto/v7-fence-restore.ts';
import { openV7DataKey } from '#adapters/crypto/v7-hpke.ts';
import { createV7InstalledConsentStore } from '#adapters/crypto/v7-installed-consent-store.ts';
import { reviewV7InstalledDriveSetup, type V7MacosProvider } from '#adapters/crypto/v7-installed-role.ts';
import { readV7File, replaceV7Bytes, withV7Lock, writeV7BytesExclusive, writeV7File } from '#adapters/crypto/v7-local-store.ts';
import { createV7OAuthCheckpointStore, createV7OAuthWriter } from '#adapters/crypto/v7-oauth-writer.ts';
import {
  v7DriveSetupDecision, v7DriveSetupEffect, v7DriveSetupHead, v7DriveSetupProofBytes,
  type v7DriveSetupReview, v7DriveSetupSlotState,
} from '#core/contract/v7-drive-setup.ts';
import { v7DrivePreviewBinding, v7DrivePreviewEffect, v7DrivePreviewGrant, type v7DrivePreviewProof, v7DrivePreviewProofBytes, v7DrivePreviewReview,
  v7DrivePreviewSigningBytes, v7DrivePreviewSpend, v7DriveSelection } from '#core/contract/v7-drive-preview.ts';
import { parseV7OAuthRecord, v7OAuthSigningBytes, type V7OAuthGenerationAuthority, type V7OAuthHeadRef } from '#core/contract/v7-oauth.ts';
import { v7HpkeSuite } from '#core/contract/v7-record.ts';
import { parseV7Wire, v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import { conflict } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { createV7GoogleRefresh, type V7GoogleRefreshOptions } from '../apps/executor/src/oauth-v7/refresh.ts';
import { runV7InstalledGoogleConsent } from '../apps/owner/src/oauth-v7/installed-consent.ts';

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
type PreviewPorts = Parameters<typeof createV7DrivePreview>[1];
type PreviewProof = z.infer<typeof v7DrivePreviewProof>;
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

function fixtureInstall(state: { now: number; confirm: (request: Uint8Array) => boolean }) {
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
  const signedInputs: Uint8Array[] = [];
  const native = (binding: typeof members[Role]['seat']['binding'], keys: Key[]): Pick<V7MacosProvider, 'perform'> => ({
    async perform(operation) {
      expect(operation.binding).toEqual(binding);
      expect(operation.scope.tenantId).toBe(tenant);
      if (operation.operation === 'create') return err('operation_refused');
      const key = keys.find(({ handle }) => handle.id === operation.id);
      if (!key) return err('lost_handle');
      if (operation.operation === 'describe') return ok({ ...key.handle, binding, scope: operation.scope, provenance: 'secure-enclave' });
      if (operation.operation === 'sign') {
        signedInputs.push(Uint8Array.from(operation.bytes));
        return ok(signBytes(key, operation.bytes));
      }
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
      confirmReview: (request, deadline) => { expect(deadline).toBeGreaterThan(state.now); return state.confirm(request); },
    };
  }
  return { tenant, epoch, pool: resource.poolId, owner: members[ownerRole], executor: members[executorRole], recovery, install, native, signedInputs };
}

async function newDirectory(root: string, name: string) {
  const path = join(root, name);
  await mkdir(path, { mode: 0o700 });
  return path;
}

async function fixture(directory: string) {
  const state = {
    now: start,
    confirm: (request: Uint8Array): boolean => request.byteLength > 0,
    beforeCreate: (): void => undefined,
    beforeRefreshReply: (): void => undefined,
    refreshReply: (): 'replacement' | 'ambiguous' => 'replacement',
    advanceAck: (kind: string): boolean => kind !== 'never',
    afterAdvance: (): void => undefined,
    proof: (proof: { slot: string; challenge: string; state: z.infer<typeof v7DriveSetupSlotState>; signature: string }): unknown => proof,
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
  const reads: string[] = [];
  const checkpoint: Checkpoint = {
    async readCurrent(id, challenge) {
      expect(id).toBe(slot);
      reads.push(challenge);
      const current = value(await readV7File(retainedFile, v7DriveSetupSlotState));
      const proof = { slot, challenge, state: v7DriveSetupSlotState.parse(current) };
      return v7CanonicalBytes(state.proof({ ...proof, signature: signature(setupKey, v7DriveSetupProofBytes(proof)) }));
    },
    async compareAndSwap({ slot: id, expected, next }) {
      expect(id).toBe(slot);
      const saved = await withV7Lock(retainedDir, (held) => replaceV7Bytes(held, retainedName, v7CanonicalBytes(next), async () => {
        const current = await readV7File(retainedFile, v7DriveSetupSlotState);
        return current.ok && JSON.stringify(current.value) === JSON.stringify(expected) ? ok(true) : err(conflict());
      }));
      state.afterAdvance();
      return saved.ok && state.advanceAck(next.kind);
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
    confirmActiveRoleSeat: () => Promise.resolve(true), trustedNow: () => state.now,
    readDurableClockFloor: async () => value(await readV7File(join(authDir, 'clock'), z.number())) ?? 0,
    raiseDurableClockFloor: async (floor) => (await writeV7File(authDir, 'clock', floor)).ok,
    signExactSuccessor: notUsed, compareAndSwapDurableCheckpoints: notUsed, stopRolesDirectly: notUsed,
    runBoundedApprovedEffect: notUsed, readStoredSealedReceipt: notUsed,
    restore: { confirmCleanIsolatedSeat: notUsed, authenticateOfflineMaterials: notUsed, stageWithoutIngressOrWorkers: notUsed, openOnlyAtCheckpoint: notUsed },
  }));
  const counts = { consent: 0, refresh: 0, create: 0 };
  const files = new Map([[unrelatedId, { allowed: false }]]);
  const authorized = (id: string) => files.get(id)?.allowed === true;
  const providerCreate: SetupPorts['create'] = (access, effect) => {
    counts.create += 1;
    expect(Buffer.compare(access, Buffer.from(accessCanary))).toBe(0);
    expect(effect).toEqual({ scope: 'https://www.googleapis.com/auth/drive.file', operation: 'files.create', name: 'ztab-drive-setup.txt',
      mimeType: 'text/plain', utf8: 'Zero Trust AI Bridge Drive setup\n' });
    expect(counts.create).toBe(1);
    files.set(createdId, { allowed: true });
    expect(authorized(createdId)).toBe(true);
    expect(authorized(unrelatedId)).toBe(false);
    state.beforeCreate();
    return { id: createdId };
  };
  let currentPins: Draft['pins'];
  const controls = {
    pins: (): unknown => currentPins,
    use: providerCreate,
  };
  const readCurrent = () => ({ pins: controls.pins(), now: state.now });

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
    const consentStore = value(createV7InstalledConsentStore(ownerDir, consentPins, ownerProvider, {
      pin: {
        readCurrent: (family, challenge) => {
          expect(family).toEqual(coordinate);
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
      confirmIsolatedRestore: notUsed,
    }));
    const refreshBytes = Buffer.from(refreshCanary);
    const port = 48_221;
    let callback: (request: unknown) => void = () => { throw new Error('Listener was not installed'); };
    const head = value(await runV7InstalledGoogleConsent(desktop, approved, {
      listen: (receive) => { callback = receive; return Promise.resolve({ port, close: () => Promise.resolve() }); },
      openBrowser: (url) => {
        const query = new URL(url).searchParams;
        expect(query.get('prompt')).toBe('consent');
        expect(query.get('scope')).toBe(v7DriveSetupEffect.scope);
        expect(query.get('client_id')).toBe(desktop.clientId);
        callback({ method: 'GET', host: `127.0.0.1:${port}`, peer: '127.0.0.1', target: `/oauth/callback?state=${query.get('state')}&code=synthetic` });
        return Promise.resolve();
      },
      exchange: () => {
        counts.consent += 1;
        expect(issuance.kind).toBe('pending');
        return Promise.resolve({ identity, refresh: refreshBytes });
      },
    }, consentStore));
    expect(refreshBytes.every((byte) => byte === 0)).toBe(true);
    const issuanceFile = await readFile(join(ownerDir, 'oauth-issuance.json'));
    expect(issuanceFile.toString()).not.toContain(refreshCanary);
    const generation = v7CanonicalBytes(value(parseV7Wire(z.strictObject({ coordinate: z.unknown(), issuance: z.unknown(), generation: z.unknown() }), issuanceFile)).generation);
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
          state.beforeRefreshReply();
          if (state.refreshReply() === 'ambiguous') return { kind: 'ambiguous' };
          return { kind: 'replacement', refresh: Buffer.from(candidate.head.revision === 1 ? rotatedCanary : nextCanary), access: Buffer.from(accessCanary), validForMs: 20_000 };
        };
        const engine = createV7GoogleRefresh({ ...ports, generation, approved, ownerKey: owner.signing.publicKey, writerKey: executor.signing.publicKey, exchange,
          recipients: { executorKid: executor.recipient.pin.kid, recoveryKid: recovery.pin.kid } });
        if (!engine) throw new Error('Refresh fixture misconfigured');
        return { refresh: engine.refresh, consume: async (next) => { await confirm(); return engine.consume(next); } };
      }, use);
    const ports: SetupPorts = { checkpoint, readCurrent, create: providerCreate, readOAuthHead,
      refresh: (head, requireCurrent, use) => refresh(head, requireCurrent, () => Promise.resolve(), use) };
    const runtime = (overrides = {}, portOverrides: Partial<SetupPorts> = {}) => createV7DriveSetup({ ...config, ...overrides }, { ...ports, ...portOverrides });
    const draft = (patch: Partial<Draft> = {}): Draft => ({ pins, effect: v7DriveSetupEffect, nonce: digest(), issuedAt: state.now,
      expiresAt: state.now + 10_000, ...patch });
    const approve = async (request = draft()) => value(await reviewV7InstalledDriveSetup(v7CanonicalBytes(request), ownerProvider, readCurrent));
    const dispatch = (approval: unknown) => value(runtime()).run(approval);
    return { config, pins, head, approve, dispatch, readOAuthHead, refresh };
  }
  const first = await consent();
  return { ...first, state, install, counts, checkpoint, readCurrent, controls };
}

const refused = { ok: false, error: { code: 'approval_invalid', message: 'Drive preview or use validation refused' } };
const expiresAt = start + 10_000;
const metadata = { id: createdId, mimeType: 'text/plain', trashed: false, version: '314159' };
const invalidSignature = encode(Buffer.alloc(64));
const readProof = z.strictObject({ slot: z.string(), challenge: z.string(), signature: z.string(), state: z.unknown() });
const readJson = (wire: Uint8Array): unknown => JSON.parse(Buffer.from(wire).toString('utf8'));

async function previewFixture(root: string) {
  const f = await fixture(root);
  const setupDecision = await f.approve();
  value(await f.dispatch(setupDecision));
  const directory = await newDirectory(root, 'preview');
  const retained = await newDirectory(root, 'retained-preview');
  const independent = makeKey();
  const { owner, executor, tenant, pool } = f.install;
  const setupSlot = v7Digest('drive-setup-slot', [tenant, pool, v7DriveSetupEffect.operation]);
  const slot = v7Digest('drive-preview-budget', setupSlot);
  const name = `drive-preview-${slot}.json`;
  const localFile = join(directory, name);
  const retainedFile = join(retained, name);
  const raw = { directory, setupDecision, generation: f.config.generation, owner: f.config.owner, executor: executor.signing.pin.spki,
    setupIndependent: f.config.independent, budgetIndependent: independent.pin.spki };
  const readState = async () => value(await readV7File(retainedFile, v7DrivePreviewSpend)) ?? { stage: 'empty' } as const;
  const count = { get: 0 };
  const zeroed: Uint8Array[] = [];
  const controls = {
    proof: (proof: PreviewProof): unknown => proof,
    cas: (commit: () => Promise<boolean>): Promise<boolean> => commit(),
    get: (): Uint8Array | undefined => v7CanonicalBytes(metadata),
    signPreview: (payload: Uint8Array) => Promise.resolve(signature(executor.signing, payload)),
  };
  const ports: PreviewPorts = {
    readCurrent: f.readCurrent,
    readSetup: (slot, nonce) => f.checkpoint.readCurrent(slot, nonce),
    ownerSelection: {
      open: async ({ info, aad }, sealed) => {
        const clear = await openV7DataKey(owner.recipient, info, aad, sealed);
        if (clear) zeroed.push(clear);
        return clear;
      },
      approve: (payload) => Promise.resolve(signature(owner.signing, payload)),
    },
    checkpoint: {
      async readCurrent(actual, challenge) {
        expect(actual).toBe(slot);
        const proof = { slot, challenge, state: await readState() };
        return v7CanonicalBytes(controls.proof({ ...proof, signature: signature(independent, v7DrivePreviewProofBytes(proof)) }));
      },
      async compareAndSwap({ slot: actual, expected, next }) {
        expect(actual).toBe(slot);
        return controls.cas(async () => {
          const saved = await withV7Lock(retained, (held) => replaceV7Bytes(held, name, v7CanonicalBytes(next), async () =>
            v7Digest('fixture-state', expected) === v7Digest('fixture-state', await readState()) ? ok(true) : err(conflict())));
          return saved.ok;
        });
      },
    },
    readOAuthHead: f.readOAuthHead,
    refresh: f.refresh,
    get(access, effect) {
      count.get += 1;
      expect(effect).toEqual({ scope: 'https://www.googleapis.com/auth/drive.file', origin: 'https://www.googleapis.com', method: 'GET',
        operation: 'files.get', fields: 'id,mimeType,trashed,version', fileId: createdId });
      expect(Buffer.compare(access, Buffer.from(accessCanary))).toBe(0);
      zeroed.push(access);
      const wire = controls.get();
      if (wire) zeroed.push(wire);
      return wire;
    },
    signPreview: (payload) => controls.signPreview(payload),
  };
  const create = (patch: Partial<PreviewPorts> = {}) => value(createV7DrivePreview(raw, { ...ports, ...patch }));
  const select = () => create().select({ expiresAt });
  const signWire = (kind: string, body: unknown, key = owner.signing) => v7CanonicalBytes({ format: 7, kind, body,
    signature: signature(key, v7DrivePreviewSigningBytes(kind, tenant, body)) });
  const grantBody = (selection: Uint8Array) => {
    const record = value(parseV7Wire(v7DriveSelection, selection));
    return { issuedAt: start, expiresAt, limit: 1, selection: v7SignedDigest(record), effect: v7Digest('drive-preview-effect', v7DrivePreviewEffect(record.body.fileId)) };
  };
  const previewRequest = (selection: Uint8Array) => ({ mode: 'preview', selection, grant: signWire('drive-preview-grant', grantBody(selection)) });
  const validateRequest = (selection: Uint8Array, review: Uint8Array) => ({ mode: 'validate', selection, review,
    grant: signWire('drive-use-grant', { ...grantBody(selection), preview: v7SignedDigest(value(parseV7Wire(v7DrivePreviewReview, review))) }) });
  const preview = async (selection: Uint8Array, runtime = create()) => {
    const receipt = value(await runtime.run(previewRequest(selection)));
    if (receipt.kind !== 'owner-preview') throw new Error('Expected owner-only preview');
    const record = value(parseV7Wire(v7DriveSelection, selection));
    const { info, aad } = v7DrivePreviewBinding(owner.recipient.pin.kid, v7SignedDigest(record));
    expect(await openV7DataKey(owner.recipient, info, aad, { ...receipt.sealed, enc: makeKey().pin.spki })).toBeUndefined();
    expect(await openV7DataKey(executor.recipient, info, aad, receipt.sealed)).toBeUndefined();
    const review = await openV7DataKey(owner.recipient, info, aad, receipt.sealed);
    if (!review) throw new Error('Expected owner-opened preview');
    return { receipt, review };
  };
  return { f, ports, raw, owner, executor, independent, controls, zeroed, count, localFile, retainedFile, readState, create, select, signWire,
    grantBody, previewRequest, validateRequest, preview };
}

type Env = Awaited<ReturnType<typeof previewFixture>>;
function scenario(name: string, body: (env: Env, directory: string) => void | Promise<void>) {
  it(name, async () => {
    const directory = await mkdtemp(join(tmpdir(), 'v7-drive-preview-'));
    try {
      await body(await previewFixture(directory), directory);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
}

async function storedFiles(directory: string): Promise<string[]> {
  const entries = await readdir(directory, { withFileTypes: true });
  return (await Promise.all(entries.map((entry) => {
    const path = join(directory, entry.name);
    return entry.isDirectory() ? storedFiles(path) : readFile(path, 'utf8');
  }))).flat();
}

function noLeaks(data: string) {
  for (const canary of [createdId, unrelatedId, refreshCanary, rotatedCanary, nextCanary, accessCanary, '314159', 'provider-secret-error']) {
    expect(data).not.toContain(canary);
  }
}

scenario('authenticates and privately opens Z21A, rotates material across preview and use, and spends once across restart', async (e, directory) => {
  const genesis = e.f.head;
  const family = { tenantId: genesis.tenantId, familyId: genesis.familyId };
  expect(await e.f.readOAuthHead(family)).toMatchObject({ revision: 2, generationDigest: genesis.generationDigest });
  const selection = value(await e.select());
  const selected = value(parseV7Wire(v7DriveSelection, selection));
  expect(selected.body).toMatchObject({ pins: e.f.pins, fileId: createdId, expiresAt });
  const { receipt, review } = await e.preview(selection);
  expect(await e.f.readOAuthHead(family)).toMatchObject({ revision: 3, generationId: genesis.generationId, generationDigest: genesis.generationDigest });
  const opened = value(parseV7Wire(v7DrivePreviewReview, review));
  expect(opened.body).toEqual({ selection: v7SignedDigest(selected), effect: e.grantBody(selection).effect,
    reservation: v7SignedDigest(value(parseV7Wire(v7DrivePreviewGrant, e.previewRequest(selection).grant))),
    state: v7Digest('drive-preview-state', metadata), expiresAt, rereadLimit: 1 });
  expect(e.count.get).toBe(1);
  expect(await e.create().run(e.previewRequest(selection))).toEqual(refused);
  const validation = await e.create().run(e.validateRequest(selection, review));
  expect(validation).toEqual(ok({ kind: 'validated' }));
  expect(await e.f.readOAuthHead(family)).toMatchObject({ revision: 4, generationId: genesis.generationId, generationDigest: genesis.generationDigest });
  expect(await e.create().run(e.validateRequest(selection, review))).toEqual(refused);
  expect(e.count.get).toBe(2);
  expect(e.f.counts).toEqual({ consent: 1, refresh: 3, create: 1 });
  expect(e.zeroed).toHaveLength(5);
  expect(e.zeroed.every((bytes) => bytes.every((byte) => byte === 0))).toBe(true);
  noLeaks(JSON.stringify([receipt, opened, validation]));
  noLeaks((await storedFiles(directory)).join('\n'));
  review.fill(0);
});

scenario('uses only the confirmed source, not a typed ID, alternate config, unrelated ID, or altered scope', async (e) => {
  expect(await e.create().select({ expiresAt, fileId: unrelatedId })).toEqual(refused);
  const selection = value(await e.select());
  const selected = value(parseV7Wire(v7DriveSelection, selection));
  for (const change of [
    { fileId: unrelatedId }, { fileId: 'path/injected' }, { scope: 'https://www.googleapis.com/auth/drive' },
    { source: digest() }, { pins: { ...selected.body.pins, config: { ...selected.body.pins.config, clientId: 'other-desktop' } } },
    { pins: { ...selected.body.pins, owner: { ...selected.body.pins.owner, result: makeKey().pin } } },
  ]) {
    const altered = e.signWire(selected.kind, { ...selected.body, ...change });
    expect(await e.create().run({ ...e.previewRequest(selection), selection: altered })).toEqual(refused);
  }
  const signedTypedId = e.signWire(selected.kind, { ...selected.body, fileId: unrelatedId });
  expect(await e.create().run(e.previewRequest(signedTypedId))).toEqual(refused);
  expect(await e.select()).toEqual(refused);
  expect(e.count.get).toBe(0);
});

scenario('allows one budget winner across competing instances for both reservations', async (e) => {
  const selection = value(await e.select());
  const pause = () => {
    let entered = () => {};
    let release = () => {};
    const started = new Promise<void>((resolve) => { entered = resolve; });
    const pending = new Promise<void>((resolve) => { release = resolve; });
    const slow = e.create({ refresh: async (...args) => { entered(); await pending; return e.ports.refresh(...args); } });
    return { entered: started, release, slow };
  };
  const slowPreview = pause();
  const firstPreview = e.preview(selection, slowPreview.slow);
  await slowPreview.entered;
  try {
    expect(await e.create().run(e.previewRequest(selection))).toEqual(refused);
    expect(e.count.get).toBe(0);
  } finally {
    slowPreview.release();
  }
  const { review } = await firstPreview;
  expect(e.count.get).toBe(1);
  const request = e.validateRequest(selection, review);
  const slowUse = pause();
  const firstUse = slowUse.slow.run(request);
  await slowUse.entered;
  try {
    expect(await e.create().run(request)).toEqual(refused);
    expect(e.count.get).toBe(1);
  } finally {
    slowUse.release();
  }
  expect(await firstUse).toEqual(ok({ kind: 'validated' }));
  expect(e.count.get).toBe(2);
  review.fill(0);
});

scenario('a metadata race spends the re-read but never returns an approved effect or output', async (e) => {
  const selection = value(await e.select());
  const { review } = await e.preview(selection);
  e.controls.get = () => v7CanonicalBytes({ ...metadata, version: '314160' });
  const request = e.validateRequest(selection, review);
  expect(await e.create().run(request)).toEqual(refused);
  expect(e.count.get).toBe(2);
  e.controls.get = () => v7CanonicalBytes(metadata);
  expect(await e.create().run(request)).toEqual(refused);
  expect(e.count.get).toBe(2);
  noLeaks(JSON.stringify(refused));
  review.fill(0);
});

scenario('refuses malformed roots, separate signer substitutions, and an unverifiable setup decision', (e) => {
  const setup = value(parseV7Wire(v7DriveSetupDecision, e.raw.setupDecision));
  const root = value(parseV7OAuthRecord(e.raw.generation));
  if (root.kind !== 'oauth-generation') throw new Error('Expected initial generation');
  const altered = { ...root, body: { ...root.body, scopes: ['https://www.googleapis.com/auth/drive'] } };
  for (const patch of [
    { directory: 'relative' }, { generation: new Uint8Array() }, { owner: makeKey().pin.spki },
    { budgetIndependent: encode(Buffer.alloc(91)) }, { setupDecision: v7CanonicalBytes({ ...setup, signature: invalidSignature }) },
    { generation: v7CanonicalBytes({ ...altered, signature: signature(e.owner.signing, v7OAuthSigningBytes(altered)) }) },
    { budgetIndependent: e.raw.setupIndependent }, { executor: makeKey().pin.spki },
    { setupDecision: e.signWire(setup.kind, { ...setup.body, pins: { ...e.f.pins, owner: { ...e.f.pins.owner,
      result: { ...e.f.pins.owner.result, spki: encode(Buffer.alloc(91)) } } } }) },
  ]) expect(createV7DrivePreview({ ...e.raw, ...patch }, e.ports)).toEqual(refused);
  expect(e.count.get).toBe(0);
});

scenario('requires a current signed setup proof and real private opening before the attended selection', async (e) => {
  const selection = { expiresAt };
  expect(await e.create().select({ expiresAt: start })).toEqual(refused);
  expect(await e.create().select({ expiresAt: start + 60_001 })).toEqual(refused);
  const staleSetup = (patch: (proof: z.infer<typeof readProof>) => unknown): PreviewPorts['readSetup'] => async (slot, nonce) =>
    v7CanonicalBytes(patch(readProof.parse(readJson(z.instanceof(Uint8Array).parse(await e.ports.readSetup(slot, nonce))))));
  for (const patch of [
    (proof: z.infer<typeof readProof>) => ({ ...proof, signature: invalidSignature }),
    (proof: z.infer<typeof readProof>) => ({ ...proof, slot: digest() }),
    (proof: z.infer<typeof readProof>) => ({ ...proof, challenge: digest() }),
  ]) expect(await e.create({ readSetup: staleSetup(patch) }).select(selection)).toEqual(refused);
  e.f.state.proof = (proof) => ({ ...proof, signature: invalidSignature });
  expect(await e.select()).toEqual(refused);
  e.f.state.proof = (proof) => proof;
  expect(await e.create({ ownerSelection: { ...e.ports.ownerSelection, open: () => Promise.resolve(undefined) } }).select(selection)).toEqual(refused);
  expect(await e.create({ ownerSelection: { ...e.ports.ownerSelection, approve: () => Promise.resolve(invalidSignature) } }).select(selection)).toEqual(refused);
  expect(await e.create({ ownerSelection: { ...e.ports.ownerSelection, approve: (payload) => {
    e.f.state.now = expiresAt;
    return Promise.resolve(signature(e.owner.signing, payload));
  } } }).select(selection)).toEqual(refused);
  e.f.state.now = start;
  expect(await e.select()).toMatchObject({ ok: true });
  expect(e.count.get).toBe(0);
});

scenario('rejects invalid grant binding and stale authority before any provider request', async (e) => {
  const selection = value(await e.select());
  const selected = value(parseV7Wire(v7DriveSelection, selection));
  const request = e.previewRequest(selection);
  const grant = e.grantBody(selection);
  for (const patch of [
    { selection: digest() }, { effect: digest() }, { expiresAt: start }, { expiresAt: start + 60_001 }, { limit: 2 },
    { origin: 'https://other.invalid' }, { operation: 'files.list' }, { fields: 'id,name' },
  ]) expect(await e.create().run({ ...request, grant: e.signWire('drive-preview-grant', { ...grant, ...patch }) })).toEqual(refused);
  for (const [kind, signing] of [['drive-use-grant', e.owner.signing], ['drive-preview-grant', e.executor.signing]] as const) {
    expect(await e.create().run({ ...request, grant: e.signWire(kind, grant, signing) })).toEqual(refused);
  }
  expect(await e.create().run({ ...request, selection: e.signWire(selected.kind, selected.body, e.executor.signing) })).toEqual(refused);
  expect(await e.create().run({ ...request, selection: e.signWire(selected.kind, { ...selected.body, expiresAt: start }) })).toEqual(refused);
  e.f.state.now = start - 1;
  expect(await e.create().run(request)).toEqual(refused);
  e.f.state.now = expiresAt;
  expect(await e.create().run(request)).toEqual(refused);
  e.f.state.now = start;
  e.f.controls.pins = () => ({ ...e.f.pins, epoch: e.f.pins.epoch + 1 });
  expect(await e.create().run(request)).toEqual(refused);
  e.f.controls.pins = () => e.f.pins;
  const head = await e.ports.readOAuthHead({ tenantId: e.f.head.tenantId, familyId: e.f.head.familyId });
  expect(await e.create({ readOAuthHead: () => Promise.resolve({ ...v7DriveSetupHead.parse(head), generationDigest: digest() }) }).run(request)).toEqual(refused);
  expect(e.count.get).toBe(0);
  expect(e.f.counts.refresh).toBe(1);
});

scenario('rejects forged, wrong-slot, replayed and rolled-back budget checkpoints without I/O', async (e) => {
  const selection = value(await e.select());
  const request = e.previewRequest(selection);
  for (const patch of [{ signature: invalidSignature }, { slot: digest() }, { challenge: digest() }]) {
    e.controls.proof = (proof) => ({ ...proof, ...patch });
    expect(await e.create().run(request)).toEqual(refused);
  }
  e.controls.proof = (proof) => proof;
  const saved = await readFile(e.localFile);
  await unlink(e.localFile);
  expect(await e.create().run(request)).toEqual(refused);
  await writeFile(e.localFile, v7CanonicalBytes({ slot: digest(), state: await e.readState() }), { mode: 0o600 });
  expect(await e.create().run(request)).toEqual(refused);
  await writeFile(e.localFile, 'invalid', { mode: 0o600 });
  expect(await e.create().run(request)).toEqual(refused);
  await writeFile(e.localFile, saved, { mode: 0o600 });
  await unlink(e.retainedFile);
  expect(await e.create().run(request)).toEqual(refused);
  expect(e.count.get).toBe(0);
});

for (const report of [false, true]) {
  scenario(`withholds dispatch when independent CAS reports ${report} without committing`, async (e) => {
    const request = e.previewRequest(value(await e.select()));
    e.controls.cas = () => Promise.resolve(report);
    expect(await e.create().run(request)).toEqual(refused);
    expect(await e.create().run(request)).toEqual(refused);
    expect(e.count.get).toBe(0);
    expect(e.f.counts.refresh).toBe(1);
  });
}

scenario('a checkpoint loss during refresh cannot deliver the access token to Drive', async (e) => {
  const request = e.previewRequest(value(await e.select()));
  e.f.state.beforeRefreshReply = () => { e.controls.proof = (proof) => ({ ...proof, signature: invalidSignature }); };
  expect(await e.create().run(request)).toEqual(refused);
  expect(e.count.get).toBe(0);
  e.controls.proof = (proof) => proof;
  expect(await e.create().run(request)).toEqual(refused);
  expect(e.f.counts.refresh).toBe(2);
});

scenario('refuses a use grant for a foreign, altered, expired, or differently signed preview', async (e) => {
  const selection = value(await e.select());
  const { review } = await e.preview(selection);
  const opened = value(parseV7Wire(v7DrivePreviewReview, review));
  const request = e.validateRequest(selection, review);
  for (const patch of [{ selection: digest() }, { effect: digest() }, { expiresAt: expiresAt - 1 }, { reservation: digest() }]) {
    expect(await e.create().run(e.validateRequest(selection, e.signWire(opened.kind, { ...opened.body, ...patch }, e.executor.signing)))).toEqual(refused);
  }
  expect(await e.create().run(e.validateRequest(selection, e.signWire(opened.kind, opened.body, e.owner.signing)))).toEqual(refused);
  expect(await e.create().run({ ...request, grant: e.signWire('drive-use-grant', { ...e.grantBody(selection), preview: digest() }) })).toEqual(refused);
  expect(await e.create().run({ ...request, grant: e.previewRequest(selection).grant })).toEqual(refused);
  expect(e.count.get).toBe(1);
  review.fill(0);
});

scenario('release fails closed if authority expires after the provider request', async (e) => {
  const request = e.previewRequest(value(await e.select()));
  e.controls.get = () => { e.f.state.now = expiresAt; return v7CanonicalBytes(metadata); };
  expect(await e.create().run(request)).toEqual(refused);
  expect(e.count.get).toBe(1);
  expect(await e.readState()).toMatchObject({ stage: 'preview' });
});

scenario('never releases a review with an untrusted signer', async (e) => {
  const request = e.previewRequest(value(await e.select()));
  e.controls.signPreview = () => Promise.resolve(invalidSignature);
  expect(await e.create().run(request)).toEqual(refused);
  expect(e.count.get).toBe(1);
  expect(await e.readState()).toMatchObject({ stage: 'preview' });
});

scenario('will not dispatch before the reserved budget is reauthenticated at consume', async (e) => {
  const request = e.previewRequest(value(await e.select()));
  const runtime = e.create({ refresh: (head, requireCurrent, _confirm, use) => e.ports.refresh(head, requireCurrent, () => Promise.resolve(), use) });
  expect(await runtime.run(request)).toEqual(refused);
  expect(e.count.get).toBe(0);
});

for (const [label, get] of [
  ['folder', () => v7CanonicalBytes({ ...metadata, mimeType: 'application/vnd.google-apps.folder' })],
  ['shortcut', () => v7CanonicalBytes({ ...metadata, mimeType: 'application/vnd.google-apps.shortcut' })],
  ['trashed', () => v7CanonicalBytes({ ...metadata, trashed: true })],
  ['substituted ID', () => v7CanonicalBytes({ ...metadata, id: unrelatedId })],
  ['surplus metadata', () => v7CanonicalBytes({ ...metadata, name: 'provider-secret-error' })],
  ['provider error', () => { throw new Error('provider-secret-error'); }],
  ['missing response', () => undefined],
  ['oversized response', () => new Uint8Array(1025)],
  ['invalid UTF-8', () => Uint8Array.of(255)],
] as const) {
  scenario(`consumes one attempted request and emits no preview for ${label}`, async (e) => {
    const selection = value(await e.select());
    e.controls.get = get;
    const request = e.previewRequest(selection);
    const reply = await e.create().run(request);
    expect(reply).toEqual(refused);
    noLeaks(JSON.stringify(reply));
    expect(e.count.get).toBe(1);
    expect(await e.create().run(request)).toEqual(refused);
    expect(e.count.get).toBe(1);
    expect(e.zeroed.every((buffer) => buffer.every((byte) => byte === 0))).toBe(true);
  });
}
